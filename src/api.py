"""Flask REST API for threat-log events, alerts, detections, and summaries."""

import ipaddress
import csv
import io
import json
import logging
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, TypeVar

from flask import Flask, Response, g, jsonify, request
from flask_cors import CORS
from werkzeug.exceptions import BadRequest

from ai_summary import (
    AIConfigurationError,
    AIProviderError,
    LOCAL_MODEL,
    LOCAL_PROVIDER,
    create_summary_provider,
    generate_alert_summary,
    generate_local_summary,
    load_ai_config,
)
from database import (
    DEFAULT_DATABASE_PATH,
    AlertEnrichment,
    AlertSummary,
    StoredAlert,
    create_alert_enrichments_table,
    create_alert_summaries_table,
    create_alerts_table,
    create_authentication_tables,
    create_auth_events_table,
    create_knowledge_tables,
    create_log_import_tables,
    get_alert_by_id,
    get_alert_enrichment,
    get_alert_notes,
    get_alert_summary,
    get_alerts_filtered,
    get_dashboard_stats,
    get_event_by_id,
    get_events_filtered,
    get_log_import,
    get_log_import_errors,
    get_log_imports,
    get_audit_event,
    get_audit_events,
    get_auth_session_by_id,
    get_auth_sessions_for_user,
    get_user_by_id,
    get_user_by_normalized_username,
    get_users,
    insert_audit_event,
    insert_alert_note,
    insert_user,
    insert_alert_summary,
    insert_alerts,
    open_database,
    count_active_admins,
    revoke_auth_session,
    revoke_user_sessions,
    set_user_active,
    update_alert_workflow,
    update_alerts_workflow,
    update_session_csrf_hash,
    update_user_password,
    update_user_profile,
)
from auth import (
    AuthConfig,
    AuthorizationError,
    GENERIC_LOGIN_ERROR,
    InvalidCredentialsError,
    PasswordValidationError,
    ROLES,
    SessionInvalidError,
    UserValidationError,
    authenticate_user,
    create_session,
    format_utc,
    hash_password,
    hash_token,
    load_auth_config,
    new_opaque_token,
    normalize_username,
    public_session,
    public_user,
    parse_utc,
    require_permission,
    resolve_session,
    safe_ip_address,
    sanitize_audit_metadata,
    utc_now,
    validate_display_name,
    validate_role,
    verify_csrf_token,
    verify_password,
)
from detector import run_all_detections
from enrichment import KnowledgeUnavailableError, generate_alert_enrichment
from knowledge_ingest import KnowledgeIngestError, ingest_knowledge_directory
from log_importer import (
    LogImportError,
    LogUploadTooLargeError,
    import_log_stream,
)
from retriever import search_knowledge
from time_utils import DEFAULT_LOG_YEAR


EVENT_TYPE_ALIASES = {
    "failed_login": "failed_password",
    "successful_login": "accepted_password",
}
EVENT_TYPES = {"failed_password", "accepted_password"}
ALERT_TYPE_ALIASES = {"brute_force": "ssh_brute_force"}
ALERT_TYPES = {
    "ssh_brute_force",
    "password_spraying",
    "successful_login_after_failures",
    "invalid_user_enumeration",
}
SEVERITIES = {"medium", "high", "critical"}
ALERT_STATUSES = {"open", "investigating", "resolved", "dismissed"}
ALERT_DISPOSITIONS = {
    "true_positive",
    "false_positive",
    "benign",
    "duplicate",
    "inconclusive",
}
IMPORT_STATUSES = {"processing", "completed", "failed"}
MAX_LIMIT = 1000
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S"


class RequestValidationError(ValueError):
    """Raised when an API request contains invalid client input."""


class CsrfValidationError(PermissionError):
    """Raised when a state-changing request lacks its session-bound token."""


_ViewFunction = TypeVar("_ViewFunction", bound=Callable[..., object])


def public_route(function: _ViewFunction) -> _ViewFunction:
    """Mark an explicitly public endpoint for the route-inventory guard."""
    setattr(function, "_auth_public", True)
    return function


def permission_required(permission: str) -> Callable[[_ViewFunction], _ViewFunction]:
    """Attach one centralized permission requirement to a Flask view."""
    def decorate(function: _ViewFunction) -> _ViewFunction:
        setattr(function, "_auth_permission", permission)
        return function

    return decorate


def _success(data: object, status: int = 200) -> tuple[Response, int]:
    """Return the standard successful JSON envelope."""
    return jsonify({"success": True, "data": data}), status


def _error(message: str, status: int) -> tuple[Response, int]:
    """Return the standard error JSON envelope."""
    return jsonify({"success": False, "error": message}), status


def _initialize_database(database_path: str | Path) -> None:
    """Create or safely migrate every table required by the API."""
    with closing(open_database(database_path)) as connection:
        create_auth_events_table(connection)
        create_alerts_table(connection)
        create_alert_summaries_table(connection)
        create_knowledge_tables(connection)
        create_alert_enrichments_table(connection)
        create_log_import_tables(connection)
        create_authentication_tables(connection)


def _validate_allowed_query_parameters(allowed: set[str]) -> None:
    """Reject unknown or repeated query parameters."""
    unknown = set(request.args) - allowed
    if unknown:
        raise RequestValidationError(
            f"Unsupported query parameter(s): {', '.join(sorted(unknown))}"
        )
    repeated = [key for key in request.args if len(request.args.getlist(key)) > 1]
    if repeated:
        raise RequestValidationError(
            f"Query parameter(s) must not be repeated: {', '.join(sorted(repeated))}"
        )


def _optional_text(name: str) -> str | None:
    """Return one non-empty query parameter when supplied."""
    value = request.args.get(name)
    if value is None:
        return None
    clean_value = value.strip()
    if not clean_value:
        raise RequestValidationError(f"{name} must not be empty")
    return clean_value


def _validate_ip(value: str | None, name: str) -> str | None:
    """Validate an optional IPv4 or IPv6 address."""
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise RequestValidationError(f"{name} must be a valid IP address") from error


def _validate_timestamp(value: str | None, name: str) -> str | None:
    """Validate the normalized, timezone-naive timestamp format used by storage."""
    if value is None:
        return None
    try:
        datetime.strptime(value, TIMESTAMP_FORMAT)
    except ValueError as error:
        raise RequestValidationError(
            f"{name} must use YYYY-MM-DDTHH:MM:SS"
        ) from error
    return value


def _validate_time_range(
    start_time: str | None, end_time: str | None
) -> None:
    """Ensure an optional inclusive time range is ordered."""
    if start_time is not None and end_time is not None and start_time > end_time:
        raise RequestValidationError("start_time must not be after end_time")


def _validate_limit(value: str | None) -> int | None:
    """Validate an optional bounded result limit."""
    if value is None:
        return None
    try:
        limit = int(value)
    except ValueError as error:
        raise RequestValidationError("limit must be an integer") from error
    if not 1 <= limit <= MAX_LIMIT:
        raise RequestValidationError(f"limit must be between 1 and {MAX_LIMIT}")
    return limit


def _validate_positive_id(value: str, label: str) -> int:
    """Validate a positive numeric path identifier."""
    try:
        identifier = int(value)
    except ValueError as error:
        raise RequestValidationError(f"{label} must be a positive integer") from error
    if identifier < 1:
        raise RequestValidationError(f"{label} must be a positive integer")
    return identifier


def _strict_json_object(
    *,
    required: set[str] | None = None,
    allowed: set[str] | None = None,
) -> dict[str, object]:
    """Read one JSON object and reject missing, unknown, or repeated ambiguity."""
    if not request.is_json:
        raise RequestValidationError("Request body must use application/json")
    try:
        body = request.get_json(silent=False)
    except BadRequest as error:
        raise RequestValidationError("Request body contains invalid JSON") from error
    if not isinstance(body, dict):
        raise RequestValidationError("JSON request body must be an object")
    required_fields = required or set()
    allowed_fields = allowed if allowed is not None else required_fields
    missing = required_fields - set(body)
    if missing:
        raise RequestValidationError(
            f"Missing JSON field(s): {', '.join(sorted(missing))}"
        )
    unknown = set(body) - allowed_fields
    if unknown:
        raise RequestValidationError(
            f"Unsupported JSON field(s): {', '.join(sorted(unknown))}"
        )
    return body


def _required_body_text(
    body: dict[str, object], name: str, *, maximum: int = 1024
) -> str:
    value = body.get(name)
    if not isinstance(value, str):
        raise RequestValidationError(f"{name} must be text")
    if not value or len(value) > maximum:
        raise RequestValidationError(
            f"{name} must contain between 1 and {maximum} characters"
        )
    return value


def _optional_query_boolean(name: str) -> bool | None:
    value = _optional_text(name)
    if value is None:
        return None
    normalized = value.lower()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise RequestValidationError(f"{name} must be true or false")


def _normalize_choice(
    value: str | None,
    name: str,
    supported: set[str],
    aliases: dict[str, str] | None = None,
) -> str | None:
    """Normalize and validate an optional enumerated filter."""
    if value is None:
        return None
    normalized = value.lower()
    if aliases:
        normalized = aliases.get(normalized, normalized)
    if normalized not in supported:
        raise RequestValidationError(
            f"Unsupported {name}. Supported values: {', '.join(sorted(supported))}"
        )
    return normalized


def _parse_summary_body() -> bool:
    """Return whether AI was requested from an optional strict JSON body."""
    if not request.data:
        return False
    if not request.is_json:
        raise RequestValidationError("Request body must use application/json")
    try:
        body = request.get_json(silent=False)
    except BadRequest as error:
        raise RequestValidationError("Request body contains invalid JSON") from error
    if not isinstance(body, dict):
        raise RequestValidationError("JSON request body must be an object")
    unknown = set(body) - {"use_ai"}
    if unknown:
        raise RequestValidationError(
            f"Unsupported JSON field(s): {', '.join(sorted(unknown))}"
        )
    use_ai = body.get("use_ai", False)
    if not isinstance(use_ai, bool):
        raise RequestValidationError("use_ai must be a boolean")
    return use_ai


def _validate_empty_json_body() -> None:
    """Allow no body or an empty JSON object while rejecting path-like options."""
    if not request.data:
        return
    if not request.is_json:
        raise RequestValidationError("Request body must use application/json")
    try:
        body = request.get_json(silent=False)
    except BadRequest as error:
        raise RequestValidationError("Request body contains invalid JSON") from error
    if body != {}:
        raise RequestValidationError("This endpoint does not accept request options")


def _parse_form_boolean(name: str, default: bool) -> bool:
    """Parse one optional multipart boolean without accepting ambiguous values."""
    value = request.form.get(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"true", "1", "yes", "on"}:
        return True
    if normalized in {"false", "0", "no", "off"}:
        return False
    raise RequestValidationError(f"{name} must be true or false")


def _parse_default_year() -> int:
    """Parse the optional parser year supplied with a multipart upload."""
    value = request.form.get("default_year")
    if value is None or not value.strip():
        return DEFAULT_LOG_YEAR
    try:
        year = int(value)
    except ValueError as error:
        raise RequestValidationError("default_year must be an integer") from error
    if not 1 <= year <= 9999:
        raise RequestValidationError("default_year must be between 1 and 9999")
    return year


def _max_upload_size_bytes() -> int:
    """Read the positive upload limit in MiB without exposing configuration."""
    value = os.environ.get("MAX_UPLOAD_SIZE_MB", "10")
    try:
        megabytes = int(value)
    except ValueError as error:
        raise ValueError("MAX_UPLOAD_SIZE_MB must be an integer") from error
    if not 1 <= megabytes <= 63:
        raise ValueError("MAX_UPLOAD_SIZE_MB must be between 1 and 63")
    return megabytes * 1024 * 1024


def _summary_response_data(summary: AlertSummary, created: bool) -> dict[str, object]:
    """Add creation state without changing the stored summary record."""
    return {**summary, "created": created}


def _alert_with_summary(
    alert: StoredAlert,
    summary: AlertSummary | None,
    enrichment: AlertEnrichment | None = None,
    notes: list[dict[str, object]] | None = None,
) -> dict[str, Any]:
    """Build one alert-detail response with stored analyst context."""
    return {
        **alert,
        "summary": summary,
        "enrichment": enrichment,
        "notes": notes or [],
    }


def _workflow_value(
    body: dict[str, object],
    name: str,
    supported: set[str],
) -> str | None:
    """Validate one optional nullable workflow enum from JSON."""
    if name not in body:
        return None
    value = body[name]
    if value is None:
        return None
    if not isinstance(value, str):
        raise RequestValidationError(f"{name} must be text or null")
    normalized = value.strip().lower()
    if normalized not in supported:
        raise RequestValidationError(
            f"Unsupported {name}. Supported values: {', '.join(sorted(supported))}"
        )
    return normalized


def _spreadsheet_safe_value(value: object) -> object:
    """Prevent exported text from being interpreted as a spreadsheet formula."""
    if isinstance(value, str) and value.lstrip().startswith(
        ("=", "+", "-", "@", "\t")
    ):
        return f"'{value}"
    return value


def _alert_export_response(
    alerts: list[StoredAlert], export_format: str
) -> Response:
    """Build a downloadable CSV or JSON alert export."""
    fields = [
        "id",
        "alert_type",
        "severity",
        "status",
        "disposition",
        "assigned_to",
        "source_ip",
        "username",
        "event_count",
        "window_start",
        "window_end",
        "created_at",
        "updated_at",
        "resolved_at",
        "description",
        "recommendation",
    ]
    if export_format == "json":
        response = Response(
            json.dumps(alerts, indent=2),
            content_type="application/json; charset=utf-8",
        )
        filename = "alerts.json"
    else:
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(
            {
                field: _spreadsheet_safe_value(value)
                for field, value in alert.items()
            }
            for alert in alerts
        )
        response = Response(
            output.getvalue(),
            content_type="text/csv; charset=utf-8",
        )
        filename = "alerts.csv"
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


def _configure_cors(app: Flask) -> None:
    """Enable CORS only for one explicitly configured frontend origin."""
    origin = os.environ.get("FRONTEND_ORIGIN", "").strip()
    if not origin:
        return
    if origin == "*":
        raise ValueError("FRONTEND_ORIGIN must be an explicit origin, not '*'")
    CORS(
        app,
        resources={r"/api/*": {"origins": [origin]}},
        supports_credentials=True,
    )


def create_app(database_path: str | Path | None = None) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    configured_path = database_path or os.environ.get(
        "DATABASE_PATH", str(DEFAULT_DATABASE_PATH)
    )
    app.config["DATABASE_PATH"] = str(configured_path)
    app.config["JSON_SORT_KEYS"] = False
    app.config["MAX_UPLOAD_SIZE_BYTES"] = _max_upload_size_bytes()
    app.config["MAX_CONTENT_LENGTH"] = (
        app.config["MAX_UPLOAD_SIZE_BYTES"] + 1024 * 1024
    )
    app.config["AUTH_CONFIG"] = load_auth_config()
    _configure_cors(app)
    _initialize_database(app.config["DATABASE_PATH"])

    auth_config: AuthConfig = app.config["AUTH_CONFIG"]

    def client_ip() -> str:
        return safe_ip_address(request.remote_addr)

    def audit(
        connection: sqlite3.Connection,
        action: str,
        target_type: str,
        *,
        target_id: object | None = None,
        outcome: str = "success",
        metadata: dict[str, object] | None = None,
        actor_user: dict[str, object] | None = None,
        actor_username: str | None = None,
    ) -> int:
        current = actor_user or getattr(g, "current_user", None)
        return insert_audit_event(
            connection,
            actor_user_id=int(current["id"]) if current is not None else None,
            actor_username=(
                str(current["username"])
                if current is not None
                else (actor_username or "anonymous")[:64]
            ),
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            outcome=outcome,
            ip_address=client_ip(),
            metadata=sanitize_audit_metadata(metadata),
            now=format_utc(utc_now()),
        )

    def set_session_cookie(response: Response, token: str) -> None:
        response.set_cookie(
            auth_config.session_cookie_name,
            token,
            max_age=auth_config.session_absolute_hours * 3600,
            httponly=True,
            secure=auth_config.cookie_secure,
            samesite=auth_config.cookie_samesite,
            path="/",
        )

    def clear_session_cookie(response: Response) -> None:
        response.delete_cookie(
            auth_config.session_cookie_name,
            httponly=True,
            secure=auth_config.cookie_secure,
            samesite=auth_config.cookie_samesite,
            path="/",
        )

    def set_preauth_cookie(response: Response, token: str) -> None:
        response.set_cookie(
            auth_config.preauth_cookie_name,
            token,
            max_age=600,
            httponly=True,
            secure=auth_config.cookie_secure,
            samesite=auth_config.cookie_samesite,
            path="/api/auth",
        )

    def clear_preauth_cookie(response: Response) -> None:
        response.delete_cookie(
            auth_config.preauth_cookie_name,
            httponly=True,
            secure=auth_config.cookie_secure,
            samesite=auth_config.cookie_samesite,
            path="/api/auth",
        )

    @app.before_request
    def enforce_authentication() -> tuple[Response, int] | None:
        """Inventory every route and enforce sessions, permissions, and CSRF."""
        g.current_user = None
        g.current_session = None
        endpoint = request.endpoint
        view = app.view_functions.get(endpoint) if endpoint else None
        if view is None:
            return None
        is_public = bool(getattr(view, "_auth_public", False))
        raw_token = request.cookies.get(auth_config.session_cookie_name)
        if is_public:
            if endpoint == "auth_csrf" and raw_token:
                with closing(
                    open_database(app.config["DATABASE_PATH"])
                ) as connection:
                    try:
                        user, session = resolve_session(
                            connection, raw_token, auth_config
                        )
                    except SessionInvalidError:
                        return None
                    g.current_user = user
                    g.current_session = session
            return None

        permission = getattr(view, "_auth_permission", None)
        if permission is None:
            logging.error("Route missing authentication inventory: %s", endpoint)
            return _error("Internal server error", 500)
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            try:
                user, session = resolve_session(
                    connection, raw_token, auth_config
                )
            except SessionInvalidError as error:
                return _error(str(error), 401)
        g.current_user = user
        g.current_session = session
        try:
            require_permission(user, permission)
        except AuthorizationError as error:
            return _error(str(error), 403)
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            supplied = request.headers.get("X-CSRF-Token")
            if not verify_csrf_token(session, supplied):
                return _error("CSRF validation failed", 403)
        return None

    @app.get("/api/health")
    @public_route
    def health() -> tuple[Response, int]:
        return _success({"status": "ok"})

    @app.get("/api/auth/csrf")
    @public_route
    def auth_csrf() -> tuple[Response, int]:
        csrf_token = new_opaque_token()
        current_session = getattr(g, "current_session", None)
        response, status = _success(
            {
                "csrf_token": csrf_token,
                "authenticated": current_session is not None,
            }
        )
        if current_session is None:
            set_preauth_cookie(response, csrf_token)
        else:
            with closing(open_database(app.config["DATABASE_PATH"])) as connection:
                update_session_csrf_hash(
                    connection,
                    current_session["id"],
                    hash_token(csrf_token),
                )
        response.headers["Cache-Control"] = "no-store"
        return response, status

    @app.post("/api/auth/login")
    @public_route
    def login() -> tuple[Response, int]:
        preauth_cookie = request.cookies.get(auth_config.preauth_cookie_name)
        supplied_csrf = request.headers.get("X-CSRF-Token")
        if (
            not preauth_cookie
            or not supplied_csrf
            or len(preauth_cookie) > 256
            or not secrets.compare_digest(preauth_cookie, supplied_csrf)
        ):
            return _error("CSRF validation failed", 403)
        body = _strict_json_object(
            required={"username", "password"},
            allowed={"username", "password"},
        )
        username = _required_body_text(body, "username", maximum=128)
        password = _required_body_text(
            body, "password", maximum=auth_config.max_password_length
        )
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            before_user = None
            attempted_at = utc_now()
            try:
                normalized = normalize_username(username)
                before_user = get_user_by_normalized_username(
                    connection, normalized
                )
            except UserValidationError:
                normalized = username.strip().casefold()[:64]
            was_locked = bool(
                before_user
                and before_user["locked_until"]
                and parse_utc(before_user["locked_until"]) > attempted_at
            )
            try:
                user = authenticate_user(
                    connection,
                    username,
                    password,
                    auth_config,
                    now=attempted_at,
                )
            except InvalidCredentialsError:
                after_user = (
                    get_user_by_normalized_username(connection, normalized)
                    if normalized
                    else None
                )
                audit(
                    connection,
                    "login_failure",
                    "user",
                    target_id=after_user["id"] if after_user else None,
                    outcome="failure",
                    actor_username=normalized or "invalid-login",
                )
                if (
                    after_user
                    and after_user["locked_until"]
                    and not was_locked
                ):
                    audit(
                        connection,
                        "account_lockout",
                        "user",
                        target_id=after_user["id"],
                        outcome="failure",
                        actor_username=after_user["username"],
                    )
                response, status = _error(GENERIC_LOGIN_ERROR, 401)
                clear_preauth_cookie(response)
                return response, status

            created = create_session(
                connection,
                user,
                auth_config,
                ip_address=client_ip(),
                user_agent=request.headers.get("User-Agent"),
            )
            audit(
                connection,
                "login_success",
                "session",
                target_id=created.record["id"],
                actor_user=user,
            )
        response, status = _success(
            {
                "user": public_user(user),
                "csrf_token": created.csrf_token,
            }
        )
        set_session_cookie(response, created.session_token)
        clear_preauth_cookie(response)
        response.headers["Cache-Control"] = "no-store"
        return response, status

    @app.post("/api/auth/logout")
    @permission_required("manage_own_account")
    def logout() -> tuple[Response, int]:
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            revoke_auth_session(
                connection,
                g.current_session["id"],
                format_utc(utc_now()),
            )
            audit(
                connection,
                "logout",
                "session",
                target_id=g.current_session["id"],
            )
        response, status = _success({"logged_out": True})
        clear_session_cookie(response)
        return response, status

    @app.get("/api/auth/me")
    @permission_required("manage_own_account")
    def auth_me() -> tuple[Response, int]:
        return _success(public_user(g.current_user))

    @app.post("/api/auth/change-password")
    @permission_required("manage_own_account")
    def change_password() -> tuple[Response, int]:
        body = _strict_json_object(
            required={"current_password", "new_password"},
            allowed={"current_password", "new_password"},
        )
        current_password = _required_body_text(
            body,
            "current_password",
            maximum=auth_config.max_password_length + 1,
        )
        new_password = _required_body_text(
            body,
            "new_password",
            maximum=auth_config.max_password_length + 1,
        )
        if not verify_password(
            g.current_user["password_hash"], current_password, auth_config
        ):
            return _error("Current password is incorrect", 400)
        try:
            new_hash = hash_password(new_password, auth_config)
        except PasswordValidationError as error:
            return _error(str(error), 400)
        now = format_utc(utc_now())
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            update_user_password(
                connection, g.current_user["id"], new_hash, now
            )
            revoked = revoke_user_sessions(
                connection, g.current_user["id"], now
            )
            audit(
                connection,
                "password_change",
                "user",
                target_id=g.current_user["id"],
                metadata={"sessions_revoked": revoked},
            )
        response, status = _success(
            {"password_changed": True, "sessions_revoked": revoked}
        )
        clear_session_cookie(response)
        return response, status

    @app.get("/api/auth/sessions")
    @permission_required("manage_own_account")
    def own_sessions() -> tuple[Response, int]:
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            sessions = get_auth_sessions_for_user(
                connection, g.current_user["id"]
            )
        return _success(
            [
                public_session(item, g.current_session["id"])
                for item in sessions
            ]
        )

    @app.delete("/api/auth/sessions/<session_id>")
    @permission_required("manage_own_account")
    def revoke_own_session(session_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(session_id, "session_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            selected = get_auth_session_by_id(connection, identifier)
            if (
                selected is None
                or selected["user_id"] != g.current_user["id"]
            ):
                return _error("Session not found", 404)
            revoked = revoke_auth_session(
                connection, identifier, format_utc(utc_now())
            )
            audit(
                connection,
                "session_revocation",
                "session",
                target_id=identifier,
                metadata={"scope": "own"},
            )
        response, status = _success({"revoked": revoked})
        if identifier == g.current_session["id"]:
            clear_session_cookie(response)
        return response, status

    def ensure_admin_change_is_safe(
        connection: sqlite3.Connection,
        user: dict[str, object],
        *,
        next_role: str | None = None,
        next_active: bool | None = None,
    ) -> None:
        remains_admin = (
            (next_role if next_role is not None else user["role"]) == "admin"
            and (
                next_active
                if next_active is not None
                else bool(user["is_active"])
            )
        )
        if (
            user["role"] == "admin"
            and bool(user["is_active"])
            and not remains_admin
            and count_active_admins(connection) <= 1
        ):
            raise RequestValidationError(
                "The final active Admin cannot be demoted or deactivated"
            )

    @app.get("/api/users")
    @permission_required("manage_users")
    def list_users() -> tuple[Response, int]:
        _validate_allowed_query_parameters({"search", "role", "active", "limit"})
        search = _optional_text("search")
        role = _normalize_choice(_optional_text("role"), "role", ROLES)
        active = _optional_query_boolean("active")
        limit = _validate_limit(_optional_text("limit")) or 200
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            users = get_users(
                connection,
                search=search,
                role=role,
                active=active,
                limit=limit,
            )
        return _success([public_user(user) for user in users])

    @app.post("/api/users")
    @permission_required("manage_users")
    def create_user() -> tuple[Response, int]:
        body = _strict_json_object(
            required={"username", "display_name", "password", "role"},
            allowed={"username", "display_name", "password", "role"},
        )
        username = _required_body_text(body, "username", maximum=64).strip()
        try:
            normalized = normalize_username(username)
            display_name = validate_display_name(
                _required_body_text(body, "display_name", maximum=100)
            )
            role = validate_role(_required_body_text(body, "role", maximum=20))
            password_hash = hash_password(
                _required_body_text(
                    body,
                    "password",
                    maximum=auth_config.max_password_length + 1,
                ),
                auth_config,
            )
        except (UserValidationError, PasswordValidationError) as error:
            return _error(str(error), 400)
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            try:
                user = insert_user(
                    connection,
                    username=username,
                    normalized_username=normalized,
                    display_name=display_name,
                    password_hash=password_hash,
                    role=role,
                    now=format_utc(utc_now()),
                )
            except sqlite3.IntegrityError:
                return _error("A user with that username already exists", 409)
            audit(
                connection,
                "user_creation",
                "user",
                target_id=user["id"],
                metadata={"role": role},
            )
        return _success(public_user(user), 201)

    @app.get("/api/users/<user_id>")
    @permission_required("manage_users")
    def user_detail(user_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(user_id, "user_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            user = get_user_by_id(connection, identifier)
        if user is None:
            return _error("User not found", 404)
        return _success(public_user(user))

    @app.patch("/api/users/<user_id>")
    @permission_required("manage_users")
    def update_user(user_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(user_id, "user_id")
        body = _strict_json_object(allowed={"display_name", "role"})
        if not body:
            raise RequestValidationError(
                "At least one of display_name or role is required"
            )
        try:
            display_name = (
                validate_display_name(
                    _required_body_text(body, "display_name", maximum=100)
                )
                if "display_name" in body
                else None
            )
            role = (
                validate_role(_required_body_text(body, "role", maximum=20))
                if "role" in body
                else None
            )
        except UserValidationError as error:
            return _error(str(error), 400)
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            selected = get_user_by_id(connection, identifier)
            if selected is None:
                return _error("User not found", 404)
            ensure_admin_change_is_safe(connection, selected, next_role=role)
            previous_role = selected["role"]
            updated = update_user_profile(
                connection,
                identifier,
                display_name=display_name,
                role=role,
                now=format_utc(utc_now()),
            )
            if updated is None:
                raise RuntimeError("User update failed")
            action = "role_change" if role and role != previous_role else "user_update"
            audit(
                connection,
                action,
                "user",
                target_id=identifier,
                metadata={
                    "previous_role": previous_role,
                    "role": updated["role"],
                    "display_name_changed": display_name is not None,
                },
            )
        return _success(public_user(updated))

    @app.post("/api/users/<user_id>/reset-password")
    @permission_required("manage_users")
    def reset_user_password(user_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(user_id, "user_id")
        body = _strict_json_object(
            required={"new_password"}, allowed={"new_password"}
        )
        try:
            password_hash = hash_password(
                _required_body_text(
                    body,
                    "new_password",
                    maximum=auth_config.max_password_length + 1,
                ),
                auth_config,
            )
        except PasswordValidationError as error:
            return _error(str(error), 400)
        now = format_utc(utc_now())
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            selected = get_user_by_id(connection, identifier)
            if selected is None:
                return _error("User not found", 404)
            update_user_password(connection, identifier, password_hash, now)
            revoked = revoke_user_sessions(connection, identifier, now)
            audit(
                connection,
                "password_reset",
                "user",
                target_id=identifier,
                metadata={"sessions_revoked": revoked},
            )
        response, status = _success(
            {"password_reset": True, "sessions_revoked": revoked}
        )
        if identifier == g.current_user["id"]:
            clear_session_cookie(response)
        return response, status

    def change_user_activation(
        user_id: str, active: bool
    ) -> tuple[Response, int]:
        identifier = _validate_positive_id(user_id, "user_id")
        _validate_empty_json_body()
        now = format_utc(utc_now())
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            selected = get_user_by_id(connection, identifier)
            if selected is None:
                return _error("User not found", 404)
            ensure_admin_change_is_safe(
                connection, selected, next_active=active
            )
            updated = set_user_active(connection, identifier, active, now)
            if updated is None:
                raise RuntimeError("User activation update failed")
            revoked = 0
            if not active:
                revoked = revoke_user_sessions(connection, identifier, now)
            audit(
                connection,
                "account_activation" if active else "account_deactivation",
                "user",
                target_id=identifier,
                metadata={"sessions_revoked": revoked},
            )
        response, status = _success(public_user(updated))
        if not active and identifier == g.current_user["id"]:
            clear_session_cookie(response)
        return response, status

    @app.post("/api/users/<user_id>/activate")
    @permission_required("manage_users")
    def activate_user(user_id: str) -> tuple[Response, int]:
        return change_user_activation(user_id, True)

    @app.post("/api/users/<user_id>/deactivate")
    @permission_required("manage_users")
    def deactivate_user(user_id: str) -> tuple[Response, int]:
        return change_user_activation(user_id, False)

    @app.get("/api/users/<user_id>/sessions")
    @permission_required("manage_all_sessions")
    def user_sessions(user_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(user_id, "user_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            selected = get_user_by_id(connection, identifier)
            if selected is None:
                return _error("User not found", 404)
            sessions = get_auth_sessions_for_user(connection, identifier)
        return _success(
            [
                public_session(session, g.current_session["id"])
                for session in sessions
            ]
        )

    @app.delete("/api/users/<user_id>/sessions")
    @permission_required("manage_all_sessions")
    def revoke_all_user_sessions(user_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(user_id, "user_id")
        now = format_utc(utc_now())
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            selected = get_user_by_id(connection, identifier)
            if selected is None:
                return _error("User not found", 404)
            revoked = revoke_user_sessions(connection, identifier, now)
            audit(
                connection,
                "session_revocation",
                "user",
                target_id=identifier,
                metadata={"scope": "all", "sessions_revoked": revoked},
            )
        response, status = _success({"sessions_revoked": revoked})
        if identifier == g.current_user["id"]:
            clear_session_cookie(response)
        return response, status

    @app.get("/api/audit-events")
    @permission_required("view_audit_logs")
    def list_audit_events() -> tuple[Response, int]:
        _validate_allowed_query_parameters(
            {"actor", "action", "outcome", "limit"}
        )
        actor = _optional_text("actor")
        action = _optional_text("action")
        outcome = _normalize_choice(
            _optional_text("outcome"),
            "outcome",
            {"success", "failure"},
        )
        limit = _validate_limit(_optional_text("limit")) or 100
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            events = get_audit_events(
                connection,
                actor=actor,
                action=action,
                outcome=outcome,
                limit=limit,
            )
        return _success(events)

    @app.get("/api/audit-events/<audit_id>")
    @permission_required("view_audit_logs")
    def audit_event_detail(audit_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(audit_id, "audit_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            event = get_audit_event(connection, identifier)
        if event is None:
            return _error("Audit event not found", 404)
        return _success(event)

    @app.get("/api/events")
    @permission_required("view_events")
    def list_events() -> tuple[Response, int]:
        _validate_allowed_query_parameters(
            {"ip", "username", "event_type", "start_time", "end_time", "limit"}
        )
        ip_address = _validate_ip(_optional_text("ip"), "ip")
        username = _optional_text("username")
        event_type = _normalize_choice(
            _optional_text("event_type"),
            "event_type",
            EVENT_TYPES,
            EVENT_TYPE_ALIASES,
        )
        start_time = _validate_timestamp(_optional_text("start_time"), "start_time")
        end_time = _validate_timestamp(_optional_text("end_time"), "end_time")
        _validate_time_range(start_time, end_time)
        limit = _validate_limit(_optional_text("limit"))
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            events = get_events_filtered(
                connection,
                ip_address=ip_address,
                username=username,
                event_type=event_type,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
                newest_first=True,
            )
        return _success(events)

    @app.get("/api/events/<event_id>")
    @permission_required("view_events")
    def event_detail(event_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(event_id, "event_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            event = get_event_by_id(connection, identifier)
        if event is None:
            return _error("Event not found", 404)
        return _success(event)

    @app.get("/api/alerts")
    @permission_required("view_alerts")
    def list_alerts() -> tuple[Response, int]:
        _validate_allowed_query_parameters(
            {
                "severity",
                "alert_type",
                "source_ip",
                "status",
                "disposition",
                "assigned_to",
                "start_time",
                "end_time",
                "limit",
            }
        )
        severity = _normalize_choice(
            _optional_text("severity"), "severity", SEVERITIES
        )
        alert_type = _normalize_choice(
            _optional_text("alert_type"),
            "alert_type",
            ALERT_TYPES,
            ALERT_TYPE_ALIASES,
        )
        source_ip = _validate_ip(_optional_text("source_ip"), "source_ip")
        status = _normalize_choice(
            _optional_text("status"), "status", ALERT_STATUSES
        )
        disposition = _normalize_choice(
            _optional_text("disposition"),
            "disposition",
            ALERT_DISPOSITIONS,
        )
        assigned_to = _optional_text("assigned_to")
        start_time = _validate_timestamp(_optional_text("start_time"), "start_time")
        end_time = _validate_timestamp(_optional_text("end_time"), "end_time")
        _validate_time_range(start_time, end_time)
        limit = _validate_limit(_optional_text("limit"))
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alerts = get_alerts_filtered(
                connection,
                severity=severity,
                alert_type=alert_type,
                source_ip=source_ip,
                status=status,
                disposition=disposition,
                assigned_to=assigned_to,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
                newest_first=True,
            )
        return _success(alerts)

    @app.get("/api/alerts/<alert_id>")
    @permission_required("view_alerts")
    def alert_detail(alert_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(alert_id, "alert_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alert = get_alert_by_id(connection, identifier)
            if alert is None:
                return _error("Alert not found", 404)
            summary = get_alert_summary(connection, identifier)
            enrichment = get_alert_enrichment(connection, identifier)
            notes = get_alert_notes(connection, identifier)
        return _success(_alert_with_summary(alert, summary, enrichment, notes))

    @app.patch("/api/alerts/<alert_id>/workflow")
    @permission_required("triage_alerts")
    def update_alert_workflow_route(alert_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(alert_id, "alert_id")
        body = _strict_json_object(
            allowed={"status", "disposition", "assigned_to"}
        )
        if not body:
            raise RequestValidationError(
                "At least one workflow field must be supplied"
            )
        next_status = _workflow_value(body, "status", ALERT_STATUSES)
        if "status" in body and next_status is None:
            raise RequestValidationError("status must not be null")
        next_disposition = _workflow_value(
            body, "disposition", ALERT_DISPOSITIONS
        )
        now = format_utc(utc_now())
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alert = get_alert_by_id(connection, identifier)
            if alert is None:
                return _error("Alert not found", 404)
            assigned_to = alert["assigned_to"]
            if "assigned_to" in body:
                raw_assignee = body["assigned_to"]
                if raw_assignee is None:
                    assigned_to = None
                elif isinstance(raw_assignee, str) and raw_assignee.strip():
                    normalized = normalize_username(raw_assignee)
                    assignee = get_user_by_normalized_username(
                        connection, normalized
                    )
                    if (
                        assignee is None
                        or not assignee["is_active"]
                        or assignee["role"] not in {"analyst", "admin"}
                    ):
                        raise RequestValidationError(
                            "assigned_to must name an active Analyst or Admin"
                        )
                    assigned_to = str(assignee["username"])
                else:
                    raise RequestValidationError(
                        "assigned_to must be a username or null"
                    )
            status = (
                str(next_status) if "status" in body else alert["status"]
            )
            disposition = (
                next_disposition
                if "disposition" in body
                else alert["disposition"]
            )
            resolved_at = (
                alert["resolved_at"] or now
                if status in {"resolved", "dismissed"}
                else None
            )
            updated = update_alert_workflow(
                connection,
                identifier,
                status=status,
                disposition=disposition,
                assigned_to=assigned_to,
                updated_at=now,
                resolved_at=resolved_at,
            )
            audit(
                connection,
                "alert_triage_updated",
                "alert",
                target_id=identifier,
                metadata={
                    "status": status,
                    "disposition": disposition,
                    "assigned_to": assigned_to,
                },
            )
        return _success(updated)

    @app.patch("/api/alerts/bulk-workflow")
    @permission_required("triage_alerts")
    def update_alerts_workflow_route() -> tuple[Response, int]:
        body = _strict_json_object(
            required={"alert_ids"},
            allowed={"alert_ids", "status", "disposition", "assigned_to"},
        )
        raw_ids = body["alert_ids"]
        if (
            not isinstance(raw_ids, list)
            or not 1 <= len(raw_ids) <= 100
            or any(
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 1
                for value in raw_ids
            )
        ):
            raise RequestValidationError(
                "alert_ids must contain 1-100 positive integers"
            )
        alert_ids = list(dict.fromkeys(raw_ids))
        workflow_fields = {"status", "disposition", "assigned_to"} & set(body)
        if not workflow_fields:
            raise RequestValidationError(
                "At least one workflow field must be supplied"
            )
        next_status = _workflow_value(body, "status", ALERT_STATUSES)
        if "status" in body and next_status is None:
            raise RequestValidationError("status must not be null")
        next_disposition = _workflow_value(
            body, "disposition", ALERT_DISPOSITIONS
        )
        assigned_to: str | None = None
        now = format_utc(utc_now())
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            existing = [get_alert_by_id(connection, alert_id) for alert_id in alert_ids]
            if any(alert is None for alert in existing):
                raise RequestValidationError(
                    "Every alert_id must identify an existing alert"
                )
            if "assigned_to" in body:
                raw_assignee = body["assigned_to"]
                if raw_assignee is not None:
                    if not isinstance(raw_assignee, str) or not raw_assignee.strip():
                        raise RequestValidationError(
                            "assigned_to must be a username or null"
                        )
                    normalized = normalize_username(raw_assignee)
                    assignee = get_user_by_normalized_username(
                        connection, normalized
                    )
                    if (
                        assignee is None
                        or not assignee["is_active"]
                        or assignee["role"] not in {"analyst", "admin"}
                    ):
                        raise RequestValidationError(
                            "assigned_to must name an active Analyst or Admin"
                        )
                    assigned_to = str(assignee["username"])
            resolved_at = (
                now
                if next_status in {"resolved", "dismissed"}
                else None
            )
            updated = update_alerts_workflow(
                connection,
                alert_ids,
                status=next_status,
                disposition=next_disposition,
                assigned_to=assigned_to,
                updated_at=now,
                resolved_at=resolved_at,
                update_status="status" in body,
                update_disposition="disposition" in body,
                update_assignment="assigned_to" in body,
            )
            audit(
                connection,
                "alerts_bulk_triage_updated",
                "alerts",
                metadata={
                    "alert_count": len(updated),
                    "status": next_status,
                    "disposition": next_disposition,
                    "assigned_to": assigned_to,
                },
            )
        return _success(updated)

    @app.post("/api/alerts/<alert_id>/notes")
    @permission_required("triage_alerts")
    def create_alert_note(alert_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(alert_id, "alert_id")
        body = _strict_json_object(required={"body"})
        note_body = _required_body_text(body, "body", maximum=4000).strip()
        if not note_body:
            raise RequestValidationError("body must not be blank")
        now = format_utc(utc_now())
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            if get_alert_by_id(connection, identifier) is None:
                return _error("Alert not found", 404)
            note = insert_alert_note(
                connection,
                identifier,
                author_user_id=int(g.current_user["id"]),
                author_username=str(g.current_user["username"]),
                body=note_body,
                created_at=now,
            )
            audit(
                connection,
                "alert_note_created",
                "alert",
                target_id=identifier,
                metadata={"note_id": note["id"], "body_length": len(note_body)},
            )
        return _success(note, 201)

    @app.post("/api/alerts/export")
    @permission_required("view_alerts")
    def export_alerts() -> Response:
        body = _strict_json_object(
            required={"format"},
            allowed={
                "format",
                "severity",
                "alert_type",
                "source_ip",
                "status",
                "disposition",
                "assigned_to",
                "start_time",
                "end_time",
            },
        )
        export_format = _required_body_text(body, "format").lower()
        if export_format not in {"csv", "json"}:
            raise RequestValidationError("format must be csv or json")

        def optional_export_text(name: str) -> str | None:
            value = body.get(name)
            if value is None:
                return None
            if not isinstance(value, str) or not value.strip():
                raise RequestValidationError(f"{name} must be non-empty text")
            return value.strip()

        severity = _normalize_choice(
            optional_export_text("severity"), "severity", SEVERITIES
        )
        alert_type = _normalize_choice(
            optional_export_text("alert_type"),
            "alert_type",
            ALERT_TYPES,
            ALERT_TYPE_ALIASES,
        )
        source_ip = _validate_ip(
            optional_export_text("source_ip"), "source_ip"
        )
        status = _normalize_choice(
            optional_export_text("status"), "status", ALERT_STATUSES
        )
        disposition = _normalize_choice(
            optional_export_text("disposition"),
            "disposition",
            ALERT_DISPOSITIONS,
        )
        start_time = _validate_timestamp(
            optional_export_text("start_time"), "start_time"
        )
        end_time = _validate_timestamp(
            optional_export_text("end_time"), "end_time"
        )
        _validate_time_range(start_time, end_time)
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alerts = get_alerts_filtered(
                connection,
                severity=severity,
                alert_type=alert_type,
                source_ip=source_ip,
                status=status,
                disposition=disposition,
                assigned_to=optional_export_text("assigned_to"),
                start_time=start_time,
                end_time=end_time,
                newest_first=True,
            )
            audit(
                connection,
                "alerts_exported",
                "alerts",
                metadata={"format": export_format, "alert_count": len(alerts)},
            )
        return _alert_export_response(alerts, export_format)

    @app.post("/api/detections/run")
    @permission_required("run_detections")
    def run_detections() -> tuple[Response, int]:
        _validate_empty_json_body()
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alerts_by_type = run_all_detections(connection)
            detected_alerts = [
                alert for alerts in alerts_by_type.values() for alert in alerts
            ]
            inserted_count = insert_alerts(connection, detected_alerts)
            audit(
                connection,
                "detection_run",
                "alerts",
                metadata={
                    "detected_count": len(detected_alerts),
                    "inserted_count": inserted_count,
                },
            )
        return _success(
            {
                "detected_count": len(detected_alerts),
                "inserted_count": inserted_count,
                "detected_by_type": {
                    alert_type: len(alerts)
                    for alert_type, alerts in alerts_by_type.items()
                },
            }
        )

    @app.post("/api/alerts/<alert_id>/summarize")
    @permission_required("generate_summaries")
    def summarize_alert(alert_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(alert_id, "alert_id")
        use_ai = _parse_summary_body()
        config = None
        provider = None
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alert = get_alert_by_id(connection, identifier)
            if alert is None:
                return _error("Alert not found", 404)

            if use_ai:
                try:
                    config = load_ai_config()
                    provider_name = config.provider
                    model_name = config.model
                    provider = create_summary_provider(config)
                except AIConfigurationError as error:
                    return _error(str(error), 400)
            else:
                provider_name = LOCAL_PROVIDER
                model_name = LOCAL_MODEL
                provider = None

            existing = get_alert_summary(
                connection, identifier, provider_name, model_name
            )
            if existing is not None:
                return _success(_summary_response_data(existing, created=False))

            try:
                if use_ai:
                    assert config is not None
                    assert provider is not None
                    summary_text = generate_alert_summary(
                        alert, config=config, provider=provider
                    )
                else:
                    summary_text = generate_local_summary(alert)
            except AIProviderError:
                return _error("AI summary provider failed", 500)

            inserted = insert_alert_summary(
                connection,
                identifier,
                provider_name,
                model_name,
                summary_text,
            )
            summary = get_alert_summary(
                connection, identifier, provider_name, model_name
            )
            if summary is None:
                raise RuntimeError("Summary storage failed")
            audit(
                connection,
                "summary_generation",
                "alert",
                target_id=identifier,
                metadata={"provider": provider_name, "created": inserted},
            )
        status = 201 if inserted else 200
        return _success(_summary_response_data(summary, created=inserted), status)

    @app.get("/api/knowledge/search")
    @permission_required("search_knowledge")
    def search_local_knowledge() -> tuple[Response, int]:
        _validate_allowed_query_parameters({"q", "top_k"})
        query = _optional_text("q")
        if query is None:
            raise RequestValidationError("q is required")
        top_k_value = _optional_text("top_k")
        if top_k_value is None:
            top_k = 5
        else:
            try:
                top_k = int(top_k_value)
            except ValueError as error:
                raise RequestValidationError("top_k must be an integer") from error
            if not 1 <= top_k <= 20:
                raise RequestValidationError("top_k must be between 1 and 20")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            results = search_knowledge(connection, query, top_k)
        return _success(results)

    @app.post("/api/knowledge/ingest")
    @permission_required("ingest_knowledge")
    def ingest_local_knowledge() -> tuple[Response, int]:
        _validate_empty_json_body()
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            try:
                stats = ingest_knowledge_directory(connection)
            except KnowledgeIngestError as error:
                return _error(str(error), 400)
            audit(
                connection,
                "knowledge_ingestion",
                "knowledge",
                metadata={
                    "inserted": stats["inserted"],
                    "updated": stats["updated"],
                    "chunks": stats["chunks"],
                },
            )
        return _success(stats, 201 if stats["inserted"] or stats["updated"] else 200)

    @app.get("/api/alerts/<alert_id>/enrichment")
    @permission_required("view_enrichments")
    def get_enrichment(alert_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(alert_id, "alert_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alert = get_alert_by_id(connection, identifier)
            if alert is None:
                return _error("Alert not found", 404)
            enrichment = get_alert_enrichment(connection, identifier)
        return _success(enrichment)

    @app.post("/api/alerts/<alert_id>/enrich")
    @permission_required("generate_enrichments")
    def enrich_alert(alert_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(alert_id, "alert_id")
        use_ai = _parse_summary_body()
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alert = get_alert_by_id(connection, identifier)
            if alert is None:
                return _error("Alert not found", 404)
            try:
                enrichment, created = generate_alert_enrichment(
                    connection, alert, use_ai=use_ai
                )
            except AIConfigurationError as error:
                return _error(str(error), 400)
            except KnowledgeUnavailableError as error:
                return _error(str(error), 400)
            except AIProviderError:
                return _error("AI enrichment provider failed", 500)
            audit(
                connection,
                "enrichment_generation",
                "alert",
                target_id=identifier,
                metadata={"method": enrichment["method"], "created": created},
            )
        status = 201 if created else 200
        return _success({**enrichment, "created": created}, status)

    @app.post("/api/imports")
    @permission_required("upload_logs")
    def upload_log_import() -> tuple[Response, int]:
        allowed_form_fields = {"run_detections", "default_year"}
        unknown_fields = set(request.form) - allowed_form_fields
        if unknown_fields:
            raise RequestValidationError(
                f"Unsupported form field(s): {', '.join(sorted(unknown_fields))}"
            )
        if set(request.files) - {"file"}:
            raise RequestValidationError("Only one file field named file is supported")
        repeated_form_fields = [
            name for name in request.form if len(request.form.getlist(name)) > 1
        ]
        if repeated_form_fields:
            raise RequestValidationError(
                "Form field(s) must not be repeated: "
                + ", ".join(sorted(repeated_form_fields))
            )
        if len(request.files.getlist("file")) > 1:
            raise RequestValidationError("Only one uploaded file is supported")
        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            raise RequestValidationError("A file upload is required")
        run_detections = _parse_form_boolean("run_detections", True)
        default_year = _parse_default_year()
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            try:
                result = import_log_stream(
                    connection,
                    uploaded.stream,
                    uploaded.filename,
                    run_detections=run_detections,
                    default_year=default_year,
                    max_size_bytes=app.config["MAX_UPLOAD_SIZE_BYTES"],
                )
            except LogUploadTooLargeError as error:
                return _error(str(error), 413)
            except LogImportError as error:
                return _error(str(error), 400)
            audit(
                connection,
                "log_import",
                "import",
                target_id=result["id"],
                metadata={
                    "filename": result["original_filename"],
                    "inserted_events": result["inserted_events"],
                    "rejected_lines": result["rejected_lines"],
                    "alerts_inserted": result["alerts_inserted"],
                },
            )
        return _success(result, 201)

    @app.get("/api/imports")
    @permission_required("view_imports")
    def list_log_imports() -> tuple[Response, int]:
        _validate_allowed_query_parameters({"limit", "status"})
        limit = _validate_limit(_optional_text("limit")) or 50
        status = _normalize_choice(
            _optional_text("status"), "status", IMPORT_STATUSES
        )
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            imports = get_log_imports(connection, limit=limit, status=status)
        return _success(imports)

    @app.get("/api/imports/<import_id>")
    @permission_required("view_imports")
    def log_import_detail(import_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(import_id, "import_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            result = get_log_import(connection, identifier)
        if result is None:
            return _error("Import not found", 404)
        return _success(result)

    @app.get("/api/imports/<import_id>/errors")
    @permission_required("view_imports")
    def log_import_errors(import_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(import_id, "import_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            result = get_log_import(connection, identifier, include_errors=False)
            if result is None:
                return _error("Import not found", 404)
            errors = get_log_import_errors(connection, identifier)
        return _success(errors)

    @app.get("/api/stats")
    @permission_required("view_dashboard")
    def stats() -> tuple[Response, int]:
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            dashboard_stats = get_dashboard_stats(connection)
        return _success(dashboard_stats)

    @app.errorhandler(RequestValidationError)
    def handle_validation_error(
        error: RequestValidationError,
    ) -> tuple[Response, int]:
        return _error(str(error), 400)

    @app.errorhandler(404)
    def handle_unknown_route(error: Exception) -> tuple[Response, int]:
        return _error("Resource not found", 404)

    @app.errorhandler(405)
    def handle_method_not_allowed(error: Exception) -> tuple[Response, int]:
        return _error("Method not allowed", 405)

    @app.errorhandler(413)
    def handle_request_too_large(error: Exception) -> tuple[Response, int]:
        return _error("Uploaded file exceeds the configured size limit", 413)

    @app.errorhandler(Exception)
    def handle_unexpected_error(error: Exception) -> tuple[Response, int]:
        logging.exception("Unhandled API error")
        return _error("Internal server error", 500)

    return app


def _environment_bool(name: str, default: bool = False) -> bool:
    """Parse one optional environment boolean."""
    value = os.environ.get(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be true or false")


def main() -> None:
    """Run the development server from environment configuration."""
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    try:
        port = int(os.environ.get("FLASK_PORT", "5000"))
    except ValueError as error:
        raise ValueError("FLASK_PORT must be an integer") from error
    if not 1 <= port <= 65535:
        raise ValueError("FLASK_PORT must be between 1 and 65535")
    debug = _environment_bool("FLASK_DEBUG", default=False)
    create_app().run(host=host, port=port, debug=debug)


if __name__ == "__main__":
    main()
