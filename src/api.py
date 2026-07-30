"""Flask REST API for threat-log events, alerts, detections, and summaries."""

import ipaddress
import logging
import os
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, request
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
    create_auth_events_table,
    create_knowledge_tables,
    create_log_import_tables,
    get_alert_by_id,
    get_alert_enrichment,
    get_alert_summary,
    get_alerts_filtered,
    get_dashboard_stats,
    get_event_by_id,
    get_events_filtered,
    get_log_import,
    get_log_import_errors,
    get_log_imports,
    insert_alert_summary,
    insert_alerts,
    open_database,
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
IMPORT_STATUSES = {"processing", "completed", "failed"}
MAX_LIMIT = 1000
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S"


class RequestValidationError(ValueError):
    """Raised when an API request contains invalid client input."""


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
) -> dict[str, Any]:
    """Build one alert-detail response with stored analyst context."""
    return {**alert, "summary": summary, "enrichment": enrichment}


def _configure_cors(app: Flask) -> None:
    """Enable CORS only for one explicitly configured frontend origin."""
    origin = os.environ.get("FRONTEND_ORIGIN", "").strip()
    if not origin:
        return
    if origin == "*":
        raise ValueError("FRONTEND_ORIGIN must be an explicit origin, not '*'")
    CORS(app, resources={r"/api/*": {"origins": [origin]}})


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
    _configure_cors(app)
    _initialize_database(app.config["DATABASE_PATH"])

    @app.get("/api/health")
    def health() -> tuple[Response, int]:
        return _success({"status": "ok"})

    @app.get("/api/events")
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
    def event_detail(event_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(event_id, "event_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            event = get_event_by_id(connection, identifier)
        if event is None:
            return _error("Event not found", 404)
        return _success(event)

    @app.get("/api/alerts")
    def list_alerts() -> tuple[Response, int]:
        _validate_allowed_query_parameters(
            {
                "severity",
                "alert_type",
                "source_ip",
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
                start_time=start_time,
                end_time=end_time,
                limit=limit,
                newest_first=True,
            )
        return _success(alerts)

    @app.get("/api/alerts/<alert_id>")
    def alert_detail(alert_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(alert_id, "alert_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alert = get_alert_by_id(connection, identifier)
            if alert is None:
                return _error("Alert not found", 404)
            summary = get_alert_summary(connection, identifier)
            enrichment = get_alert_enrichment(connection, identifier)
        return _success(_alert_with_summary(alert, summary, enrichment))

    @app.post("/api/detections/run")
    def run_detections() -> tuple[Response, int]:
        _validate_empty_json_body()
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alerts_by_type = run_all_detections(connection)
            detected_alerts = [
                alert for alerts in alerts_by_type.values() for alert in alerts
            ]
            inserted_count = insert_alerts(connection, detected_alerts)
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
        status = 201 if inserted else 200
        return _success(_summary_response_data(summary, created=inserted), status)

    @app.get("/api/knowledge/search")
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
    def ingest_local_knowledge() -> tuple[Response, int]:
        _validate_empty_json_body()
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            try:
                stats = ingest_knowledge_directory(connection)
            except KnowledgeIngestError as error:
                return _error(str(error), 400)
        return _success(stats, 201 if stats["inserted"] or stats["updated"] else 200)

    @app.get("/api/alerts/<alert_id>/enrichment")
    def get_enrichment(alert_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(alert_id, "alert_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            alert = get_alert_by_id(connection, identifier)
            if alert is None:
                return _error("Alert not found", 404)
            enrichment = get_alert_enrichment(connection, identifier)
        return _success(enrichment)

    @app.post("/api/alerts/<alert_id>/enrich")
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
        status = 201 if created else 200
        return _success({**enrichment, "created": created}, status)

    @app.post("/api/imports")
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
        return _success(result, 201)

    @app.get("/api/imports")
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
    def log_import_detail(import_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(import_id, "import_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            result = get_log_import(connection, identifier)
        if result is None:
            return _error("Import not found", 404)
        return _success(result)

    @app.get("/api/imports/<import_id>/errors")
    def log_import_errors(import_id: str) -> tuple[Response, int]:
        identifier = _validate_positive_id(import_id, "import_id")
        with closing(open_database(app.config["DATABASE_PATH"])) as connection:
            result = get_log_import(connection, identifier, include_errors=False)
            if result is None:
                return _error("Import not found", 404)
            errors = get_log_import_errors(connection, identifier)
        return _success(errors)

    @app.get("/api/stats")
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
