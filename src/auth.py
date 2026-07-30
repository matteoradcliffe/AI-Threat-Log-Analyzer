"""Authentication, authorization, password, session, and audit safeguards."""

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Mapping

from werkzeug.security import check_password_hash, generate_password_hash

from database import (
    AuthSessionRecord,
    UserRecord,
    get_auth_session_by_token_hash,
    get_user_by_id,
    get_user_by_normalized_username,
    insert_auth_session,
    record_login_failure,
    record_login_success,
    revoke_auth_session,
    update_session_activity,
)


ROLES = {"viewer", "analyst", "admin"}
VIEW_PERMISSIONS = {
    "view_dashboard",
    "view_events",
    "view_alerts",
    "view_imports",
    "view_summaries",
    "view_enrichments",
    "search_knowledge",
    "manage_own_account",
}
ANALYST_PERMISSIONS = VIEW_PERMISSIONS | {
    "upload_logs",
    "run_detections",
    "triage_alerts",
    "generate_summaries",
    "generate_enrichments",
    "ingest_knowledge",
}
ADMIN_PERMISSIONS = ANALYST_PERMISSIONS | {
    "manage_users",
    "manage_all_sessions",
    "view_audit_logs",
}
ROLE_PERMISSIONS = {
    "viewer": frozenset(VIEW_PERMISSIONS),
    "analyst": frozenset(ANALYST_PERMISSIONS),
    "admin": frozenset(ADMIN_PERMISSIONS),
}

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
COOKIE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SECRET_METADATA_TERMS = {
    "password",
    "password_hash",
    "token",
    "token_hash",
    "csrf",
    "csrf_token",
    "csrf_token_hash",
    "api_key",
    "cookie",
    "authorization",
}
PASSWORD_HASH_METHOD = "scrypt"
GENERIC_LOGIN_ERROR = "Invalid username or password"
_DUMMY_PASSWORD_HASH = generate_password_hash(
    "constant-time-invalid-login-placeholder", method=PASSWORD_HASH_METHOD
)
_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class AuthenticationError(ValueError):
    """Base class for safe authentication failures."""


class InvalidCredentialsError(AuthenticationError):
    """Raised for every invalid login without revealing the cause."""


class SessionInvalidError(AuthenticationError):
    """Raised when a cookie does not identify a usable server session."""


class AuthorizationError(PermissionError):
    """Raised when an authenticated role lacks a permission."""


class PasswordValidationError(ValueError):
    """Raised when a password violates configured bounds."""


class UserValidationError(ValueError):
    """Raised when user-facing identity fields are unsafe."""


@dataclass(frozen=True)
class AuthConfig:
    """Validated authentication and cookie configuration."""

    min_password_length: int = 12
    max_password_length: int = 256
    login_max_attempts: int = 5
    account_lockout_minutes: int = 15
    session_idle_minutes: int = 30
    session_absolute_hours: int = 12
    session_cookie_name: str = "threat_analyzer_session"
    cookie_secure: bool = False
    cookie_samesite: str = "Lax"

    @property
    def preauth_cookie_name(self) -> str:
        return f"{self.session_cookie_name}_preauth"


@dataclass(frozen=True)
class CreatedSession:
    """Raw browser credentials returned only at session creation."""

    record: AuthSessionRecord
    session_token: str
    csrf_token: str


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime(_TIMESTAMP_FORMAT)


def parse_utc(value: str) -> datetime:
    return datetime.strptime(value, _TIMESTAMP_FORMAT).replace(tzinfo=timezone.utc)


def _environment_int(
    environ: Mapping[str, str], name: str, default: int, minimum: int, maximum: int
) -> int:
    raw = environ.get(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as error:
        raise ValueError(f"{name} must be an integer") from error
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _environment_bool(
    environ: Mapping[str, str], name: str, default: bool
) -> bool:
    raw = environ.get(name)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be true or false")


def load_auth_config(environ: Mapping[str, str] | None = None) -> AuthConfig:
    """Load bounded authentication settings and reject unsafe combinations."""
    values = environ if environ is not None else os.environ
    minimum = _environment_int(values, "MIN_PASSWORD_LENGTH", 12, 10, 128)
    maximum = _environment_int(values, "MAX_PASSWORD_LENGTH", 256, 64, 1024)
    if minimum > maximum:
        raise ValueError("MIN_PASSWORD_LENGTH must not exceed MAX_PASSWORD_LENGTH")
    cookie_name = values.get(
        "SESSION_COOKIE_NAME", "threat_analyzer_session"
    ).strip()
    if not COOKIE_NAME_PATTERN.fullmatch(cookie_name):
        raise ValueError(
            "SESSION_COOKIE_NAME must contain only letters, numbers, '_' or '-'"
        )
    secure = _environment_bool(values, "COOKIE_SECURE", False)
    same_site = values.get("COOKIE_SAMESITE", "Lax").strip().title()
    if same_site not in {"Lax", "Strict", "None"}:
        raise ValueError("COOKIE_SAMESITE must be Lax, Strict, or None")
    if same_site == "None" and not secure:
        raise ValueError("COOKIE_SAMESITE=None requires COOKIE_SECURE=true")
    return AuthConfig(
        min_password_length=minimum,
        max_password_length=maximum,
        login_max_attempts=_environment_int(
            values, "LOGIN_MAX_ATTEMPTS", 5, 2, 20
        ),
        account_lockout_minutes=_environment_int(
            values, "ACCOUNT_LOCKOUT_MINUTES", 15, 1, 1440
        ),
        session_idle_minutes=_environment_int(
            values, "SESSION_IDLE_MINUTES", 30, 1, 1440
        ),
        session_absolute_hours=_environment_int(
            values, "SESSION_ABSOLUTE_HOURS", 12, 1, 720
        ),
        session_cookie_name=cookie_name,
        cookie_secure=secure,
        cookie_samesite=same_site,
    )


def normalize_username(username: str) -> str:
    """Validate and case-fold one login identifier."""
    if not isinstance(username, str):
        raise UserValidationError("username must be text")
    clean = username.strip()
    if not USERNAME_PATTERN.fullmatch(clean):
        raise UserValidationError(
            "username must be 3-64 characters using letters, numbers, '.', '_' or '-'"
        )
    return clean.casefold()


def validate_display_name(display_name: str) -> str:
    if not isinstance(display_name, str):
        raise UserValidationError("display_name must be text")
    clean = display_name.strip()
    if not 1 <= len(clean) <= 100:
        raise UserValidationError("display_name must be between 1 and 100 characters")
    if any(ord(character) < 32 for character in clean):
        raise UserValidationError("display_name contains unsupported characters")
    return clean


def validate_role(role: str) -> str:
    if not isinstance(role, str) or role.strip().lower() not in ROLES:
        raise UserValidationError(
            f"role must be one of: {', '.join(sorted(ROLES))}"
        )
    return role.strip().lower()


def validate_password(password: str, config: AuthConfig) -> str:
    if not isinstance(password, str):
        raise PasswordValidationError("password must be text")
    if len(password) < config.min_password_length:
        raise PasswordValidationError(
            f"password must contain at least {config.min_password_length} characters"
        )
    if len(password) > config.max_password_length:
        raise PasswordValidationError(
            f"password must contain at most {config.max_password_length} characters"
        )
    return password


def hash_password(password: str, config: AuthConfig) -> str:
    """Validate and hash a password using Werkzeug's maintained scrypt support."""
    return generate_password_hash(
        validate_password(password, config), method=PASSWORD_HASH_METHOD
    )


def verify_password(password_hash: str, password: str, config: AuthConfig) -> bool:
    """Bound attacker-controlled input before invoking the password hasher."""
    if not isinstance(password, str) or len(password) > config.max_password_length:
        return False
    try:
        return check_password_hash(password_hash, password)
    except (ValueError, TypeError):
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_opaque_token() -> str:
    return secrets.token_urlsafe(32)


def public_user(user: UserRecord) -> dict[str, object]:
    """Serialize only fields safe for authenticated clients."""
    role = user["role"]
    return {
        "id": user["id"],
        "username": user["username"],
        "display_name": user["display_name"],
        "role": role,
        "is_active": user["is_active"],
        "last_login_at": user["last_login_at"],
        "created_at": user["created_at"],
        "updated_at": user["updated_at"],
        "permissions": sorted(ROLE_PERMISSIONS.get(role, ())),
    }


def public_session(
    session: AuthSessionRecord, current_session_id: int | None = None
) -> dict[str, object]:
    return {
        "id": session["id"],
        "user_id": session["user_id"],
        "created_at": session["created_at"],
        "last_seen_at": session["last_seen_at"],
        "idle_expires_at": session["idle_expires_at"],
        "absolute_expires_at": session["absolute_expires_at"],
        "revoked_at": session["revoked_at"],
        "ip_address": session["ip_address"],
        "user_agent": session["user_agent"],
        "is_current": session["id"] == current_session_id,
    }


def has_permission(user: UserRecord, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(user["role"], ())


def require_permission(user: UserRecord, permission: str) -> None:
    if not has_permission(user, permission):
        raise AuthorizationError("You do not have permission to perform this action")


def create_session(
    connection: sqlite3.Connection,
    user: UserRecord,
    config: AuthConfig,
    *,
    ip_address: str,
    user_agent: str,
    now: datetime | None = None,
) -> CreatedSession:
    issued_at = now or utc_now()
    session_token = new_opaque_token()
    csrf_token = new_opaque_token()
    record = insert_auth_session(
        connection,
        user_id=user["id"],
        token_hash=hash_token(session_token),
        csrf_token_hash=hash_token(csrf_token),
        now=format_utc(issued_at),
        idle_expires_at=format_utc(
            issued_at + timedelta(minutes=config.session_idle_minutes)
        ),
        absolute_expires_at=format_utc(
            issued_at + timedelta(hours=config.session_absolute_hours)
        ),
        ip_address=safe_ip_address(ip_address),
        user_agent=safe_user_agent(user_agent),
    )
    return CreatedSession(record, session_token, csrf_token)


def authenticate_user(
    connection: sqlite3.Connection,
    username: str,
    password: str,
    config: AuthConfig,
    *,
    now: datetime | None = None,
) -> UserRecord:
    """Authenticate without revealing username existence, status, or lockout."""
    attempted_at = now or utc_now()
    try:
        normalized = normalize_username(username)
    except UserValidationError:
        normalized = ""
    user = (
        get_user_by_normalized_username(connection, normalized)
        if normalized
        else None
    )
    candidate_hash = user["password_hash"] if user else _DUMMY_PASSWORD_HASH
    password_valid = verify_password(candidate_hash, password, config)
    if user is None:
        raise InvalidCredentialsError(GENERIC_LOGIN_ERROR)

    locked = (
        user["locked_until"] is not None
        and parse_utc(user["locked_until"]) > attempted_at
    )
    if not password_valid or not user["is_active"] or locked:
        if user["is_active"] and not locked:
            failures = user["failed_login_count"] + 1
            locked_until = None
            if failures >= config.login_max_attempts:
                locked_until = format_utc(
                    attempted_at
                    + timedelta(minutes=config.account_lockout_minutes)
                )
            record_login_failure(
                connection,
                user["id"],
                failed_count=failures,
                locked_until=locked_until,
                now=format_utc(attempted_at),
            )
        raise InvalidCredentialsError(GENERIC_LOGIN_ERROR)

    record_login_success(connection, user["id"], format_utc(attempted_at))
    refreshed = get_user_by_id(connection, user["id"])
    if refreshed is None:
        raise InvalidCredentialsError(GENERIC_LOGIN_ERROR)
    return refreshed


def resolve_session(
    connection: sqlite3.Connection,
    raw_token: str | None,
    config: AuthConfig,
    *,
    now: datetime | None = None,
) -> tuple[UserRecord, AuthSessionRecord]:
    """Resolve and refresh a valid active session or revoke an invalid one."""
    if not raw_token or len(raw_token) > 256:
        raise SessionInvalidError("Authentication required")
    current_time = now or utc_now()
    session = get_auth_session_by_token_hash(connection, hash_token(raw_token))
    if session is None or session["revoked_at"] is not None:
        raise SessionInvalidError("Authentication required")
    if (
        parse_utc(session["idle_expires_at"]) <= current_time
        or parse_utc(session["absolute_expires_at"]) <= current_time
    ):
        revoke_auth_session(connection, session["id"], format_utc(current_time))
        raise SessionInvalidError("Session expired")
    user = get_user_by_id(connection, session["user_id"])
    if user is None or not user["is_active"]:
        revoke_auth_session(connection, session["id"], format_utc(current_time))
        raise SessionInvalidError("Authentication required")
    absolute_expiry = parse_utc(session["absolute_expires_at"])
    idle_expiry = min(
        current_time + timedelta(minutes=config.session_idle_minutes),
        absolute_expiry,
    )
    update_session_activity(
        connection,
        session["id"],
        now=format_utc(current_time),
        idle_expires_at=format_utc(idle_expiry),
    )
    session["last_seen_at"] = format_utc(current_time)
    session["idle_expires_at"] = format_utc(idle_expiry)
    return user, session


def verify_csrf_token(session: AuthSessionRecord, supplied_token: str | None) -> bool:
    if not supplied_token or len(supplied_token) > 256:
        return False
    return hmac.compare_digest(
        session["csrf_token_hash"], hash_token(supplied_token)
    )


def safe_ip_address(value: str | None) -> str:
    return (value or "unknown").strip()[:45] or "unknown"


def safe_user_agent(value: str | None) -> str:
    clean = "".join(
        character if ord(character) >= 32 else " " for character in (value or "")
    )
    return clean.strip()[:256] or "unknown"


def sanitize_audit_metadata(
    metadata: Mapping[str, object] | None,
) -> dict[str, object]:
    """Drop secret-like keys and bound inert audit values."""
    safe: dict[str, object] = {}
    for key, value in (metadata or {}).items():
        normalized_key = str(key).strip().lower()
        if not normalized_key or normalized_key in SECRET_METADATA_TERMS:
            continue
        if any(term in normalized_key for term in SECRET_METADATA_TERMS):
            continue
        if isinstance(value, bool) or value is None:
            safe[normalized_key] = value
        elif isinstance(value, (int, float)):
            safe[normalized_key] = value
        else:
            safe[normalized_key] = str(value)[:300]
    return safe
