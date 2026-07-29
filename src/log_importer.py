"""Secure, reusable ingestion service for uploaded SSH authentication logs."""

import hashlib
import sqlite3
from pathlib import Path, PurePath
from typing import BinaryIO

from database import (
    LogImport,
    complete_log_import,
    create_alerts_table,
    create_auth_events_table,
    create_log_import,
    create_log_import_tables,
    fail_log_import,
    get_log_import,
    insert_alerts,
    insert_auth_events,
    insert_log_import_errors,
)
from detector import run_all_detections
from parser import AuthEvent, parse_auth_log_line_with_reason
from time_utils import DEFAULT_LOG_YEAR


DEFAULT_MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024
SUPPORTED_EXTENSIONS = {".log", ".txt"}


class LogImportError(ValueError):
    """A safe import failure that may reference its tracked attempt."""

    def __init__(self, message: str, *, import_id: int | None = None) -> None:
        super().__init__(message)
        self.import_id = import_id


class LogUploadTooLargeError(LogImportError):
    """Raised when uploaded bytes exceed the configured maximum."""


def calculate_file_hash(content: bytes) -> str:
    """Return the SHA-256 digest used to identify identical uploads."""
    return hashlib.sha256(content).hexdigest()


def sanitize_original_filename(filename: str) -> str:
    """Keep only a display basename; uploaded names are never filesystem paths."""
    cleaned = PurePath(filename.replace("\\", "/")).name.strip()
    if not cleaned or cleaned in {".", ".."}:
        raise LogImportError("A valid filename is required")
    return cleaned


def validate_log_file(
    filename: str,
    content: bytes,
    *,
    max_size_bytes: int = DEFAULT_MAX_UPLOAD_SIZE_BYTES,
) -> tuple[str, str]:
    """Validate extension, size, binary indicators, and strict UTF-8 content."""
    safe_filename = sanitize_original_filename(filename)
    if Path(safe_filename).suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise LogImportError("Only .log and .txt files are supported")
    if max_size_bytes < 1:
        raise ValueError("max_size_bytes must be positive")
    if len(content) > max_size_bytes:
        raise LogUploadTooLargeError(
            f"File exceeds the {max_size_bytes // (1024 * 1024)} MB upload limit"
        )
    if not content:
        raise LogImportError("Uploaded file is empty")
    if b"\x00" in content:
        raise LogImportError("Binary files are not supported")
    control_bytes = sum(
        byte < 32 and byte not in {9, 10, 13} for byte in content
    )
    if control_bytes / len(content) > 0.05:
        raise LogImportError("Binary files are not supported")
    try:
        decoded = content.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as error:
        raise LogImportError(
            "Unsupported encoding; upload UTF-8 or UTF-8 with BOM"
        ) from error
    if not decoded.strip():
        raise LogImportError("Uploaded file is empty")
    return safe_filename, decoded


def _read_limited(stream: BinaryIO, maximum: int) -> bytes:
    content = stream.read(maximum + 1)
    if not isinstance(content, bytes):
        raise LogImportError("Uploaded content must be binary data")
    return content


def import_log_stream(
    connection: sqlite3.Connection,
    stream: BinaryIO,
    original_filename: str,
    *,
    run_detections: bool = True,
    default_year: int = DEFAULT_LOG_YEAR,
    max_size_bytes: int = DEFAULT_MAX_UPLOAD_SIZE_BYTES,
) -> LogImport:
    """Validate and import an in-memory stream without retaining uploaded bytes."""
    if not 1 <= default_year <= 9999:
        raise LogImportError("default_year must be between 1 and 9999")
    create_auth_events_table(connection)
    create_alerts_table(connection)
    create_log_import_tables(connection)
    content = _read_limited(stream, max_size_bytes)
    try:
        safe_filename = sanitize_original_filename(original_filename)
    except LogImportError:
        safe_filename = "unnamed.log"
    import_id = create_log_import(
        connection,
        safe_filename,
        calculate_file_hash(content),
        len(content),
    )
    try:
        safe_filename, decoded = validate_log_file(
            original_filename,
            content,
            max_size_bytes=max_size_bytes,
        )
        if safe_filename != original_filename:
            connection.execute(
                "UPDATE log_imports SET original_filename = ? WHERE id = ?",
                (safe_filename, import_id),
            )
            connection.commit()

        lines = decoded.splitlines()
        events: list[AuthEvent] = []
        rejected: list[tuple[int, str, str]] = []
        for line_number, line in enumerate(lines, start=1):
            event, reason = parse_auth_log_line_with_reason(line, default_year)
            if event is None:
                rejected.append(
                    (
                        line_number,
                        line,
                        reason or "Unsupported authentication log entry",
                    )
                )
            else:
                events.append(event)

        inserted_events = insert_auth_events(connection, events)
        duplicate_events = len(events) - inserted_events
        if rejected:
            insert_log_import_errors(connection, import_id, rejected)

        alerts_detected = 0
        alerts_inserted = 0
        detections_executed = run_detections and bool(events)
        if detections_executed:
            alerts_by_type = run_all_detections(connection)
            detected_alerts = [
                alert for alerts in alerts_by_type.values() for alert in alerts
            ]
            alerts_detected = len(detected_alerts)
            alerts_inserted = insert_alerts(connection, detected_alerts)

        complete_log_import(
            connection,
            import_id,
            total_lines=len(lines),
            parsed_lines=len(events),
            rejected_lines=len(rejected),
            inserted_events=inserted_events,
            duplicate_events=duplicate_events,
            detections_run=detections_executed,
            alerts_detected=alerts_detected,
            alerts_inserted=alerts_inserted,
        )
    except LogImportError as error:
        fail_log_import(connection, import_id, str(error))
        error.import_id = import_id
        raise
    except Exception:
        fail_log_import(connection, import_id, "Import failed during processing")
        raise

    result = get_log_import(connection, import_id)
    if result is None:
        raise RuntimeError("Import result storage failed")
    return result


def import_log_file(
    connection: sqlite3.Connection,
    path: str | Path,
    *,
    run_detections: bool = True,
    default_year: int = DEFAULT_LOG_YEAR,
    max_size_bytes: int = DEFAULT_MAX_UPLOAD_SIZE_BYTES,
) -> LogImport:
    """Import a CLI-selected local file through the shared stream workflow."""
    selected = Path(path)
    if not selected.is_file():
        raise LogImportError(f"Log file was not found: {selected}")
    try:
        with selected.open("rb") as stream:
            return import_log_stream(
                connection,
                stream,
                selected.name,
                run_detections=run_detections,
                default_year=default_year,
                max_size_bytes=max_size_bytes,
            )
    except OSError as error:
        raise LogImportError(f"Could not read log file: {selected.name}") from error


def get_import_result(
    connection: sqlite3.Connection, import_id: int
) -> LogImport | None:
    """Return a stored import result through the service boundary."""
    return get_log_import(connection, import_id)
