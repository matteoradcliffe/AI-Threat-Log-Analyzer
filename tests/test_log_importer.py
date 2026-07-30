"""Tests for secure log validation, import tracking, and duplicate behavior."""

import io
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path


SRC_DIRECTORY = Path(__file__).resolve().parent.parent / "src"
FIXTURE_DIRECTORY = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(SRC_DIRECTORY))

from database import (  # noqa: E402
    create_log_import_tables,
    get_log_import,
    get_log_import_errors,
    get_log_imports,
    open_database,
)
from log_importer import (  # noqa: E402
    LogImportError,
    LogUploadTooLargeError,
    calculate_file_hash,
    import_log_stream,
)


class LogImporterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.connection = open_database(
            Path(self.temporary_directory.name) / "imports.db"
        )

    def tearDown(self) -> None:
        self.connection.close()
        self.temporary_directory.cleanup()

    def fixture(self, name: str) -> bytes:
        return (FIXTURE_DIRECTORY / name).read_bytes()

    def test_valid_file_ingestion_without_detections(self) -> None:
        content = self.fixture("valid_auth.log")
        result = import_log_stream(
            self.connection,
            io.BytesIO(content),
            "valid_auth.log",
            run_detections=False,
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["total_lines"], 4)
        self.assertEqual(result["parsed_lines"], 4)
        self.assertEqual(result["inserted_events"], 4)
        self.assertEqual(result["duplicate_events"], 0)
        self.assertFalse(result["detections_run"])
        self.assertEqual(result["file_hash"], calculate_file_hash(content))

    def test_mixed_file_isolated_rejected_lines(self) -> None:
        result = import_log_stream(
            self.connection,
            io.BytesIO(self.fixture("mixed_auth.log")),
            "mixed_auth.log",
            run_detections=False,
        )
        self.assertEqual(result["total_lines"], 6)
        self.assertEqual(result["parsed_lines"], 2)
        self.assertEqual(result["rejected_lines"], 4)
        errors = result["errors"]
        self.assertEqual([error["line_number"] for error in errors], [2, 3, 4, 5])
        self.assertIn("Blank line", {error["reason"] for error in errors})
        self.assertIn("Malformed timestamp", {error["reason"] for error in errors})
        self.assertIn("Malformed IP address", {error["reason"] for error in errors})

    def test_completely_invalid_file_completes_without_events(self) -> None:
        # Existing undetected events must not be turned into alerts by an upload
        # that contributes no valid evidence of its own.
        import_log_stream(
            self.connection,
            io.BytesIO(self.fixture("valid_auth.log")),
            "valid_auth.log",
            run_detections=False,
        )
        result = import_log_stream(
            self.connection,
            io.BytesIO(self.fixture("invalid_auth.log")),
            "invalid_auth.log",
            run_detections=True,
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["parsed_lines"], 0)
        self.assertEqual(result["inserted_events"], 0)
        self.assertEqual(result["rejected_lines"], 2)
        self.assertFalse(result["detections_run"])
        self.assertEqual(result["alerts_inserted"], 0)

    def test_empty_binary_oversized_and_unsupported_files_are_recorded(self) -> None:
        cases = (
            (b"", "empty.log", LogImportError),
            (b"valid\x00binary", "binary.log", LogImportError),
            (b"x" * 11, "large.log", LogUploadTooLargeError),
            (b"text", "upload.csv", LogImportError),
        )
        for content, filename, exception_type in cases:
            with self.subTest(filename=filename):
                with self.assertRaises(exception_type):
                    import_log_stream(
                        self.connection,
                        io.BytesIO(content),
                        filename,
                        max_size_bytes=10,
                    )
        imports = get_log_imports(self.connection, limit=10, status="failed")
        self.assertEqual(len(imports), 4)
        self.assertTrue(all(item["error_message"] for item in imports))

    def test_unsupported_encoding_and_utf8_bom(self) -> None:
        with self.assertRaisesRegex(LogImportError, "Unsupported encoding"):
            import_log_stream(
                self.connection, io.BytesIO(b"\xff\xfe\xfd"), "bad.log"
            )
        bom_content = b"\xef\xbb\xbf" + self.fixture("valid_auth.log")
        result = import_log_stream(
            self.connection,
            io.BytesIO(bom_content),
            "bom.log",
            run_detections=False,
        )
        self.assertEqual(result["parsed_lines"], 4)

    def test_duplicate_file_creates_history_without_duplicate_events(self) -> None:
        content = self.fixture("valid_auth.log")
        first = import_log_stream(
            self.connection, io.BytesIO(content), "../../valid_auth.log"
        )
        second = import_log_stream(
            self.connection, io.BytesIO(content), "valid_auth.log"
        )
        self.assertEqual(first["original_filename"], "valid_auth.log")
        self.assertEqual(second["inserted_events"], 0)
        self.assertEqual(second["duplicate_events"], 4)
        self.assertEqual(first["file_hash"], second["file_hash"])
        self.assertEqual(len(get_log_imports(self.connection)), 2)

    def test_optional_detection_execution_stores_new_alert_counts(self) -> None:
        result = import_log_stream(
            self.connection,
            io.BytesIO(self.fixture("valid_auth.log")),
            "valid_auth.log",
            run_detections=True,
        )
        self.assertTrue(result["detections_run"])
        self.assertGreaterEqual(result["alerts_detected"], 1)
        self.assertGreaterEqual(result["alerts_inserted"], 1)

    def test_safe_migration_and_foreign_key_cascade(self) -> None:
        create_log_import_tables(self.connection)
        create_log_import_tables(self.connection)
        result = import_log_stream(
            self.connection,
            io.BytesIO(self.fixture("invalid_auth.log")),
            "invalid_auth.log",
            run_detections=False,
        )
        self.assertEqual(len(get_log_import_errors(self.connection, result["id"])), 2)
        self.connection.execute("DELETE FROM log_imports WHERE id = ?", (result["id"],))
        self.connection.commit()
        self.assertEqual(get_log_import_errors(self.connection, result["id"]), [])
        self.assertIsNone(get_log_import(self.connection, result["id"]))

    def test_invalid_year_and_unsafe_filename_are_rejected_safely(self) -> None:
        with self.assertRaisesRegex(LogImportError, "default_year"):
            import_log_stream(
                self.connection,
                io.BytesIO(self.fixture("valid_auth.log")),
                "valid_auth.log",
                default_year=0,
            )
        with self.assertRaises(LogImportError) as context:
            import_log_stream(
                self.connection,
                io.BytesIO(self.fixture("valid_auth.log")),
                "..",
            )
        self.assertIsNotNone(context.exception.import_id)
        failed = get_log_import(
            self.connection, int(context.exception.import_id or 0)
        )
        self.assertIsNotNone(failed)
        assert failed is not None
        self.assertEqual(failed["original_filename"], "unnamed.log")
        self.assertEqual(failed["status"], "failed")


if __name__ == "__main__":
    unittest.main()
