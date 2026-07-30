"""Integration tests for the command-line investigation interface."""

import io
import secrets
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch


SRC_DIRECTORY = Path(__file__).resolve().parent.parent / "src"
FIXTURE_DIRECTORY = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(SRC_DIRECTORY))

from cli import main as cli_main  # noqa: E402
from database import (  # noqa: E402
    Alert,
    create_alert_summaries_table,
    create_alerts_table,
    create_authentication_tables,
    create_auth_events_table,
    get_audit_events,
    get_alert_summary,
    get_alerts,
    get_auth_session_by_id,
    get_user_by_normalized_username,
    insert_auth_session,
    insert_alerts,
    insert_auth_events,
    open_database,
)
from parser import AuthEvent  # noqa: E402


def make_event(
    number: int,
    username: str,
    ip_address: str,
    event_type: str = "failed_password",
) -> AuthEvent:
    """Build a normalized event for CLI filtering."""
    return {
        "timestamp": f"Jul 11 09:15:{number:02d}",
        "event_timestamp": f"2026-07-11T09:15:{number:02d}",
        "username": username,
        "ip_address": ip_address,
        "event_type": event_type,
        "is_invalid_user": False,
        "raw_message": f"CLI test authentication event {number}",
    }


def make_alert(
    alert_type: str,
    severity: str,
    source_ip: str,
    second: int,
) -> Alert:
    """Build a window-aware alert for CLI filtering."""
    return {
        "alert_type": alert_type,
        "title": f"Test {alert_type}",
        "severity": severity,
        "source_ip": source_ip,
        "event_count": 3,
        "window_start": f"2026-07-11T09:15:0{second}",
        "window_end": f"2026-07-11T09:15:0{second + 2}",
        "description": "Test alert.",
        "recommendation": "Review it.",
    }


class CliTests(unittest.TestCase):
    """Exercise CLI parsing, filtering, tables, and detection persistence."""

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "cli.db"
        connection = open_database(self.database_path)
        create_auth_events_table(connection)
        create_alerts_table(connection)
        insert_auth_events(
            connection,
            [
                make_event(1, "alice", "192.0.2.10"),
                make_event(
                    2, "bob", "198.51.100.20", event_type="accepted_password"
                ),
                make_event(3, "carol", "192.0.2.10"),
                make_event(4, "dave", "192.0.2.10"),
            ],
        )
        insert_alerts(
            connection,
            [
                make_alert("ssh_brute_force", "high", "192.0.2.10", 1),
                make_alert("password_spraying", "medium", "198.51.100.20", 4),
            ],
        )
        connection.close()

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def run_cli(self, arguments: list[str]) -> str:
        """Run one successful CLI command and capture standard output."""
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = cli_main(arguments, database_path=self.database_path)
        self.assertEqual(exit_code, 0)
        return output.getvalue()

    def test_cli_event_output(self) -> None:
        output = self.run_cli(["events"])
        self.assertIn("Timestamp", output)
        self.assertIn("Username", output)
        self.assertIn("alice", output)
        self.assertIn("bob", output)

    def test_cli_alert_output(self) -> None:
        output = self.run_cli(["alerts"])
        self.assertIn("Alert Type", output)
        self.assertIn("Window Start", output)
        self.assertIn("ssh_brute_force", output)
        self.assertIn("password_spraying", output)

    def test_invalid_command_handling(self) -> None:
        errors = io.StringIO()
        with redirect_stderr(errors), self.assertRaises(SystemExit) as raised:
            cli_main(["unknown"], database_path=self.database_path)
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("invalid choice", errors.getvalue())

    def test_ip_filtering(self) -> None:
        output = self.run_cli(["events", "--ip", "192.0.2.10"])
        self.assertIn("alice", output)
        self.assertIn("carol", output)
        self.assertNotIn("bob", output)

    def test_username_filtering(self) -> None:
        output = self.run_cli(["events", "--user", "bob"])
        self.assertIn("bob", output)
        self.assertIn("198.51.100.20", output)
        self.assertNotIn("alice", output)

    def test_filter_value_is_not_interpreted_as_sql(self) -> None:
        output = self.run_cli(["events", "--user", "alice' OR 1=1 --"])
        self.assertEqual(output.strip(), "No events found.")

    def test_event_type_filtering(self) -> None:
        output = self.run_cli(["events", "--type", "failed_login"])
        self.assertIn("failed_password", output)
        self.assertIn("alice", output)
        self.assertNotIn("bob", output)

    def test_alert_type_filtering(self) -> None:
        output = self.run_cli(["alerts", "--type", "brute_force"])
        self.assertIn("ssh_brute_force", output)
        self.assertNotIn("password_spraying", output)

    def test_severity_filtering_is_case_insensitive(self) -> None:
        output = self.run_cli(["alerts", "--severity", "High"])
        self.assertIn("ssh_brute_force", output)
        self.assertNotIn("password_spraying", output)

    def test_empty_filter_result_is_friendly(self) -> None:
        output = self.run_cli(["events", "--user", "nobody"])
        self.assertEqual(output.strip(), "No events found.")

    def test_detect_runs_all_rules_and_stores_new_alerts(self) -> None:
        output = self.run_cli(["detect"])
        self.assertIn("Detections complete: 2 alert(s) detected.", output)
        self.assertIn("New alerts stored: 2.", output)

        connection = open_database(self.database_path)
        try:
            self.assertEqual(len(get_alerts(connection)), 4)
        finally:
            connection.close()

    def test_cli_local_summary_is_stored_and_displayed_in_alert_details(self) -> None:
        output = self.run_cli(["summarize", "--alert-id", "1", "--local"])
        self.assertIn("Generated summary for alert 1", output)
        self.assertIn("[Rule-based summary]", output)
        self.assertIn("192.0.2.10", output)

        connection = open_database(self.database_path)
        try:
            create_alert_summaries_table(connection)
            summary = get_alert_summary(
                connection, 1, "local", "rule-based-v1"
            )
            self.assertIsNotNone(summary)
        finally:
            connection.close()

        detail_output = self.run_cli(["alerts", "--id", "1"])
        self.assertIn("Stored summary (local/rule-based-v1)", detail_output)
        self.assertIn("[Rule-based summary]", detail_output)

    def test_cli_local_summary_does_not_duplicate_existing_summary(self) -> None:
        self.run_cli(["summarize", "--alert-id", "1", "--local"])
        output = self.run_cli(["summarize", "--alert-id", "1", "--local"])
        self.assertIn("Existing summary for alert 1", output)

    def test_cli_local_all_summarizes_only_missing_alerts(self) -> None:
        first_output = self.run_cli(["summarize", "--all", "--local"])
        self.assertIn("Summaries generated: 2.", first_output)
        second_output = self.run_cli(["summarize", "--all", "--local"])
        self.assertIn("No alerts need a summary", second_output)

    def test_cli_knowledge_ingest_and_search_display_sources(self) -> None:
        ingestion = self.run_cli(["knowledge", "ingest"])
        self.assertIn("6 inserted", ingestion)
        duplicate = self.run_cli(["knowledge", "ingest"])
        self.assertIn("6 unchanged", duplicate)
        results = self.run_cli(
            [
                "knowledge",
                "search",
                "--query",
                "SSH password spraying",
                "--limit",
                "2",
            ]
        )
        self.assertIn("T1110.003", results)
        self.assertIn("MITRE ATT&CK", results)
        self.assertIn("Score", results)

    def test_cli_local_enrichment_requires_knowledge_and_displays_sources(self) -> None:
        errors = io.StringIO()
        with redirect_stderr(errors):
            exit_code = cli_main(
                ["enrich", "--alert-id", "1", "--local"],
                database_path=self.database_path,
            )
        self.assertEqual(exit_code, 1)
        self.assertIn("Ingest the knowledge base", errors.getvalue())

        self.run_cli(["knowledge", "ingest"])
        output = self.run_cli(["enrich", "--alert-id", "1", "--local"])
        self.assertIn("Created local enrichment for alert 1", output)
        self.assertIn("Observed facts", output)
        self.assertIn("Related MITRE ATT&CK techniques", output)
        self.assertIn("Investigation steps", output)
        self.assertIn("Retrieved sources", output)
        self.assertIn("https://attack.mitre.org", output)

    def test_cli_enrichment_handles_missing_alert_and_ai_configuration(self) -> None:
        self.run_cli(["knowledge", "ingest"])
        missing_alert_errors = io.StringIO()
        with redirect_stderr(missing_alert_errors):
            missing_alert_code = cli_main(
                ["enrich", "--alert-id", "999", "--local"],
                database_path=self.database_path,
            )
        self.assertEqual(missing_alert_code, 1)
        self.assertIn("was not found", missing_alert_errors.getvalue())

        ai_errors = io.StringIO()
        with patch.dict("os.environ", {}, clear=True), redirect_stderr(ai_errors):
            ai_code = cli_main(
                ["enrich", "--alert-id", "1", "--ai"],
                database_path=self.database_path,
            )
        self.assertEqual(ai_code, 1)
        self.assertIn("Missing AI configuration", ai_errors.getvalue())

    def test_cli_log_import_history_and_details(self) -> None:
        path = FIXTURE_DIRECTORY / "mixed_auth.log"
        output = self.run_cli(
            ["import-log", str(path), "--no-detect", "--year", "2026"]
        )
        self.assertIn("Status:           completed", output)
        self.assertIn("Parsed lines:     2", output)
        self.assertIn("Rejected lines:   4", output)
        self.assertIn("Detections run:   no", output)
        history = self.run_cli(["imports"])
        self.assertIn("mixed_auth.log", history)
        detail = self.run_cli(["import-details", "--import-id", "1"])
        self.assertIn("Rejected lines", detail)
        self.assertIn("Malformed timestamp", detail)

    def test_cli_log_import_runs_detections_and_handles_invalid_path(self) -> None:
        path = FIXTURE_DIRECTORY / "valid_auth.log"
        output = self.run_cli(["import-log", str(path)])
        self.assertIn("Detections run:   yes", output)
        self.assertIn("New events:       4", output)
        errors = io.StringIO()
        with redirect_stderr(errors):
            exit_code = cli_main(
                ["import-log", str(FIXTURE_DIRECTORY / "missing.log")],
                database_path=self.database_path,
            )
        self.assertEqual(exit_code, 1)
        self.assertIn("was not found", errors.getvalue())

    def test_cli_ai_summary_reports_missing_configuration(self) -> None:
        errors = io.StringIO()
        with patch.dict("os.environ", {}, clear=True), redirect_stderr(errors):
            exit_code = cli_main(
                ["summarize", "--alert-id", "1"],
                database_path=self.database_path,
            )
        self.assertEqual(exit_code, 1)
        self.assertIn("Missing AI configuration", errors.getvalue())

    def test_cli_creates_and_lists_users_without_exposing_passwords(self) -> None:
        password = f"Runtime-{secrets.token_urlsafe(18)}"
        with patch("cli.getpass.getpass", side_effect=[password, password]):
            output = self.run_cli(
                [
                    "users",
                    "create",
                    "--username",
                    "Admin.One",
                    "--display-name",
                    "Administrator",
                    "--role",
                    "admin",
                ]
            )
        self.assertIn("Created admin user Admin.One", output)
        self.assertNotIn(password, output)
        listed = self.run_cli(["users", "list"])
        self.assertIn("Admin.One", listed)
        self.assertIn("Administrator", listed)
        self.assertNotIn("password", listed.casefold())

        connection = open_database(self.database_path)
        try:
            user = get_user_by_normalized_username(connection, "admin.one")
            self.assertIsNotNone(user)
            self.assertNotEqual(user["password_hash"], password)
            audit = get_audit_events(connection, action="user_creation")
            self.assertEqual(len(audit), 1)
            self.assertNotIn(password, str(audit))
        finally:
            connection.close()

    def test_cli_rejects_case_insensitive_duplicate_and_final_admin_change(
        self,
    ) -> None:
        first_password = f"Runtime-{secrets.token_urlsafe(18)}"
        with patch(
            "cli.getpass.getpass",
            side_effect=[first_password, first_password],
        ):
            self.run_cli(
                [
                    "users",
                    "create",
                    "--username",
                    "RootAdmin",
                    "--display-name",
                    "Root Administrator",
                    "--role",
                    "admin",
                ]
            )

        duplicate_errors = io.StringIO()
        duplicate_password = f"Runtime-{secrets.token_urlsafe(18)}"
        with (
            patch(
                "cli.getpass.getpass",
                side_effect=[duplicate_password, duplicate_password],
            ),
            redirect_stderr(duplicate_errors),
        ):
            code = cli_main(
                [
                    "users",
                    "create",
                    "--username",
                    "rootadmin",
                    "--display-name",
                    "Duplicate",
                    "--role",
                    "viewer",
                ],
                database_path=self.database_path,
            )
        self.assertEqual(code, 1)
        self.assertIn("already exists", duplicate_errors.getvalue())

        demotion_errors = io.StringIO()
        with redirect_stderr(demotion_errors):
            code = cli_main(
                [
                    "users",
                    "set-role",
                    "--username",
                    "RootAdmin",
                    "--role",
                    "analyst",
                ],
                database_path=self.database_path,
            )
        self.assertEqual(code, 1)
        self.assertIn("final active Admin", demotion_errors.getvalue())

    def test_cli_resets_password_and_lists_and_revokes_sessions(self) -> None:
        initial_password = f"Runtime-{secrets.token_urlsafe(18)}"
        with patch(
            "cli.getpass.getpass",
            side_effect=[initial_password, initial_password],
        ):
            self.run_cli(
                [
                    "users",
                    "create",
                    "--username",
                    "sessionuser",
                    "--display-name",
                    "Session User",
                    "--role",
                    "viewer",
                ]
            )
        connection = open_database(self.database_path)
        try:
            create_authentication_tables(connection)
            user = get_user_by_normalized_username(connection, "sessionuser")
            self.assertIsNotNone(user)
            session = insert_auth_session(
                connection,
                user_id=int(user["id"]),
                token_hash=secrets.token_hex(32),
                csrf_token_hash=secrets.token_hex(32),
                now="2026-07-29T18:00:00Z",
                idle_expires_at="2026-07-29T18:30:00Z",
                absolute_expires_at="2026-07-30T06:00:00Z",
                ip_address="127.0.0.1",
                user_agent="CLI integration test",
            )
        finally:
            connection.close()

        listed = self.run_cli(
            ["sessions", "list", "--username", "sessionuser"]
        )
        self.assertIn(str(session["id"]), listed)
        self.assertIn("127.0.0.1", listed)
        revoked = self.run_cli(
            ["sessions", "revoke", "--session-id", str(session["id"])]
        )
        self.assertIn("revoked", revoked)

        next_password = f"Runtime-{secrets.token_urlsafe(18)}"
        with patch(
            "cli.getpass.getpass",
            side_effect=[next_password, next_password],
        ):
            reset = self.run_cli(
                ["users", "reset-password", "--username", "sessionuser"]
            )
        self.assertNotIn(next_password, reset)
        connection = open_database(self.database_path)
        try:
            stored = get_auth_session_by_id(connection, int(session["id"]))
            self.assertIsNotNone(stored)
            self.assertIsNotNone(stored["revoked_at"])
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
