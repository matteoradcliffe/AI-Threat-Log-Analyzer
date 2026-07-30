"""Integration tests for the Flask REST API."""

import io
import csv
import json
import os
import secrets
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from werkzeug.datastructures import MultiDict


SRC_DIRECTORY = Path(__file__).resolve().parent.parent / "src"
FIXTURE_DIRECTORY = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(SRC_DIRECTORY))

from api import create_app  # noqa: E402
from auth import format_utc, hash_password, load_auth_config, normalize_username, utc_now  # noqa: E402
from database import (  # noqa: E402
    Alert,
    create_alerts_table,
    create_authentication_tables,
    create_auth_events_table,
    insert_alerts,
    insert_auth_events,
    insert_user,
    open_database,
)
from parser import AuthEvent  # noqa: E402


def make_event(
    number: int,
    minute: int,
    username: str,
    ip_address: str = "192.0.2.10",
    event_type: str = "failed_password",
) -> AuthEvent:
    """Build normalized event evidence for an API test database."""
    event_time = datetime(2026, 7, 11, 9, 0) + timedelta(minutes=minute)
    return {
        "timestamp": event_time.strftime("%b %d %H:%M:%S"),
        "event_timestamp": event_time.isoformat(timespec="seconds"),
        "username": username,
        "ip_address": ip_address,
        "event_type": event_type,
        "is_invalid_user": False,
        "raw_message": f"API test authentication event {number}",
    }


def make_alert(
    alert_type: str,
    severity: str,
    source_ip: str,
    hour: int,
) -> Alert:
    """Build one stored API alert with a distinct detection window."""
    return {
        "alert_type": alert_type,
        "title": f"Test {alert_type}",
        "severity": severity,
        "source_ip": source_ip,
        "event_count": 3,
        "window_start": f"2026-07-11T{hour:02d}:00:00",
        "window_end": f"2026-07-11T{hour:02d}:04:00",
        "description": f"Rule evidence for {alert_type}.",
        "recommendation": "Review the related authentication events.",
    }


class _AuthenticatedClient:
    """Attach the session-bound CSRF header to state-changing test requests."""

    def __init__(self, client: object, csrf_token: str) -> None:
        self._client = client
        self._csrf_token = csrf_token

    def get(self, *args: object, **kwargs: object) -> object:
        return self._client.get(*args, **kwargs)

    def post(self, *args: object, **kwargs: object) -> object:
        headers = dict(kwargs.pop("headers", {}) or {})
        headers.setdefault("X-CSRF-Token", self._csrf_token)
        return self._client.post(*args, headers=headers, **kwargs)

    def patch(self, *args: object, **kwargs: object) -> object:
        headers = dict(kwargs.pop("headers", {}) or {})
        headers.setdefault("X-CSRF-Token", self._csrf_token)
        return self._client.patch(*args, headers=headers, **kwargs)

    def delete(self, *args: object, **kwargs: object) -> object:
        headers = dict(kwargs.pop("headers", {}) or {})
        headers.setdefault("X-CSRF-Token", self._csrf_token)
        return self._client.delete(*args, headers=headers, **kwargs)


class ApiTests(unittest.TestCase):
    """Exercise API reads, filters, writes, validation, stats, and errors."""

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "api.db"
        connection = open_database(self.database_path)
        create_auth_events_table(connection)
        create_alerts_table(connection)
        create_authentication_tables(connection)
        insert_auth_events(
            connection,
            [
                make_event(1, 0, "alice"),
                make_event(2, 1, "bob"),
                make_event(3, 2, "carol"),
                make_event(4, 3, "alice", event_type="accepted_password"),
                make_event(5, 60, "dave", ip_address="198.51.100.20"),
            ],
        )
        insert_alerts(
            connection,
            [
                make_alert("ssh_brute_force", "high", "203.0.113.50", 8),
                make_alert(
                    "invalid_user_enumeration",
                    "medium",
                    "198.51.100.20",
                    9,
                ),
            ],
        )
        self.admin_password = secrets.token_urlsafe(24)
        insert_user(
            connection,
            username="test-admin",
            normalized_username=normalize_username("test-admin"),
            display_name="Test Administrator",
            password_hash=hash_password(
                self.admin_password, load_auth_config({})
            ),
            role="admin",
            now=format_utc(utc_now()),
        )
        insert_user(
            connection,
            username="test-analyst",
            normalized_username=normalize_username("test-analyst"),
            display_name="Test Analyst",
            password_hash=hash_password(
                self.admin_password, load_auth_config({})
            ),
            role="analyst",
            now=format_utc(utc_now()),
        )
        connection.close()

        self.environment = patch.dict(os.environ, {"FRONTEND_ORIGIN": ""})
        self.environment.start()
        self.app = create_app(self.database_path)
        self.app.config["TESTING"] = True
        self.raw_client = self.app.test_client()
        csrf_response = self.raw_client.get("/api/auth/csrf")
        login_csrf = csrf_response.get_json()["data"]["csrf_token"]
        login = self.raw_client.post(
            "/api/auth/login",
            json={"username": "test-admin", "password": self.admin_password},
            headers={"X-CSRF-Token": login_csrf},
        )
        self.assertEqual(login.status_code, 200)
        self.csrf_token = login.get_json()["data"]["csrf_token"]
        self.client = _AuthenticatedClient(self.raw_client, self.csrf_token)

    def tearDown(self) -> None:
        self.environment.stop()
        self.temporary_directory.cleanup()

    def assert_error(self, response: object, status: int) -> None:
        """Verify the standard API error envelope."""
        self.assertEqual(response.status_code, status)
        payload = response.get_json()
        self.assertEqual(payload["success"], False)
        self.assertIsInstance(payload["error"], str)
        self.assertEqual(set(payload), {"success", "error"})

    def test_health_endpoint(self) -> None:
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.get_json(),
            {"success": True, "data": {"status": "ok"}},
        )

    def test_event_listing_and_combined_filtering(self) -> None:
        response = self.client.get("/api/events")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.get_json()["data"]), 5)
        self.assertEqual(response.get_json()["data"][0]["username"], "dave")

        filtered = self.client.get(
            "/api/events",
            query_string={
                "ip": "192.0.2.10",
                "username": "alice",
                "event_type": "failed_login",
                "start_time": "2026-07-11T09:00:00",
                "end_time": "2026-07-11T09:02:00",
                "limit": "1",
            },
        )
        events = filtered.get_json()["data"]
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["username"], "alice")
        self.assertEqual(events[0]["event_type"], "failed_password")

    def test_retrieve_one_event(self) -> None:
        response = self.client.get("/api/events/1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["data"]["id"], 1)
        self.assertEqual(response.get_json()["data"]["username"], "alice")

    def test_missing_event_response(self) -> None:
        self.assert_error(self.client.get("/api/events/999"), 404)

    def test_alert_listing_and_combined_filtering(self) -> None:
        response = self.client.get("/api/alerts")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.get_json()["data"]), 2)
        self.assertEqual(
            response.get_json()["data"][0]["alert_type"],
            "invalid_user_enumeration",
        )
        self.assertEqual(response.get_json()["data"][0]["status"], "open")

        filtered = self.client.get(
            "/api/alerts",
            query_string={
                "severity": "High",
                "alert_type": "brute_force",
                "source_ip": "203.0.113.50",
                "start_time": "2026-07-11T07:59:59",
                "end_time": "2026-07-11T08:05:00",
                "limit": "1",
            },
        )
        alerts = filtered.get_json()["data"]
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["alert_type"], "ssh_brute_force")

    def test_alert_workflow_lifecycle_assignment_and_filtering(self) -> None:
        investigating = self.client.patch(
            "/api/alerts/1/workflow",
            json={
                "status": "investigating",
                "disposition": "inconclusive",
                "assigned_to": "TEST-ANALYST",
            },
        )
        data = investigating.get_json()["data"]
        self.assertEqual(investigating.status_code, 200)
        self.assertEqual(data["status"], "investigating")
        self.assertEqual(data["disposition"], "inconclusive")
        self.assertEqual(data["assigned_to"], "test-analyst")
        self.assertIsNone(data["resolved_at"])

        filtered = self.client.get(
            "/api/alerts",
            query_string={
                "status": "investigating",
                "disposition": "inconclusive",
                "assigned_to": "test-analyst",
            },
        )
        self.assertEqual(
            [alert["id"] for alert in filtered.get_json()["data"]],
            [1],
        )

        resolved = self.client.patch(
            "/api/alerts/1/workflow",
            json={"status": "resolved"},
        ).get_json()["data"]
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(resolved["disposition"], "inconclusive")
        self.assertEqual(resolved["assigned_to"], "test-analyst")
        self.assertIsNotNone(resolved["resolved_at"])

        reopened = self.client.patch(
            "/api/alerts/1/workflow",
            json={"status": "open"},
        ).get_json()["data"]
        self.assertIsNone(reopened["resolved_at"])

    def test_alert_workflow_validation(self) -> None:
        invalid_requests = (
            ("/api/alerts/1/workflow", {}),
            ("/api/alerts/1/workflow", {"status": None}),
            ("/api/alerts/1/workflow", {"status": "closed"}),
            ("/api/alerts/1/workflow", {"disposition": "unknown"}),
            ("/api/alerts/1/workflow", {"assigned_to": ""}),
            ("/api/alerts/1/workflow", {"assigned_to": "missing-user"}),
            ("/api/alerts/999/workflow", {"status": "open"}),
        )
        for url, body in invalid_requests:
            with self.subTest(url=url, body=body):
                expected = 404 if "/999/" in url else 400
                self.assert_error(self.client.patch(url, json=body), expected)

    def test_bulk_alert_workflow_update_and_validation(self) -> None:
        response = self.client.patch(
            "/api/alerts/bulk-workflow",
            json={
                "alert_ids": [1, 2, 1],
                "status": "dismissed",
                "disposition": "false_positive",
                "assigned_to": "test-analyst",
            },
        )
        alerts = response.get_json()["data"]
        self.assertEqual(response.status_code, 200)
        self.assertEqual([alert["id"] for alert in alerts], [1, 2])
        self.assertTrue(all(alert["status"] == "dismissed" for alert in alerts))
        self.assertTrue(
            all(alert["disposition"] == "false_positive" for alert in alerts)
        )
        self.assertTrue(all(alert["resolved_at"] for alert in alerts))

        for body in (
            {"alert_ids": []},
            {"alert_ids": [True], "status": "open"},
            {"alert_ids": [999], "status": "open"},
            {"alert_ids": [1]},
        ):
            with self.subTest(body=body):
                self.assert_error(
                    self.client.patch("/api/alerts/bulk-workflow", json=body),
                    400,
                )

    def test_alert_notes_are_trimmed_returned_and_validated(self) -> None:
        created = self.client.post(
            "/api/alerts/1/notes",
            json={"body": "  Investigated source reputation.  "},
        )
        note = created.get_json()["data"]
        self.assertEqual(created.status_code, 201)
        self.assertEqual(note["body"], "Investigated source reputation.")
        self.assertEqual(note["author_username"], "test-admin")

        detail = self.client.get("/api/alerts/1").get_json()["data"]
        self.assertEqual(len(detail["notes"]), 1)
        self.assertEqual(detail["notes"][0]["id"], note["id"])

        self.assert_error(
            self.client.post("/api/alerts/1/notes", json={"body": "   "}),
            400,
        )
        self.assert_error(
            self.client.post("/api/alerts/999/notes", json={"body": "Evidence"}),
            404,
        )

    def test_alert_exports_are_downloadable_filtered_and_valid(self) -> None:
        connection = open_database(self.database_path)
        connection.execute(
            "UPDATE alerts SET username = ? WHERE id = ?",
            ("=2+3", 1),
        )
        connection.commit()
        connection.close()
        self.client.patch(
            "/api/alerts/1/workflow",
            json={"status": "investigating", "assigned_to": "test-analyst"},
        )
        csv_response = self.client.post(
            "/api/alerts/export",
            json={"format": "csv", "status": "investigating"},
        )
        self.assertEqual(csv_response.status_code, 200)
        self.assertEqual(csv_response.mimetype, "text/csv")
        self.assertIn(
            'attachment; filename="alerts.csv"',
            csv_response.headers["Content-Disposition"],
        )
        csv_rows = list(
            csv.DictReader(io.StringIO(csv_response.get_data(as_text=True)))
        )
        self.assertEqual(len(csv_rows), 1)
        self.assertEqual(csv_rows[0]["id"], "1")
        self.assertEqual(csv_rows[0]["assigned_to"], "test-analyst")
        self.assertEqual(csv_rows[0]["username"], "'=2+3")

        json_response = self.client.post(
            "/api/alerts/export",
            json={"format": "json", "severity": "medium"},
        )
        exported = json.loads(json_response.get_data(as_text=True))
        self.assertEqual(json_response.status_code, 200)
        self.assertEqual(len(exported), 1)
        self.assertEqual(exported[0]["id"], 2)
        self.assertIn(
            'attachment; filename="alerts.json"',
            json_response.headers["Content-Disposition"],
        )

        self.assert_error(
            self.client.post("/api/alerts/export", json={"format": "xml"}),
            400,
        )

    def test_retrieve_one_alert_includes_summary(self) -> None:
        created = self.client.post("/api/alerts/1/summarize")
        self.assertEqual(created.status_code, 201)

        response = self.client.get("/api/alerts/1")
        data = response.get_json()["data"]
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["id"], 1)
        self.assertEqual(data["summary"]["provider"], "local")
        self.assertIn("[Rule-based summary]", data["summary"]["summary"])

    def test_missing_alert_response(self) -> None:
        self.assert_error(self.client.get("/api/alerts/999"), 404)

    def test_stats_endpoint(self) -> None:
        response = self.client.get("/api/stats")
        data = response.get_json()["data"]
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["total_events"], 5)
        self.assertEqual(data["total_alerts"], 2)
        self.assertEqual(data["alerts_by_severity"], {"high": 1, "medium": 1})
        self.assertEqual(data["alerts_by_type"]["ssh_brute_force"], 1)
        self.assertEqual(data["alerts_by_status"], {"open": 2})
        self.assertEqual(data["unassigned_alerts"], 2)
        self.assertEqual(
            data["failed_vs_successful_logins"],
            {"failed": 4, "successful": 1},
        )
        self.assertEqual(
            data["most_active_source_ips"][0],
            {"source_ip": "192.0.2.10", "event_count": 4},
        )

    def test_running_detections_stores_only_new_alerts(self) -> None:
        first = self.client.post("/api/detections/run")
        first_data = first.get_json()["data"]
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first_data["detected_count"], 3)
        self.assertEqual(first_data["inserted_count"], 3)

        second = self.client.post("/api/detections/run")
        second_data = second.get_json()["data"]
        self.assertEqual(second_data["detected_count"], 3)
        self.assertEqual(second_data["inserted_count"], 0)

    def test_detection_route_rejects_unexpected_request_bodies(self) -> None:
        responses = (
            self.client.post(
                "/api/detections/run", data="unexpected", content_type="text/plain"
            ),
            self.client.post(
                "/api/detections/run", data="{", content_type="application/json"
            ),
            self.client.post("/api/detections/run", json={"threshold": 1}),
        )
        for response in responses:
            self.assert_error(response, 400)

    def test_creating_local_summary_defaults_to_local_and_deduplicates(self) -> None:
        first = self.client.post("/api/alerts/1/summarize")
        first_data = first.get_json()["data"]
        self.assertEqual(first.status_code, 201)
        self.assertTrue(first_data["created"])
        self.assertEqual(first_data["provider"], "local")
        self.assertEqual(first_data["model"], "rule-based-v1")

        second = self.client.post(
            "/api/alerts/1/summarize", json={"use_ai": False}
        )
        self.assertEqual(second.status_code, 200)
        self.assertFalse(second.get_json()["data"]["created"])

    @patch("api.create_summary_provider")
    @patch("api.generate_alert_summary", return_value="Mocked AI summary.")
    def test_ai_summary_path_is_fully_mocked(
        self, mocked_generate: object, mocked_provider: object
    ) -> None:
        with patch.dict(
            os.environ,
            {
                "AI_PROVIDER": "openai",
                "AI_MODEL": "test-model",
                "AI_API_KEY": "not-a-real-key",
            },
        ):
            response = self.client.post(
                "/api/alerts/1/summarize", json={"use_ai": True}
            )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["data"]["summary"], "Mocked AI summary.")
        self.assertTrue(mocked_generate.called)
        self.assertTrue(mocked_provider.called)

    def test_missing_ai_configuration_is_a_clear_client_error(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            response = self.client.post(
                "/api/alerts/1/summarize", json={"use_ai": True}
            )
        self.assert_error(response, 400)
        self.assertIn("Missing AI configuration", response.get_json()["error"])

    def test_invalid_query_values_return_consistent_errors(self) -> None:
        requests = (
            "/api/events?limit=0",
            "/api/events?limit=not-a-number",
            "/api/events?event_type=unknown",
            "/api/events?ip=not-an-ip",
            "/api/events?start_time=July-11",
            (
                "/api/events?start_time=2026-07-11T10:00:00"
                "&end_time=2026-07-11T09:00:00"
            ),
            "/api/alerts?severity=low",
            "/api/alerts?alert_type=unknown",
            "/api/alerts?source_ip=invalid",
            "/api/events?unknown=value",
            "/api/events?limit=1&limit=2",
            "/api/alerts?severity=high&severity=medium",
        )
        for url in requests:
            with self.subTest(url=url):
                self.assert_error(self.client.get(url), 400)

    def test_invalid_ids_and_json_bodies_return_consistent_errors(self) -> None:
        self.assert_error(self.client.get("/api/events/not-a-number"), 400)
        self.assert_error(self.client.get("/api/alerts/0"), 400)
        self.assert_error(
            self.client.post(
                "/api/alerts/1/summarize",
                data="{",
                content_type="application/json",
            ),
            400,
        )
        self.assert_error(
            self.client.post("/api/alerts/1/summarize", json=[]),
            400,
        )
        self.assert_error(
            self.client.post(
                "/api/alerts/1/summarize", json={"use_ai": "yes"}
            ),
            400,
        )
        self.assert_error(
            self.client.post(
                "/api/alerts/1/summarize", json={"extra": True}
            ),
            400,
        )

    def test_knowledge_ingestion_search_and_path_rejection(self) -> None:
        empty = self.client.get("/api/knowledge/search?q=password+spraying")
        self.assertEqual(empty.status_code, 200)
        self.assertEqual(empty.get_json()["data"], [])

        ingested = self.client.post("/api/knowledge/ingest")
        self.assertEqual(ingested.status_code, 201)
        self.assertEqual(ingested.get_json()["data"]["inserted"], 6)
        duplicate = self.client.post("/api/knowledge/ingest")
        self.assertEqual(duplicate.status_code, 200)
        self.assertEqual(duplicate.get_json()["data"]["skipped"], 6)

        search = self.client.get(
            "/api/knowledge/search?q=password+spraying&top_k=2"
        )
        self.assertEqual(search.status_code, 200)
        results = search.get_json()["data"]
        self.assertLessEqual(len(results), 2)
        self.assertEqual(results[0]["external_id"], "T1110.003")
        self.assertIn("retrieval_score", results[0])
        self.assertIn("source_url", results[0])

        self.assert_error(
            self.client.post(
                "/api/knowledge/ingest", json={"path": "C:/sensitive"}
            ),
            400,
        )
        self.assert_error(
            self.client.get("/api/knowledge/search?q=test&top_k=21"), 400
        )

    def test_local_enrichment_get_missing_alert_and_missing_knowledge(self) -> None:
        no_enrichment = self.client.get("/api/alerts/1/enrichment")
        self.assertEqual(no_enrichment.status_code, 200)
        self.assertIsNone(no_enrichment.get_json()["data"])
        self.assert_error(self.client.post("/api/alerts/999/enrich"), 404)
        missing_knowledge = self.client.post(
            "/api/alerts/1/enrich", json={"use_ai": False}
        )
        self.assert_error(missing_knowledge, 400)
        self.assertIn("Ingest", missing_knowledge.get_json()["error"])

    def test_local_enrichment_is_stored_deduplicated_and_cited(self) -> None:
        self.client.post("/api/knowledge/ingest")
        created = self.client.post(
            "/api/alerts/1/enrich", json={"use_ai": False}
        )
        self.assertEqual(created.status_code, 201)
        data = created.get_json()["data"]
        self.assertTrue(data["created"])
        self.assertEqual(data["method"], "local")
        self.assertIn("203.0.113.50", data["observed_facts"])
        self.assertTrue(data["investigation_steps"])
        self.assertTrue(data["citations"])
        self.assertIn("retrieval_score", data["citations"][0])

        duplicate = self.client.post(
            "/api/alerts/1/enrich", json={"use_ai": False}
        )
        self.assertEqual(duplicate.status_code, 200)
        self.assertFalse(duplicate.get_json()["data"]["created"])
        retrieved = self.client.get("/api/alerts/1/enrichment")
        self.assertEqual(retrieved.status_code, 200)
        self.assertEqual(retrieved.get_json()["data"]["id"], data["id"])
        detail = self.client.get("/api/alerts/1").get_json()["data"]
        self.assertEqual(detail["enrichment"]["id"], data["id"])

    def test_ai_enrichment_missing_configuration_is_safe(self) -> None:
        self.client.post("/api/knowledge/ingest")
        with patch.dict(os.environ, {}, clear=True):
            response = self.client.post(
                "/api/alerts/1/enrich", json={"use_ai": True}
            )
        self.assert_error(response, 400)
        self.assertIn("Missing AI configuration", response.get_json()["error"])

    def test_multipart_log_upload_history_details_and_errors(self) -> None:
        content = (FIXTURE_DIRECTORY / "mixed_auth.log").read_bytes()
        response = self.client.post(
            "/api/imports",
            data={
                "file": (io.BytesIO(content), "mixed_auth.log"),
                "run_detections": "false",
                "default_year": "2026",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 201)
        result = response.get_json()["data"]
        self.assertEqual(result["parsed_lines"], 2)
        self.assertEqual(result["rejected_lines"], 4)
        self.assertFalse(result["detections_run"])

        history = self.client.get("/api/imports?status=completed&limit=5")
        self.assertEqual(history.status_code, 200)
        self.assertEqual(history.get_json()["data"][0]["id"], result["id"])
        detail = self.client.get(f"/api/imports/{result['id']}")
        self.assertEqual(len(detail.get_json()["data"]["errors"]), 4)
        errors = self.client.get(f"/api/imports/{result['id']}/errors")
        self.assertEqual(len(errors.get_json()["data"]), 4)

    def test_upload_validation_errors_are_consistent(self) -> None:
        self.assert_error(self.client.post("/api/imports"), 400)
        valid = (FIXTURE_DIRECTORY / "valid_auth.log").read_bytes()
        self.assert_error(
            self.client.post(
                "/api/imports",
                data={
                    "file": (io.BytesIO(valid), "valid_auth.log"),
                    "run_detections": "maybe",
                },
                content_type="multipart/form-data",
            ),
            400,
        )
        self.assert_error(
            self.client.post(
                "/api/imports",
                data=MultiDict(
                    [
                        ("file", (io.BytesIO(b"text"), "one.log")),
                        ("file", (io.BytesIO(b"text"), "two.log")),
                    ]
                ),
                content_type="multipart/form-data",
            ),
            400,
        )
        self.assert_error(
            self.client.post(
                "/api/imports",
                data=MultiDict(
                    [
                        ("file", (io.BytesIO(valid), "valid_auth.log")),
                        ("run_detections", "true"),
                        ("run_detections", "false"),
                    ]
                ),
                content_type="multipart/form-data",
            ),
            400,
        )
        self.assert_error(
            self.client.post(
                "/api/imports",
                data={
                    "file": (io.BytesIO(valid), "valid_auth.log"),
                    "default_year": "year",
                },
                content_type="multipart/form-data",
            ),
            400,
        )
        self.assert_error(
            self.client.post(
                "/api/imports",
                data={"file": (io.BytesIO(b""), "empty.log")},
                content_type="multipart/form-data",
            ),
            400,
        )
        self.assert_error(
            self.client.post(
                "/api/imports",
                data={"file": (io.BytesIO(valid), "events.csv")},
                content_type="multipart/form-data",
            ),
            400,
        )

    def test_oversized_upload_missing_import_and_invalid_filters(self) -> None:
        self.app.config["MAX_UPLOAD_SIZE_BYTES"] = 10
        oversized = self.client.post(
            "/api/imports",
            data={"file": (io.BytesIO(b"x" * 11), "large.log")},
            content_type="multipart/form-data",
        )
        self.assert_error(oversized, 413)
        self.assert_error(self.client.get("/api/imports/999"), 404)
        self.assert_error(self.client.get("/api/imports/999/errors"), 404)
        self.assert_error(self.client.get("/api/imports?status=unknown"), 400)
        self.assert_error(self.client.get("/api/imports?limit=0"), 400)

    def test_unknown_routes_use_consistent_json_errors(self) -> None:
        self.assert_error(self.client.get("/api/does-not-exist"), 404)

    def test_cors_is_disabled_by_default_and_exact_when_configured(self) -> None:
        default_response = self.client.get(
            "/api/health", headers={"Origin": "http://localhost:5173"}
        )
        self.assertIsNone(default_response.headers.get("Access-Control-Allow-Origin"))

        with patch.dict(
            os.environ, {"FRONTEND_ORIGIN": "http://localhost:5173"}
        ):
            cors_app = create_app(self.database_path)
        cors_client = cors_app.test_client()
        allowed = cors_client.get(
            "/api/health", headers={"Origin": "http://localhost:5173"}
        )
        rejected = cors_client.get(
            "/api/health", headers={"Origin": "http://malicious.example"}
        )
        self.assertEqual(
            allowed.headers.get("Access-Control-Allow-Origin"),
            "http://localhost:5173",
        )
        self.assertIsNone(rejected.headers.get("Access-Control-Allow-Origin"))


if __name__ == "__main__":
    unittest.main()
