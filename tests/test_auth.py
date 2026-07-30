"""Authentication, authorization, session, CSRF, and audit security tests."""

import os
import secrets
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch


SRC_DIRECTORY = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC_DIRECTORY))

from api import create_app  # noqa: E402
from auth import (  # noqa: E402
    format_utc,
    hash_password,
    hash_token,
    load_auth_config,
    normalize_username,
    public_user,
    sanitize_audit_metadata,
    utc_now,
    validate_password,
    verify_password,
)
from database import (  # noqa: E402
    create_authentication_tables,
    get_audit_events,
    get_auth_session_by_token_hash,
    get_auth_sessions_for_user,
    get_user_by_id,
    get_user_by_normalized_username,
    insert_user,
    open_database,
)


class AuthenticationTests(unittest.TestCase):
    """Exercise the complete authentication security boundary."""

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "auth.db"
        self.environment = patch.dict(
            os.environ,
            {
                "FRONTEND_ORIGIN": "",
                "LOGIN_MAX_ATTEMPTS": "3",
                "ACCOUNT_LOCKOUT_MINUTES": "5",
                "SESSION_IDLE_MINUTES": "30",
                "SESSION_ABSOLUTE_HOURS": "12",
            },
            clear=False,
        )
        self.environment.start()
        self.config = load_auth_config()
        self.password = secrets.token_urlsafe(24)
        self.second_password = secrets.token_urlsafe(24)
        with closing(open_database(self.database_path)) as connection:
            create_authentication_tables(connection)
            self.admin = self.create_user(
                connection, "SecurityAdmin", "Security Admin", "admin"
            )
            self.viewer = self.create_user(
                connection, "ReadOnlyUser", "Read Only", "viewer"
            )
            self.analyst = self.create_user(
                connection, "SOCAnalyst", "SOC Analyst", "analyst"
            )
        self.app = create_app(self.database_path)
        self.app.config["TESTING"] = True

    def tearDown(self) -> None:
        self.environment.stop()
        self.temporary_directory.cleanup()

    def create_user(
        self,
        connection: sqlite3.Connection,
        username: str,
        display_name: str,
        role: str,
    ) -> dict[str, object]:
        return insert_user(
            connection,
            username=username,
            normalized_username=normalize_username(username),
            display_name=display_name,
            password_hash=hash_password(self.password, self.config),
            role=role,
            now=format_utc(utc_now()),
        )

    def login(
        self,
        username: str,
        password: str | None = None,
        *,
        client: object | None = None,
    ) -> tuple[object, str]:
        selected = client or self.app.test_client()
        csrf = selected.get("/api/auth/csrf").get_json()["data"]["csrf_token"]
        response = selected.post(
            "/api/auth/login",
            json={"username": username, "password": password or self.password},
            headers={"X-CSRF-Token": csrf},
        )
        return response, csrf

    def authenticated_client(
        self,
        username: str = "SecurityAdmin",
        password: str | None = None,
    ) -> tuple[object, str]:
        client = self.app.test_client()
        response, _ = self.login(username, password, client=client)
        self.assertEqual(response.status_code, 200)
        return client, response.get_json()["data"]["csrf_token"]

    def test_password_hashing_configuration_and_public_user_are_safe(self) -> None:
        password_hash = hash_password(self.password, self.config)
        self.assertTrue(password_hash.startswith("scrypt:"))
        self.assertNotIn(self.password, password_hash)
        self.assertTrue(verify_password(password_hash, self.password, self.config))
        self.assertFalse(
            verify_password(password_hash, self.second_password, self.config)
        )
        public = public_user(self.admin)
        self.assertNotIn("password_hash", public)
        self.assertNotIn("failed_login_count", public)
        self.assertIn("manage_users", public["permissions"])
        self.assertIn("triage_alerts", public["permissions"])

        with self.assertRaisesRegex(ValueError, "MIN_PASSWORD_LENGTH"):
            load_auth_config(
                {
                    "MIN_PASSWORD_LENGTH": "80",
                    "MAX_PASSWORD_LENGTH": "64",
                }
            )
        with self.assertRaisesRegex(ValueError, "requires COOKIE_SECURE"):
            load_auth_config({"COOKIE_SAMESITE": "None", "COOKIE_SECURE": "false"})
        with self.assertRaisesRegex(ValueError, "at least"):
            validate_password("short", self.config)

    def test_usernames_are_case_insensitive_and_parameterized(self) -> None:
        with closing(open_database(self.database_path)) as connection:
            found = get_user_by_normalized_username(
                connection, normalize_username("securityadmin")
            )
            self.assertEqual(found["id"], self.admin["id"])
            with self.assertRaises(sqlite3.IntegrityError):
                self.create_user(
                    connection, "SECURITYADMIN", "Duplicate", "viewer"
                )
        client, csrf = self.authenticated_client()
        injection = client.post(
            "/api/users",
            json={
                "username": "admin' OR 1=1--",
                "display_name": "<script>alert(1)</script>",
                "password": self.second_password,
                "role": "admin",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(injection.status_code, 400)

    def test_login_is_generic_and_inactive_users_cannot_login(self) -> None:
        wrong, _ = self.login("SecurityAdmin", self.second_password)
        missing, _ = self.login("NobodyHere", self.second_password)
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(missing.status_code, 401)
        self.assertEqual(wrong.get_json()["error"], missing.get_json()["error"])

        admin_client, csrf = self.authenticated_client()
        deactivated = admin_client.post(
            f"/api/users/{self.viewer['id']}/deactivate",
            json={},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(deactivated.status_code, 200)
        inactive, _ = self.login("ReadOnlyUser")
        self.assertEqual(inactive.status_code, 401)

    def test_lockout_occurs_after_configured_failures(self) -> None:
        for _ in range(3):
            response, _ = self.login("SOCAnalyst", self.second_password)
            self.assertEqual(response.status_code, 401)
        locked, _ = self.login("SOCAnalyst", self.password)
        self.assertEqual(locked.status_code, 401)
        with closing(open_database(self.database_path)) as connection:
            user = get_user_by_id(connection, int(self.analyst["id"]))
            self.assertIsNotNone(user["locked_until"])
            actions = [
                event["action"] for event in get_audit_events(connection, limit=20)
            ]
        self.assertIn("account_lockout", actions)

    def test_session_token_is_hashed_and_fixation_is_prevented(self) -> None:
        client = self.app.test_client()
        client.set_cookie(self.config.session_cookie_name, "attacker-fixed-token")
        response, _ = self.login("SecurityAdmin", client=client)
        self.assertEqual(response.status_code, 200)
        raw_cookie = client.get_cookie(self.config.session_cookie_name).value
        self.assertNotEqual(raw_cookie, "attacker-fixed-token")
        with closing(open_database(self.database_path)) as connection:
            stored = get_auth_session_by_token_hash(
                connection, hash_token(raw_cookie)
            )
            self.assertIsNotNone(stored)
            self.assertNotEqual(stored["token_hash"], raw_cookie)
            self.assertNotEqual(
                stored["csrf_token_hash"],
                response.get_json()["data"]["csrf_token"],
            )

    def test_logout_revokes_session_and_reuse_fails(self) -> None:
        client, csrf = self.authenticated_client()
        raw_cookie = client.get_cookie(self.config.session_cookie_name).value
        logout = client.post(
            "/api/auth/logout", headers={"X-CSRF-Token": csrf}
        )
        self.assertEqual(logout.status_code, 200)
        client.set_cookie(self.config.session_cookie_name, raw_cookie)
        self.assertEqual(client.get("/api/auth/me").status_code, 401)

    def test_idle_absolute_tampered_and_malformed_sessions_are_rejected(self) -> None:
        client, _ = self.authenticated_client()
        raw_cookie = client.get_cookie(self.config.session_cookie_name).value
        with closing(open_database(self.database_path)) as connection:
            stored = get_auth_session_by_token_hash(
                connection, hash_token(raw_cookie)
            )
            connection.execute(
                "UPDATE auth_sessions SET idle_expires_at = ? WHERE id = ?",
                (
                    format_utc(utc_now() - timedelta(seconds=1)),
                    stored["id"],
                ),
            )
            connection.commit()
        self.assertEqual(client.get("/api/auth/me").status_code, 401)
        client.set_cookie(self.config.session_cookie_name, "tampered")
        self.assertEqual(client.get("/api/auth/me").status_code, 401)
        client.set_cookie(self.config.session_cookie_name, "x" * 500)
        self.assertEqual(client.get("/api/auth/me").status_code, 401)

    def test_csrf_is_session_bound_and_gets_do_not_require_it(self) -> None:
        first, first_csrf = self.authenticated_client()
        second, second_csrf = self.authenticated_client()
        self.assertEqual(first.get("/api/stats").status_code, 200)
        self.assertEqual(first.post("/api/detections/run").status_code, 403)
        self.assertEqual(
            first.post(
                "/api/detections/run",
                headers={"X-CSRF-Token": "incorrect"},
            ).status_code,
            403,
        )
        self.assertEqual(
            first.post(
                "/api/detections/run",
                headers={"X-CSRF-Token": second_csrf},
            ).status_code,
            403,
        )
        self.assertEqual(
            first.post(
                "/api/detections/run",
                headers={"X-CSRF-Token": first_csrf},
            ).status_code,
            200,
        )

    def test_roles_enforce_read_and_mutation_permissions(self) -> None:
        viewer, viewer_csrf = self.authenticated_client("ReadOnlyUser")
        analyst, analyst_csrf = self.authenticated_client("SOCAnalyst")
        self.assertEqual(viewer.get("/api/events").status_code, 200)
        self.assertEqual(
            viewer.post(
                "/api/detections/run",
                headers={"X-CSRF-Token": viewer_csrf},
            ).status_code,
            403,
        )
        self.assertEqual(
            analyst.post(
                "/api/detections/run",
                headers={"X-CSRF-Token": analyst_csrf},
            ).status_code,
            200,
        )
        self.assertEqual(
            viewer.patch(
                "/api/alerts/1/workflow",
                json={"status": "investigating"},
                headers={"X-CSRF-Token": viewer_csrf},
            ).status_code,
            403,
        )
        self.assertEqual(
            analyst.patch(
                "/api/alerts/1/workflow",
                json={"status": "investigating"},
                headers={"X-CSRF-Token": analyst_csrf},
            ).status_code,
            404,
        )
        self.assertEqual(analyst.get("/api/users").status_code, 403)

    def test_admin_management_reset_revocation_and_safe_responses(self) -> None:
        client, csrf = self.authenticated_client()
        created = client.post(
            "/api/users",
            json={
                "username": "NewUser",
                "display_name": "<b>Rendered as text</b>",
                "password": self.second_password,
                "role": "viewer",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(created.status_code, 201)
        payload = created.get_json()["data"]
        self.assertNotIn("password_hash", payload)
        user_id = payload["id"]
        updated = client.patch(
            f"/api/users/{user_id}",
            json={"role": "analyst", "display_name": "New Analyst"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(updated.get_json()["data"]["role"], "analyst")

        user_client, _ = self.authenticated_client(
            "NewUser", self.second_password
        )
        reset = client.post(
            f"/api/users/{user_id}/reset-password",
            json={"new_password": secrets.token_urlsafe(24)},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(reset.status_code, 200)
        self.assertGreaterEqual(reset.get_json()["data"]["sessions_revoked"], 1)
        self.assertEqual(user_client.get("/api/auth/me").status_code, 401)

    def test_final_active_admin_cannot_be_demoted_or_deactivated(self) -> None:
        client, csrf = self.authenticated_client()
        demotion = client.patch(
            f"/api/users/{self.admin['id']}",
            json={"role": "analyst"},
            headers={"X-CSRF-Token": csrf},
        )
        deactivation = client.post(
            f"/api/users/{self.admin['id']}/deactivate",
            json={},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(demotion.status_code, 400)
        self.assertEqual(deactivation.status_code, 400)

    def test_cross_user_session_controls_are_scoped(self) -> None:
        viewer_client, viewer_csrf = self.authenticated_client("ReadOnlyUser")
        admin_client, admin_csrf = self.authenticated_client()
        with closing(open_database(self.database_path)) as connection:
            viewer_sessions = get_auth_sessions_for_user(
                connection, int(self.viewer["id"])
            )
            admin_sessions = get_auth_sessions_for_user(
                connection, int(self.admin["id"])
            )
        self.assertGreaterEqual(len(viewer_sessions), 1)
        admin_session_id = admin_sessions[0]["id"]
        self.assertEqual(
            viewer_client.delete(
                f"/api/auth/sessions/{admin_session_id}",
                headers={"X-CSRF-Token": viewer_csrf},
            ).status_code,
            404,
        )
        revoked = admin_client.delete(
            f"/api/users/{self.viewer['id']}/sessions",
            headers={"X-CSRF-Token": admin_csrf},
        )
        self.assertEqual(revoked.status_code, 200)
        self.assertEqual(viewer_client.get("/api/auth/me").status_code, 401)

    def test_password_change_revokes_all_sessions(self) -> None:
        first, first_csrf = self.authenticated_client("SOCAnalyst")
        second, _ = self.authenticated_client("SOCAnalyst")
        changed = first.post(
            "/api/auth/change-password",
            json={
                "current_password": self.password,
                "new_password": self.second_password,
            },
            headers={"X-CSRF-Token": first_csrf},
        )
        self.assertEqual(changed.status_code, 200)
        self.assertEqual(first.get("/api/auth/me").status_code, 401)
        self.assertEqual(second.get("/api/auth/me").status_code, 401)
        old_login, _ = self.login("SOCAnalyst", self.password)
        new_login, _ = self.login("SOCAnalyst", self.second_password)
        self.assertEqual(old_login.status_code, 401)
        self.assertEqual(new_login.status_code, 200)

    def test_audit_metadata_and_api_never_leak_secrets(self) -> None:
        metadata = sanitize_audit_metadata(
            {
                "password": self.password,
                "session_token": "secret-session",
                "api_key": "secret-api-key",
                "filename": "safe.log",
            }
        )
        self.assertEqual(metadata, {"filename": "safe.log"})
        client, _ = self.authenticated_client()
        audit = client.get("/api/audit-events")
        serialized = str(audit.get_json())
        self.assertNotIn(self.password, serialized)
        self.assertNotIn("password_hash", serialized)
        self.assertNotIn("token_hash", serialized)

    def test_route_inventory_protects_every_nonpublic_endpoint(self) -> None:
        public = {"health", "auth_csrf", "login"}
        for rule in self.app.url_map.iter_rules():
            if rule.endpoint == "static":
                continue
            view = self.app.view_functions[rule.endpoint]
            if rule.endpoint in public:
                self.assertTrue(
                    getattr(view, "_auth_public", False), rule.endpoint
                )
            else:
                self.assertIsNotNone(
                    getattr(view, "_auth_permission", None), rule.endpoint
                )
        unauthenticated = self.app.test_client()
        self.assertEqual(unauthenticated.get("/api/events").status_code, 401)
        self.assertEqual(unauthenticated.get("/api/users").status_code, 401)

    def test_login_rejects_csrf_open_redirects_and_oversized_passwords(self) -> None:
        client = self.app.test_client()
        missing_csrf = client.post(
            "/api/auth/login",
            json={"username": "SecurityAdmin", "password": self.password},
        )
        self.assertEqual(missing_csrf.status_code, 403)
        csrf = client.get("/api/auth/csrf").get_json()["data"]["csrf_token"]
        redirect_attempt = client.post(
            "/api/auth/login",
            json={
                "username": "SecurityAdmin",
                "password": self.password,
                "return_to": "https://evil.example",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(redirect_attempt.status_code, 400)
        csrf = client.get("/api/auth/csrf").get_json()["data"]["csrf_token"]
        oversized = client.post(
            "/api/auth/login",
            json={
                "username": "SecurityAdmin",
                "password": "x" * (self.config.max_password_length + 1),
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(oversized.status_code, 400)

    def test_untrusted_cors_origin_is_not_allowed(self) -> None:
        with patch.dict(
            os.environ,
            {"FRONTEND_ORIGIN": "https://trusted.example"},
            clear=False,
        ):
            app = create_app(self.database_path)
        client = app.test_client()
        trusted = client.get(
            "/api/health", headers={"Origin": "https://trusted.example"}
        )
        untrusted = client.get(
            "/api/health", headers={"Origin": "https://evil.example"}
        )
        self.assertEqual(
            trusted.headers.get("Access-Control-Allow-Origin"),
            "https://trusted.example",
        )
        self.assertIsNone(untrusted.headers.get("Access-Control-Allow-Origin"))


if __name__ == "__main__":
    unittest.main()
