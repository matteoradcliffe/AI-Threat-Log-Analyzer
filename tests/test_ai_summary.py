"""Tests for evidence-bound AI prompts and offline alert summaries."""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


SRC_DIRECTORY = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC_DIRECTORY))

from ai_summary import (  # noqa: E402
    AIConfig,
    AIConfigurationError,
    OpenAIResponsesProvider,
    build_alert_prompt,
    generate_alert_summary,
    generate_local_summary,
    load_ai_config,
)


def make_alert(username: str | None = "alice") -> dict[str, object]:
    """Build representative stored-alert evidence."""
    return {
        "id": 1,
        "alert_type": "successful_login_after_failures",
        "title": "Successful SSH login after repeated failures",
        "severity": "critical",
        "source_ip": "203.0.113.42",
        "event_count": 3,
        "username": username,
        "window_start": "2026-07-11T09:00:00",
        "window_end": "2026-07-11T09:04:00",
        "successful_login_timestamp": "2026-07-11T09:04:00",
        "description": "A login followed three failed attempts.",
        "recommendation": "Confirm the login with the account owner.",
    }


class FakeHTTPResponse:
    """Context-managed HTTP response used to prevent real network access."""

    def __init__(self, payload: dict[str, object]) -> None:
        self.payload = payload

    def __enter__(self) -> "FakeHTTPResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self) -> bytes:
        return json.dumps(self.payload).encode("utf-8")


class AlertSummaryTests(unittest.TestCase):
    """Verify prompt safety, configuration, providers, and local output."""

    def test_prompt_contains_required_alert_evidence(self) -> None:
        prompt = build_alert_prompt(make_alert())
        for expected in (
            "203.0.113.42",
            "alice",
            "3",
            "2026-07-11T09:00:00",
            "2026-07-11T09:04:00",
            "critical",
            "Confirm the login with the account owner.",
        ):
            self.assertIn(expected, prompt)
        self.assertIn("Do not invent usernames", prompt)
        self.assertIn("Do not claim an attack or compromise succeeded", prompt)
        self.assertIn("do not infer", prompt)
        self.assertIn("Observed facts:", prompt)
        self.assertIn("Possible explanations:", prompt)

    def test_prompt_represents_missing_username_without_inventing_one(self) -> None:
        prompt = build_alert_prompt(make_alert(username=None))
        self.assertIn('"username": null', prompt)
        self.assertIn("affected username when recorded", prompt)

    def test_local_summary_is_labeled_and_uses_only_alert_evidence(self) -> None:
        summary = generate_local_summary(make_alert())
        self.assertTrue(summary.startswith("[Rule-based summary]"))
        self.assertIn("203.0.113.42", summary)
        self.assertIn("alice", summary)
        self.assertIn("Related events: 3", summary)
        self.assertIn("Severity: critical", summary)
        self.assertIn("does not establish intent", summary)

    def test_local_summary_handles_missing_optional_username(self) -> None:
        summary = generate_local_summary(make_alert(username=None))
        self.assertIn("No affected username is recorded", summary)
        self.assertNotIn("Affected username: None", summary)

    def test_missing_ai_configuration_lists_missing_variables(self) -> None:
        with self.assertRaises(AIConfigurationError) as raised:
            load_ai_config({})
        message = str(raised.exception)
        self.assertIn("AI_PROVIDER", message)
        self.assertIn("AI_MODEL", message)
        self.assertIn("AI_API_KEY", message)
        self.assertIn("--local", message)

    def test_ai_configuration_repr_does_not_expose_api_key(self) -> None:
        config = AIConfig("openai", "test-model", "secret-test-key")
        self.assertNotIn("secret-test-key", repr(config))

    def test_generate_alert_summary_uses_injected_provider(self) -> None:
        provider = Mock()
        provider.generate.return_value = "Mocked provider summary."
        config = AIConfig("openai", "test-model", "not-a-real-key")

        summary = generate_alert_summary(
            make_alert(), config=config, provider=provider
        )

        self.assertEqual(summary, "Mocked provider summary.")
        prompt = provider.generate.call_args.args[0]
        self.assertIn("203.0.113.42", prompt)

    @patch("ai_summary.urlopen")
    def test_openai_http_call_is_mocked_and_disables_storage(
        self, mocked_urlopen: Mock
    ) -> None:
        mocked_urlopen.return_value = FakeHTTPResponse(
            {
                "output": [
                    {
                        "type": "message",
                        "content": [
                            {"type": "output_text", "text": "Safe mocked summary."}
                        ],
                    }
                ]
            }
        )
        provider = OpenAIResponsesProvider("secret-test-key", "test-model")

        summary = provider.generate("Evidence-only prompt")

        self.assertEqual(summary, "Safe mocked summary.")
        request = mocked_urlopen.call_args.args[0]
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["model"], "test-model")
        self.assertEqual(payload["input"], "Evidence-only prompt")
        self.assertFalse(payload["store"])
        self.assertNotIn("secret-test-key", request.data.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
