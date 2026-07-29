"""Offline tests for knowledge ingestion, retrieval, mapping, and enrichment."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SRC_DIRECTORY = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC_DIRECTORY))

from ai_summary import AIConfig  # noqa: E402
from database import (  # noqa: E402
    Alert,
    create_alert_enrichments_table,
    create_alerts_table,
    create_knowledge_tables,
    get_alert_by_id,
    get_alert_enrichment,
    get_knowledge_counts,
    get_knowledge_documents,
    insert_alert,
    open_database,
)
from enrichment import (  # noqa: E402
    KnowledgeUnavailableError,
    build_enrichment_prompt,
    generate_alert_enrichment,
)
from knowledge_ingest import ingest_knowledge_directory  # noqa: E402
from mitre_mapping import get_related_techniques  # noqa: E402
from retriever import (  # noqa: E402
    build_alert_query,
    retrieve_context_for_alert,
    search_knowledge,
)


def make_alert() -> Alert:
    return {
        "alert_type": "password_spraying",
        "title": "Possible password spraying",
        "severity": "high",
        "source_ip": "192.0.2.10",
        "event_count": 7,
        "distinct_username_count": 7,
        "username": "alice",
        "window_start": "2026-07-29T12:00:00",
        "window_end": "2026-07-29T12:04:00",
        "description": "One SSH source attempted seven usernames.",
        "recommendation": "Review the source and affected accounts.",
    }


class RecordingProvider:
    def __init__(self) -> None:
        self.prompts: list[str] = []

    def generate(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return "Possible password spraying is supported by [S1]; validate it."


class RagTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        root = Path(self.temporary_directory.name)
        self.knowledge_directory = root / "knowledge"
        self.knowledge_directory.mkdir()
        self.database_path = root / "rag.db"
        self.connection = open_database(self.database_path)
        create_alerts_table(self.connection)
        create_knowledge_tables(self.connection)
        create_alert_enrichments_table(self.connection)

        documents = [
            {
                "title": "Password Spraying",
                "organization": "MITRE ATT&CK",
                "source_url": "https://attack.mitre.org/techniques/T1110/003/",
                "external_id": "T1110.003",
                "license_info": "MITRE attribution fixture",
                "imported_at": "2026-07-29",
                "content": [
                    "Password spraying attempts a small password set against many accounts.",
                    "Review SSH authentication outcomes and targeted usernames.",
                ],
            },
            {
                "title": "Incident Response",
                "organization": "NIST",
                "source_url": "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
                "external_id": "SP-800-61r3",
                "license_info": "NIST attribution fixture",
                "imported_at": "2026-07-29",
                "content": "Preserve evidence and coordinate incident response decisions.",
            },
            {
                "title": "Unrelated Backup Guidance",
                "organization": "Official Fixture",
                "source_url": "https://example.test/backup",
                "external_id": "BACKUP-1",
                "license_info": "Test fixture",
                "imported_at": "2026-07-29",
                "content": "Offline backups support disaster recovery planning.",
            },
        ]
        for index, document in enumerate(documents):
            (self.knowledge_directory / f"document-{index}.json").write_text(
                json.dumps(document), encoding="utf-8"
            )

    def tearDown(self) -> None:
        self.connection.close()
        self.temporary_directory.cleanup()

    def _stored_alert(self):
        insert_alert(self.connection, make_alert())
        alert = get_alert_by_id(self.connection, 1)
        assert alert is not None
        return alert

    def test_ingestion_inserts_chunks_preserves_metadata_and_deduplicates(self) -> None:
        first = ingest_knowledge_directory(
            self.connection, self.knowledge_directory
        )
        second = ingest_knowledge_directory(
            self.connection, self.knowledge_directory
        )
        self.assertEqual(first["inserted"], 3)
        self.assertGreaterEqual(first["chunks"], 3)
        self.assertEqual(second["skipped"], 3)
        self.assertEqual(get_knowledge_counts(self.connection)["documents"], 3)
        document = get_knowledge_documents(self.connection)[1]
        self.assertTrue(document["source_url"].startswith("https://"))
        self.assertTrue(document["license_info"])
        self.assertEqual(document["imported_at"], "2026-07-29")

    def test_changed_document_is_safely_updated_without_duplicate_rows(self) -> None:
        ingest_knowledge_directory(self.connection, self.knowledge_directory)
        path = self.knowledge_directory / "document-0.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["content"].append("Changed local source content.")
        path.write_text(json.dumps(payload), encoding="utf-8")
        result = ingest_knowledge_directory(
            self.connection, self.knowledge_directory
        )
        self.assertEqual(result["updated"], 1)
        self.assertEqual(get_knowledge_counts(self.connection)["documents"], 3)

    def test_retrieval_ranking_top_k_empty_and_no_match(self) -> None:
        self.assertEqual(search_knowledge(self.connection, "password spraying"), [])
        ingest_knowledge_directory(self.connection, self.knowledge_directory)
        results = search_knowledge(
            self.connection, "password spraying backup", top_k=3
        )
        self.assertEqual(results[0]["external_id"], "T1110.003")
        self.assertGreater(
            results[0]["retrieval_score"], results[-1]["retrieval_score"]
        )
        self.assertEqual(len(search_knowledge(self.connection, "guidance", 1)), 1)
        self.assertEqual(search_knowledge(self.connection, "xyznomatch"), [])

    def test_alert_query_uses_structured_evidence_and_mapping(self) -> None:
        query = build_alert_query(make_alert())
        self.assertIn("password spraying", query.lower())
        self.assertIn("alice", query)
        self.assertIn("7 related authentication events", query)
        self.assertIn("T1110.003", query)

    def test_mitre_mappings_are_related_and_unknown_is_safe(self) -> None:
        for alert_type in (
            "ssh_brute_force",
            "password_spraying",
            "successful_login_after_failures",
            "invalid_user_enumeration",
        ):
            mappings = get_related_techniques(alert_type)
            self.assertTrue(mappings)
            self.assertTrue(
                all(mapping["relationship"] == "related" for mapping in mappings)
            )
        self.assertEqual(get_related_techniques("unknown"), [])

    def test_local_enrichment_uses_evidence_steps_sources_and_deduplicates(self) -> None:
        ingest_knowledge_directory(self.connection, self.knowledge_directory)
        alert = self._stored_alert()
        with patch.dict(os.environ, {}, clear=True):
            enrichment, created = generate_alert_enrichment(
                self.connection, alert
            )
        self.assertTrue(created)
        self.assertIn("192.0.2.10", enrichment["observed_facts"])
        self.assertIn("alice", enrichment["observed_facts"])
        self.assertTrue(enrichment["investigation_steps"])
        self.assertTrue(enrichment["response_steps"])
        self.assertTrue(enrichment["citations"])
        self.assertEqual(enrichment["method"], "local")
        duplicate, created_again = generate_alert_enrichment(
            self.connection, alert
        )
        self.assertFalse(created_again)
        self.assertEqual(duplicate["id"], enrichment["id"])
        stored = get_alert_enrichment(self.connection, alert["id"])
        assert stored is not None
        self.assertEqual(
            stored["citations"][0]["content"],
            enrichment["citations"][0]["content"],
        )

    def test_missing_knowledge_is_clear(self) -> None:
        alert = self._stored_alert()
        with self.assertRaisesRegex(
            KnowledgeUnavailableError, "Ingest the knowledge base"
        ):
            generate_alert_enrichment(self.connection, alert)

    def test_ai_prompt_is_grounded_strict_and_external_call_is_mocked(self) -> None:
        ingest_knowledge_directory(self.connection, self.knowledge_directory)
        alert = self._stored_alert()
        provider = RecordingProvider()
        config = AIConfig("openai", "mock-model", "not-a-real-key")
        enrichment, created = generate_alert_enrichment(
            self.connection,
            alert,
            use_ai=True,
            config=config,
            provider=provider,
        )
        self.assertTrue(created)
        self.assertEqual(enrichment["method"], "ai")
        self.assertEqual(len(provider.prompts), 1)
        prompt = provider.prompts[0]
        self.assertIn("Password Spraying", prompt)
        self.assertIn("SOURCES", prompt)
        self.assertIn("[S1]", prompt)
        self.assertIn("Do not invent", prompt)
        self.assertIn("Do not change", prompt)
        self.assertIn("does not prove", prompt)

    def test_prompt_exposes_retrieved_context_and_source_labels(self) -> None:
        ingest_knowledge_directory(self.connection, self.knowledge_directory)
        alert = self._stored_alert()
        chunks = retrieve_context_for_alert(self.connection, alert, 2)
        prompt = build_enrichment_prompt(
            alert, chunks, get_related_techniques(alert["alert_type"])
        )
        self.assertIn(chunks[0]["content"], prompt)
        self.assertIn("[S1]", prompt)
        self.assertNotIn("raw_message", prompt)

    def test_safe_migration_preserves_existing_alerts(self) -> None:
        alert = self._stored_alert()
        create_knowledge_tables(self.connection)
        create_alert_enrichments_table(self.connection)
        self.assertEqual(get_alert_by_id(self.connection, alert["id"]), alert)
