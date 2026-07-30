# Project plan and implementation audit

This file is the canonical milestone ledger. Milestone 13 audited the planned
scope against the repository on 2026-07-29. Every planned milestone is
implemented; items outside the table are optional future work.

| Milestone | Original planned feature | Current implementation | Status | Relevant files |
|---|---|---|---|---|
| 1 | Parse Linux SSH authentication logs | Structured accepted/failed password events with raw evidence | Complete | `src/parser.py`, `tests/test_parser.py` |
| 2 | Persist normalized events | SQLite schema, normalized timestamps, migrations, deduplication | Complete | `src/database.py`, `src/time_utils.py` |
| 3 | Detect suspicious SSH activity | Deterministic rule engine with reusable detection functions | Complete | `src/detector.py` |
| 4 | Persist alerts | Four alert types, severity/evidence fields, deduplication | Complete | `src/database.py`, `tests/test_detector.py` |
| 5 | Harden time-windowed detection | Explicit years, invalid-user structure, configurable windows, regression coverage | Complete | `src/parser.py`, `src/detector.py` |
| 6 | Add an investigation CLI | Event/alert filters, details, detection reruns, readable output | Complete | `src/cli.py`, `tests/test_cli.py` |
| 7 | Add safe AI summaries | Evidence-bound optional LLM summaries, deterministic local fallback, separate storage | Complete | `src/ai_summary.py`, `tests/test_ai_summary.py` |
| 8 | Add a Flask REST API | Validated JSON endpoints for events, alerts, summaries, detections, and stats | Complete | `src/api.py`, `tests/test_api.py` |
| 9 | Build a React dashboard | Dashboard, filters, alert details, responsive navigation, API client | Complete | `frontend/src/` |
| 10 | Add local knowledge/enrichment | Local ingestion/search, cited enrichment, cautious ATT&CK mappings, optional AI | Complete | `src/knowledge_ingest.py`, `src/enrichment.py`, `src/mitre_mapping.py` |
| 11 | Harden local RAG | FTS5 retrieval, durable citations, evidence-only prompts, mocked network tests | Complete with limitation: lexical retrieval over a small local corpus | `src/retriever.py`, `tests/test_rag.py`, `knowledge/` |
| 12 | Add secure upload and containers | Upload workflow/history/errors, Docker Compose, Nginx/Gunicorn, persistent volume | Complete with limitation: trusted local deployment without authentication/TLS | `src/log_importer.py`, `Dockerfile`, `frontend/Dockerfile`, `docker-compose.yml` |
| 13 | Stabilize and prepare release | Full-stack audit, bug fixes, cross-browser tests, performance/security/persistence validation, release docs | Complete | `docs/final_validation_report.md`, `frontend/e2e/` |

## Implemented end-to-end flow

1. An analyst uploads a UTF-8 `.log` or `.txt` file from the dashboard/API, or
   imports a local file with the CLI.
2. The ingestion service validates size, extension, encoding, filename, and
   explicit year without retaining uploaded bytes.
3. Supported OpenSSH lines become deduplicated SQLite events; rejected lines
   retain line numbers, evidence, and safe reasons.
4. Four tested time-window rules examine stored events and insert only new
   alerts.
5. The CLI, Flask API, and React dashboard query the same database functions.
6. Analysts can create a deterministic summary or explicitly opt into an
   environment-configured LLM explanation.
7. Local retrieval can ground an alert in bundled, attributed security sources;
   citations are stored with the enrichment.

## Scope boundaries

The completed project intentionally does not provide authentication, TLS
termination, distributed workers, new log formats, live agents, automated
blocking, or autonomous remediation. AI never decides that an alert exists and
never changes detector evidence or severity.

## Optional future work

- Add authentication and role-based authorization before deployment to a shared
  network.
- Put a TLS-enabled reverse proxy in front of the application.
- Add other log parsers through explicit schemas and independent test fixtures.
- Move to PostgreSQL and asynchronous jobs if ingestion volume outgrows the
  current single-host SQLite design.
- Add export/reporting only after defining data-retention and redaction rules.
