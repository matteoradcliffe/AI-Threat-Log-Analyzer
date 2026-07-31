# Version 1.0 project plan and implementation audit

Version 1.0 is complete after Milestone 14. This is the canonical scope ledger;
completed functionality is not listed as future work.

| Milestone | Delivered scope | Status |
|---:|---|---|
| 1 | Parse Linux OpenSSH accepted/failed password events | Complete |
| 2 | Persist normalized, deduplicated SQLite events with migrations | Complete |
| 3 | Add deterministic suspicious-SSH rules | Complete |
| 4 | Persist deduplicated alerts and evidence | Complete |
| 5 | Harden timestamp and sliding-window behavior | Complete |
| 6 | Add investigation CLI filters and detection reruns | Complete |
| 7 | Add evidence-bound AI summaries and local fallback | Complete |
| 8 | Add validated Flask REST API | Complete |
| 9 | Add responsive React investigation dashboard | Complete |
| 10 | Add local knowledge ingestion, retrieval, citations, and enrichment | Complete |
| 11 | Harden lexical local RAG and optional grounded AI enrichment | Complete |
| 12 | Add safe upload/history plus non-root Docker production topology | Complete |
| 13 | Stabilize, cross-browser test, and document the release candidate | Complete |
| 14 | Add authentication, RBAC, secure sessions, CSRF, user management, and audit logging | Complete |

## Post-1.0 feature lab

| Milestone | Delivered scope | Status |
|---:|---|---|
| 15 | Add alert status/disposition, Analyst assignment, immutable notes, single/bulk triage, queue metrics and filters, CSV/JSON export, audit coverage, compatibility migrations, hardened minimal images, and one-command local startup | Complete on `codex/post-v1-feature-lab` |

## Implemented end-to-end flow

1. A manually created account signs in through a CSRF-protected login flow.
2. Flask resolves an opaque HttpOnly cookie to a hashed SQLite session, enforces
   expiry, then applies the centralized permission required by the route.
3. An authorized Analyst uploads UTF-8 OpenSSH evidence or uses the CLI.
4. Ingestion validates size, extension, encoding, basename, and explicit year,
   then stores parsed events and safe rejected-line details.
5. Four deterministic rules create only new alerts.
6. Viewer, Analyst, and Admin interfaces read through reusable database queries.
7. Authorized Analysts can create deterministic summaries/enrichment or
   explicitly invoke an environment-configured evidence-only LLM.
8. Authorized Analysts assign and triage alerts, record immutable notes, and
   export the filtered queue without changing detector evidence.
9. Authentication, administration, imports, detections, triage, exports,
   explanations, and knowledge ingestion produce bounded secret-free audit
   records.

## Version 1.0 boundaries

- OpenSSH password authentication is the only log family.
- Detection and severity are rule-based; AI is explanation-only.
- The local corpus is small and lexical. ATT&CK mappings indicate related
  behavior, not proof.
- Accounts are local. There is no public registration, OAuth, email recovery,
  external identity provider, or multi-tenant isolation.
- TLS is not terminated by the included stack. `COOKIE_SECURE=true` and a
  trusted HTTPS proxy are required outside local loopback use.
- SQLite and one Gunicorn worker suit a local/portfolio deployment, not
  multi-instance high-volume production.
- There is no live collection, automated blocking, or autonomous remediation.

## Optional roadmap

Possible post-1.0 work includes explicitly tested additional parsers,
PostgreSQL/async jobs, an external identity provider, TLS deployment guidance,
semantic retrieval with corpus governance, data-retention policy, and
operational observability. None is part of the tagged Version 1.0 baseline;
Milestone 15 remains isolated on its post-1.0 feature branch.
