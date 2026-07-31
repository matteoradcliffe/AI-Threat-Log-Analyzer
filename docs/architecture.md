# Version 1.0 architecture

## Trust boundaries

```text
Untrusted browser input
  -> exact-origin CORS (development only)
  -> pre-login CSRF
  -> local account + scrypt verification + lockout
  -> opaque HttpOnly cookie
  -> server-side session hash / expiry / revocation
  -> centralized route permission + session-bound CSRF
  -> protected application services

Untrusted log bytes
  -> upload bounds / extension / UTF-8 / safe basename / explicit year
  -> OpenSSH parser
  -> deduplicated SQLite events
  -> deterministic detectors
  -> deduplicated SQLite alerts
  -> analyst queue state / assignment / immutable notes
  -> analyst interfaces and filtered export
       -> deterministic local explanation, or explicit optional LLM
       -> local FTS5 retrieval and frozen citations
```

Authentication gates access but does not sanitize detector evidence or give AI
authority. Only rule code creates alerts and severity.

## Authentication and authorization

`src/auth.py` is the central policy module. Werkzeug’s maintained
`generate_password_hash(..., method="scrypt")` produces salted password hashes.
`secrets.token_urlsafe` creates session and CSRF values; only their SHA-256
hashes are stored.

The browser receives the session identifier only in an HttpOnly, SameSite
cookie. The authenticated CSRF value is returned over JSON, kept only in React
module memory, and sent as `X-CSRF-Token` for mutations. A short-lived HttpOnly
pre-auth cookie binds login to its CSRF handshake. Startup asks `/auth/csrf`
whether a session exists before requesting `/auth/me`, avoiding expected 401
console noise.

Sessions have sliding idle expiry and fixed absolute expiry. Logout, password
change/reset, deactivation, and explicit revocation invalidate records. Only
safe identity/session fields reach clients.

`ROLE_PERMISSIONS` maps Viewer, Analyst, and Admin to named capabilities.
Decorators attach one capability to every Flask route; `before_request`
inventories the view, resolves the session, enforces the permission, and checks
CSRF. A regression test fails if a non-public route lacks protection.

## Layers

- `database.py`: SQL, tables, migrations, constraints, and reusable queries
- `auth.py`: identity validation, passwords, roles, sessions, CSRF, audit
  metadata sanitization
- `parser.py`, `log_importer.py`: evidence ingestion
- `detector.py`: tested time-window rules
- `ai_summary.py`: local and optional AI summaries
- `knowledge_ingest.py`, `retriever.py`, `enrichment.py`, `mitre_mapping.py`:
  attributed local retrieval and explanation
- `api.py`: strict HTTP validation, authorization metadata, JSON envelopes,
  cookie handling, orchestration, and auditing
- `cli.py`: investigation plus interactive local user/session administration
- `frontend/src/services/api.ts`: sole browser request layer, credentials,
  in-memory CSRF, global 401, distinct 403
- React pages/components: protected presentation and role-aware controls

## Stored records

- `auth_events`, `alerts` (including triage state, disposition, and assignment)
- `alert_notes`: immutable author snapshots and investigation notes
- `alert_summaries`
- `knowledge_documents`, `knowledge_chunks`
- `alert_enrichments` and frozen citation records
- `log_imports`, `log_import_errors`
- `users`: normalized case-insensitive username, scrypt hash, role/status,
  lockout/login/password timestamps
- `auth_sessions`: user, token/CSRF hashes, creation/activity/expiry/revocation,
  bounded IP and user-agent
- `audit_events`: actor/action/target/outcome/IP, sanitized JSON metadata,
  timestamp

Foreign keys preserve relationships. Unique constraints make event, alert,
summary, enrichment, document, username, and session identities safe under
retries. Safe `CREATE TABLE IF NOT EXISTS` migrations preserve prior data.

## Runtime topology

The root development launcher starts Vite and Flask as sibling processes. Vite
provides a same-origin `/api/` proxy, so the browser receives session and CSRF
cookies from the same hostname used for the UI. Flask-CORS remains available
only for advanced split-process development and permits one explicit configured
origin with credentials.

Docker uses an unprivileged Nginx container for the React bundle and same-origin
`/api/` proxy, plus an unprivileged single-worker threaded Gunicorn container.
Only loopback host ports are published. SQLite is mounted in a named volume.

Same-origin proxying means cookies and CSRF work without development or Docker
CORS. Nginx forwards client/protocol headers, but the included stack does not
terminate TLS.

## Audit and secret boundary

Successful/failed login, lockout, logout, password/session/user administration,
imports, detections, summaries, enrichments, and knowledge ingestion are
audited. Metadata keys containing password, hash, token, CSRF, cookie,
authorization, or API-key terms are removed; values are type/length bounded.
Alert state changes, bulk triage, note creation, and exports are also audited.
Uploaded file contents, note bodies, and raw credentials are never audit
metadata.

AI keys come only from environment variables. AI code receives a copy of
stored/retrieved evidence and cannot mutate detector inputs, alert identity,
thresholds, or severity.
