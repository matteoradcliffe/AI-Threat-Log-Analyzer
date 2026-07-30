# Architecture

## Trust and responsibility boundaries

The analyzer is layered so an optional external model cannot influence
detection:

```text
Untrusted log bytes
  -> upload validation
  -> SSH parser
  -> SQLite events
  -> deterministic detectors
  -> SQLite alerts
  -> analyst interfaces
       -> deterministic local explanation, or
       -> explicit optional LLM explanation
       -> local retrieval and cited enrichment
```

`database.py` owns SQL and safe schema upgrades. `parser.py`, `detector.py`,
`log_importer.py`, and `enrichment.py` own domain behavior. The CLI and API only
validate input, call those services, and format output. React only consumes the
API.

## Stored records

- `auth_events`: normalized event fields plus immutable raw log evidence
- `alerts`: detector output and investigation guidance
- `alert_summaries`: explanation, provider, and model linked to an alert
- `knowledge_documents` / `knowledge_chunks`: attributed local source material
- `alert_enrichments` / citations: frozen grounded analysis and evidence
- `log_imports` / errors: durable import outcome and rejected-line details

Foreign keys protect dependent records. Unique constraints make repeated
imports, detector runs, summaries, and enrichment safe.

## Runtime topology

In development, Vite runs separately from Flask and Flask-CORS permits one exact
configured origin. In Docker, an unprivileged Nginx container serves static
assets and proxies `/api/` to an unprivileged Gunicorn/Flask container. Only
loopback host ports are published by default. SQLite lives in a named volume
mounted at `/app/data`.

## AI boundary

LLM configuration comes only from environment variables. AI code receives a
copy of stored evidence and returns text; it has no tool or database mutation
authority. The server stores only its own summary/enrichment record after
validation. Local deterministic alternatives remain available without a key or
network.
