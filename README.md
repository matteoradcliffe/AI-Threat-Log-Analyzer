# AI Threat Log Analyzer

AI Threat Log Analyzer is an AI-assisted mini SIEM and portfolio-scale
investigation tool for Linux OpenSSH authentication logs. It parses uploaded or
local logs into structured events, runs deterministic detection rules, stores
evidence in SQLite, and exposes the results through a CLI, REST API, and
responsive React dashboard.

AI is optional. Detection rules decide whether alerts exist; an LLM can only
explain an already-stored alert or retrieved evidence. The application remains
fully usable offline with rule-based summaries and local retrieval.

## What it does

- Parses accepted and failed OpenSSH password events, including invalid users.
- Normalizes syslog timestamps with an explicit operator-selected year.
- Prevents duplicate events, alerts, summaries, imports, and enrichments.
- Detects SSH brute force, password spraying, successful login after failures,
  and invalid-user enumeration with configurable time-windowed rules.
- Filters events and alerts from a CLI, JSON API, or browser dashboard.
- Safely imports UTF-8 `.log` and `.txt` files and records rejected-line reasons.
- Generates deterministic local summaries or optional evidence-bound AI
  summaries.
- Retrieves cited excerpts from bundled MITRE ATT&CK, CISA, and NIST material
  and produces local or optional AI-assisted alert enrichment.
- Runs in local development or as non-root production containers with durable
  SQLite storage.

The bundled knowledge files include their organization, source URL, external
identifier, license information, and import date. Review those records before
redistributing source content.

## Architecture

```text
SSH log -> parser -> SQLite events -> rule-based detectors -> SQLite alerts
                                                        |
                    CLI / Flask API / React dashboard <-+
                                                        |
                         local summary or optional LLM
                                                        |
             local knowledge retrieval -> cited enrichment
```

Business logic stays outside the interfaces:

- `src/parser.py`, `src/log_importer.py`: parsing and safe ingestion
- `src/detector.py`: alert rules
- `src/database.py`: migrations and parameterized SQLite queries
- `src/ai_summary.py`: local and optional AI summaries
- `src/retriever.py`, `src/enrichment.py`: local retrieval and enrichment
- `src/cli.py`, `src/api.py`: argument/request validation and presentation
- `frontend/`: React dashboard

See [docs/architecture.md](docs/architecture.md) for boundaries and data flow.

## Technology stack

- Python 3, Flask, Gunicorn, SQLite, and SQLite FTS5
- React 19, TypeScript, Vite, and Nginx
- Docker Compose with a durable named volume
- Python `unittest`, Vitest, React Testing Library, and Playwright
- Optional OpenAI-compatible HTTP integration configured only by environment

## Repository layout

```text
.
|-- src/                 Python parser, storage, detectors, AI/RAG, CLI, API
|-- tests/               Backend unit and integration tests with fixtures
|-- frontend/
|   |-- src/             React application and component tests
|   `-- e2e/             Chromium, Firefox, and WebKit journeys
|-- knowledge/           Attributed local MITRE, CISA, and NIST records
|-- data/                Sample input and default local SQLite location
|-- docs/                Plan, architecture, testing, and validation report
|-- Dockerfile           Non-root Gunicorn backend image
`-- docker-compose.yml   Backend, Nginx frontend, and persistent volume
```

## Quick start with Docker

Requirements: Docker Engine with Compose v2.

```bash
docker compose up --build -d
docker compose ps
```

Open `http://127.0.0.1:8080`. The API is also available at
`http://127.0.0.1:5000/api/health`.

SQLite data is stored in the named volume `ai-threat-log-analyzer-data`, so
normal container replacement and `docker compose down` preserve investigations.
`docker compose down -v` permanently removes that volume.

To use different host ports or a separate volume:

```bash
BACKEND_PORT=15000 FRONTEND_PORT=18080 \
DATA_VOLUME_NAME=threat-analyzer-demo docker compose up --build -d
```

On PowerShell, set the variables first:

```powershell
$env:BACKEND_PORT = "15000"
$env:FRONTEND_PORT = "18080"
$env:DATA_VOLUME_NAME = "threat-analyzer-demo"
docker compose up --build -d
```

Copy `.env.docker.example` to `.env` to persist Docker configuration. The
frontend and backend images run as unprivileged users; Gunicorn serves Flask and
Nginx serves the production frontend.

## Local development

Requirements:

- Python 3.11 or newer
- Node.js 22 and npm

Install and run the API:

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python src/api.py
```

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173`. For a different frontend origin, set
`FRONTEND_ORIGIN` to that exact origin before starting Flask.

To seed data without uploading a file:

```bash
python src/main.py
python src/cli.py detect
```

## Dashboard

The responsive UI provides:

- **Dashboard:** event and alert totals, severity distribution, active source
  IPs, login outcomes, and newest alerts.
- **Events:** combined IP, username, event-type, time, and result-limit filters.
- **Alerts:** severity, type, source-IP, time, and result-limit filters; alert
  details include evidence, summaries, techniques, citations, and response steps.
- **Import Logs:** drag-and-drop or file selection, optional detection runs,
  explicit syslog year, progress feedback, duplicate counts, rejected-line
  details, and durable import history.

Routes can be bookmarked or refreshed directly: `/`, `/events`, `/alerts`, and
`/imports`.

## Detection rules

| Rule | Suspicious evidence | Default window |
|---|---|---:|
| SSH brute force | Three failed passwords from one source IP | 5 minutes |
| Password spraying | Failed passwords against three distinct usernames from one source IP | 10 minutes |
| Successful login after failures | An accepted password follows three failures from the same source IP | 15 minutes |
| Invalid-user enumeration | Three distinct structured invalid usernames from one source IP | 10 minutes |

Thresholds and windows are function parameters covered by detector tests. A
match is an investigation lead, not proof of malicious activity or compromise.

## CLI

All commands use `DATABASE_PATH` when set and otherwise use
`data/threat_log.db`.

```bash
# Investigation
python src/cli.py events
python src/cli.py events --ip 192.0.2.10
python src/cli.py events --user alice
python src/cli.py events --type failed_password
python src/cli.py alerts
python src/cli.py alerts --severity high
python src/cli.py alerts --type ssh_brute_force
python src/cli.py alerts --id 1
python src/cli.py detect

# Import and history
python src/cli.py import-log data/sample_auth.log --year 2026
python src/cli.py import-log data/sample_auth.log --no-detect
python src/cli.py imports --limit 20
python src/cli.py import-details --import-id 1

# Summaries
python src/cli.py summarize --alert-id 1 --local
python src/cli.py summarize --alert-id 1
python src/cli.py summarize --all

# Local knowledge and enrichment
python src/cli.py knowledge ingest
python src/cli.py knowledge search --query "password spraying" --limit 5
python src/cli.py enrich --alert-id 1 --local
python src/cli.py enrich --alert-id 1 --ai
```

Use `python src/cli.py --help` or a subcommand's `--help` for the complete
argument reference.

## REST API

Responses use one envelope:

```json
{"success": true, "data": {}}
```

Errors do not expose tracebacks or configuration:

```json
{"success": false, "error": "Alert not found"}
```

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Service status |
| GET | `/api/events` | Filter events by `ip`, `username`, `event_type`, `start_time`, `end_time`, `limit` |
| GET | `/api/events/<id>` | One event |
| GET | `/api/alerts` | Filter alerts by `severity`, `alert_type`, `source_ip`, `start_time`, `end_time`, `limit` |
| GET | `/api/alerts/<id>` | One alert with stored summary/enrichment |
| POST | `/api/detections/run` | Run all rules and insert only new alerts |
| POST | `/api/alerts/<id>/summarize` | Create a local summary by default; JSON `{"use_ai": true}` opts into AI |
| GET | `/api/knowledge/search?q=...&top_k=5` | Search local indexed evidence |
| POST | `/api/knowledge/ingest` | Ingest bundled knowledge |
| GET | `/api/alerts/<id>/enrichment` | Retrieve stored enrichment |
| POST | `/api/alerts/<id>/enrich` | Create local enrichment; JSON `{"use_ai": true}` opts into AI |
| POST | `/api/imports` | Upload one multipart `file` with optional `run_detections` and `default_year` |
| GET | `/api/imports` | List import history by optional `status` and `limit` |
| GET | `/api/imports/<id>` | Import details |
| GET | `/api/imports/<id>/errors` | Rejected-line evidence |
| GET | `/api/stats` | Dashboard aggregates |

Examples:

```bash
curl "http://127.0.0.1:5000/api/events?ip=192.0.2.10&limit=25"
curl "http://127.0.0.1:5000/api/alerts?severity=high"
curl -X POST "http://127.0.0.1:5000/api/detections/run"
curl -X POST "http://127.0.0.1:5000/api/alerts/1/summarize" \
  -H "Content-Type: application/json" -d '{}'
curl -X POST "http://127.0.0.1:5000/api/imports" \
  -F "file=@data/sample_auth.log" -F "default_year=2026"
```

## Configuration

The application reads configuration from the environment; it does not load
`.env` files itself. `.env` is Git-ignored. Never commit API keys.

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_PATH` | `data/threat_log.db` | SQLite path; `/app/data/threat_log.db` in Docker |
| `FLASK_HOST` | `127.0.0.1` | Local Flask bind host |
| `FLASK_PORT` | `5000` | Local Flask bind port |
| `FLASK_DEBUG` | `false` | Debug mode; disabled by default |
| `FRONTEND_ORIGIN` | `http://localhost:5173` | Exact permitted development CORS origin |
| `MAX_UPLOAD_SIZE_MB` | `10` | Upload limit from 1–63 MiB |
| `AI_PROVIDER` | unset | Optional provider; currently `openai` |
| `AI_MODEL` | unset | Provider model identifier |
| `AI_API_KEY` | unset | Provider secret |
| `BACKEND_PORT` | `5000` | Docker host API port |
| `FRONTEND_PORT` | `8080` | Docker host dashboard port |
| `DATA_VOLUME_NAME` | `ai-threat-log-analyzer-data` | Docker named volume |

AI calls require all three AI variables. Missing configuration returns a clear
error and does not affect parsing, detection, local summaries, retrieval, or
local enrichment.

## AI and evidence safety

- Detectors—not an LLM—create alerts and assign severity.
- Prompts contain only the selected alert and, for enrichment, retrieved local
  excerpts.
- Prompts prohibit invented users, IPs, events, outcomes, and attack claims.
- Uncertainty, observed facts, and possible explanations are kept distinct.
- AI cannot modify events, alerts, thresholds, severity, or source knowledge.
- Local summaries and enrichment are deterministic and require no network.

AI output can still be incomplete or incorrect. Treat it as analyst support,
verify every claim against the raw event evidence, and never use it as an
automatic remediation decision.

## Local RAG and source attribution

`python src/cli.py knowledge ingest` chunks the bundled JSON sources into
SQLite FTS5. Retrieval combines alert fields and cautious rule-to-technique
mappings, ranks lexical matches, and freezes the selected excerpts, scores, and
metadata with each enrichment. Deterministic local enrichment separates
observed facts, possible explanations, investigation steps, and response steps.
The optional AI path receives only the alert and retrieved excerpts.

Bundled material is attributed to:

- MITRE ATT&CK for Brute Force, Password Spraying, Valid Accounts, and Account
  Discovery context
- CISA for incident-response playbook guidance
- NIST SP 800-61r3 for incident-response guidance

ATT&CK relationships are contextual mappings, not confirmation that a technique
occurred. Source URLs and license metadata are stored with each document.

## Testing

```bash
# Backend
python -m unittest discover -s tests -v
python -m compileall -q src tests

# Frontend unit tests and production build
cd frontend
npm ci
npm test -- --run
npm run build

# Real-browser release tests
npx playwright install chromium firefox webkit
npm run test:e2e

# Container validation
cd ..
docker compose config
docker compose up --build -d
docker compose ps
```

Tests use temporary SQLite databases and mock all external AI calls. See
[docs/testing.md](docs/testing.md) for the coverage matrix and
[docs/final_validation_report.md](docs/final_validation_report.md) for the
Milestone 13 release audit.

Latest verified release results (2026-07-29):

- 116 backend tests passed.
- 21 React component tests passed.
- Playwright passed 13 tests on real Chromium, Firefox, and WebKit browsers; two
  duplicate clean-install checks were intentionally skipped.
- Python compilation, the TypeScript production build, Docker builds and health
  checks, persistence recreation, `pip check`, and `npm audit` passed.

## Security posture and limitations

Implemented controls include parameterized SQL, strict API/query/body
validation, upload size/type/encoding checks, basename-only filenames,
deduplication, same-origin Docker networking, configurable exact-origin CORS,
generic server errors, non-root containers, disabled production debug mode, and
no retained uploaded file bytes.

Current limitations:

- Only common Linux OpenSSH password authentication lines are supported.
- Syslog input has no year; the operator must supply the correct year.
- SQLite and one Gunicorn worker target a small single-host investigation tool,
  not high-volume distributed ingestion.
- There is no authentication or authorization; bind only to trusted interfaces.
- There is no TLS termination, automated blocking, remediation, or live log
  streaming.
- Local retrieval is lexical, over a small curated knowledge set; it is not a
  general threat-intelligence service.
- ATT&CK mappings are cautious related-technique context, not proof that a
  technique occurred.

Optional future improvements include additional explicitly tested log parsers,
authentication and roles, PostgreSQL, semantic embedding retrieval, a
TLS-enabled cloud deployment, and a larger governed knowledge corpus. None is
required for the current local release.

## License

This project is available under the [MIT License](LICENSE). Third-party
knowledge content remains subject to the attribution and license metadata stored
with each source.
