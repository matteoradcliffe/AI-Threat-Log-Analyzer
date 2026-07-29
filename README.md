# AI Threat Log Analyzer

An AI-assisted security investigation tool that analyzes Linux log files, detects suspicious activity, stores security events in SQL, and generates plain-English threat summaries.

## Overview

The goal of this project is to combine cybersecurity, software engineering, artificial intelligence, and backend development into a practical defensive security tool. The application ingests Linux log files, extracts relevant security events, stores structured data in a SQL database, identifies potentially malicious behavior through detection rules, and uses AI to summarize findings for analysts.

This project is designed to strengthen skills in Linux, Python, SQL, backend development, and defensive cybersecurity while exploring how AI can improve security analysis.

## Features

* Parse Linux authentication and system log files
* Store structured security events in a SQL database
* Detect suspicious behavior using rule-based analysis
* Generate AI-assisted threat summaries
* Provide a REST API for querying logs and alerts
* Build a command-line interface for security investigations
* Investigate activity through a React web dashboard
* Enrich alerts with cited local MITRE ATT&CK and incident-response guidance
* Securely upload authentication logs and review durable import history

## Technologies

### Programming Languages

* Python
* SQL
* Bash
* TypeScript

### Frameworks & Libraries

* Flask
* React
* Vite
* SQLite (PostgreSQL planned)
* Pandas
* Requests

### Security

* Linux
* SSH Logs
* Authentication Logs
* Log Analysis
* Detection Engineering

### AI

* Large Language Models
* Natural Language Threat Summaries

### Development Tools

* Git
* GitHub
* Vitest
* React Testing Library
* Playwright

## Project Structure

```text
ai-threat-analyzer/
├── src/
├── data/
├── docs/
├── tests/
├── README.md
└── requirements.txt
```

## Learning Goals

This project focuses on developing practical experience with:

* Linux system administration
* SQL database design
* Cybersecurity log analysis
* Detection engineering
* Backend API development
* AI-assisted security workflows
* Secure software development
* Version control using Git

## Roadmap

### Phase 1

* Build the project structure
* Parse Linux log files
* Store logs in SQLite

### Phase 2

* Create detection rules
* Generate security alerts

### Phase 3

* Add AI-generated threat explanations

### Phase 4

* Build a Flask REST API

### Phase 5

* Develop a command-line interface

### Phase 6

* Add a web dashboard and Docker support

## Milestone 5: Time-windowed SSH detection

Authentication events keep the original syslog timestamp as evidence and also
store an ISO 8601 `event_timestamp`. Because the supported Linux log format does
not include a year, the parser uses an explicit, configurable year. The bundled
sample data defaults to `2026`; it does not depend on the computer's current year.

The four rules use these default sliding windows:

* SSH brute force: 3 failures within 5 minutes
* Password spraying: 3 distinct usernames within 10 minutes
* Successful login after failures: 3 failures followed by a success within 15 minutes
* Invalid-user enumeration: 3 distinct invalid usernames within 10 minutes

Each rule accepts a custom threshold and `window_minutes`. Events are ordered by
`event_timestamp`, with SQLite row ID used only when timestamps are equal. The
window moves through all normalized history, so later clusters are detected
without combining unrelated events spread across time.

Existing databases are migrated in place. Old rows are preserved, and their
structured invalid-user flag is populated during migration. A legacy row whose
year is unknown keeps a null `event_timestamp` and is skipped by time-based
rules. Reprocessing its source entry safely fills the timestamp without creating
a duplicate.

Alerts store `window_start` and `window_end`; successful-login alerts also store
`successful_login_timestamp`. Duplicate identity uses the rule type, source IP,
and exact window boundaries. The same data does not duplicate an alert, while a
later window from the same IP can create a separate alert.

### Run

From the repository root:

```powershell
python src/main.py
python -m unittest discover -s tests -v
```

### Remaining limitations

* Only the current OpenSSH password-login line format is supported.
* Legacy rows cannot be time-windowed until reprocessed with a known year.
* Timestamps are naive server-local times because the source has no timezone.
* Overlapping rules can produce multiple legitimate alerts for the same activity.
* Matches are deterministic non-overlapping clusters per rule and source IP.

## Milestone 6: Command-line investigation interface

The analyzer now includes a standard-library command-line interface for searching
stored events and alerts or rerunning every detection rule.

From the repository root:

```powershell
python src/cli.py events
python src/cli.py events --ip 192.0.2.10
python src/cli.py events --user alice
python src/cli.py events --type failed_login
python src/cli.py alerts
python src/cli.py alerts --severity High
python src/cli.py alerts --type brute_force
python src/cli.py detect
python src/cli.py --help
```

Event and alert filters are mutually exclusive within their command. The CLI
accepts `failed_login` as a readable alias for the stored `failed_password` event
type and `brute_force` as an alias for the stored `ssh_brute_force` alert type.
Severity matching is case-insensitive.

## Milestone 7: Safe alert summaries

Stored alerts can now receive concise threat explanations from an optional LLM
provider. Detection remains entirely rule-based: the four tested SSH rules decide
whether an alert exists, its severity, its evidence, and its time window. AI only
explains an alert that already exists and cannot modify events, alerts, detection
thresholds, or severity.

Each prompt contains only structured alert evidence and instructs the model to:

* keep observed facts separate from possible explanations;
* avoid inventing usernames, IP addresses, events, or attack details;
* state uncertainty when evidence is missing or ambiguous;
* avoid claiming successful compromise unless the alert records a successful login;
* return concise professional plain text and recommended investigation steps.

AI-generated text may still be incomplete or incorrect. Analysts must verify it
against the stored alert and underlying authentication events.

### AI setup

The initial provider implementation uses the OpenAI Responses API. Copy the
variable names from `.env.example` into the process environment and replace the
placeholder key. The application intentionally does not load `.env` files.

PowerShell:

```powershell
$env:AI_PROVIDER = "openai"
$env:AI_MODEL = "gpt-5.6-sol"
$env:AI_API_KEY = "your-api-key"
python src/cli.py summarize --alert-id 1
```

Bash:

```bash
export AI_PROVIDER="openai"
export AI_MODEL="gpt-5.6-sol"
export AI_API_KEY="your-api-key"
python src/cli.py summarize --alert-id 1
```

`AI_MODEL` is explicit so deployments can select and test an appropriate model.
The API key is used only in the provider authorization header. It is never sent
inside the prompt, printed, stored in SQLite, or committed. `.env` is ignored by
Git, and `.env.example` contains placeholders only.

### Summary commands

```powershell
# Generate or display an AI summary for one alert
python src/cli.py summarize --alert-id 1

# Generate AI summaries only for alerts missing one from this provider/model
python src/cli.py summarize --all

# Generate a deterministic summary without a network connection or API key
python src/cli.py summarize --alert-id 1 --local

# Generate local summaries for every alert missing the local summary
python src/cli.py summarize --all --local

# Show one alert's full evidence and its latest stored summary
python src/cli.py alerts --id 1
```

Local output is clearly labeled `[Rule-based summary]`. Summaries are stored in a
separate `alert_summaries` table. The unique alert/provider/model identity prevents
accidental duplicates, and rerunning a completed command displays the existing
summary instead of calling the provider again.

If `AI_PROVIDER`, `AI_MODEL`, or `AI_API_KEY` is missing, AI commands return a
clear configuration error and suggest `--local`. Event search, alert search, and
detection commands continue to work normally without AI configuration.

## Milestone 8: Flask REST API

The existing investigation functions are now available through a JSON REST API
for a future separately hosted frontend. SQL remains in `database.py`, detection
logic remains in `detector.py`, and summary generation remains in
`ai_summary.py`. The API validates HTTP input and orchestrates those functions.

### Installation

Python 3.9 or newer is required by the Flask dependencies.

```powershell
python -m pip install -r requirements.txt
```

The dependency file pins Flask and Flask-CORS to tested releases.

### API configuration

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_PATH` | `data/threat_log.db` | SQLite database used by the API |
| `FLASK_HOST` | `127.0.0.1` | Development server bind address |
| `FLASK_PORT` | `5000` | Development server port |
| `FLASK_DEBUG` | `false` | Enables Flask debug mode only when explicitly true |
| `FRONTEND_ORIGIN` | unset | Exact origin allowed to make cross-origin API requests |
| `AI_PROVIDER` | unset | AI provider used when `use_ai` is true |
| `AI_MODEL` | unset | AI model used when `use_ai` is true |
| `AI_API_KEY` | unset | Provider key used when `use_ai` is true |

Start the development API:

```powershell
$env:DATABASE_PATH = "data/threat_log.db"
$env:FLASK_HOST = "127.0.0.1"
$env:FLASK_PORT = "5000"
$env:FLASK_DEBUG = "false"
$env:FRONTEND_ORIGIN = "http://localhost:5173"
python src/api.py
```

Debug mode is disabled by default. The built-in Flask server is for local
development, not production deployment.

Cross-origin access is disabled when `FRONTEND_ORIGIN` is unset. Configure the
exact frontend origin during development. The API rejects `*` because allowing
every website to call future state-changing endpoints would unnecessarily widen
the browser trust boundary.

### Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | API health status |
| `GET` | `/api/events` | List and filter events |
| `GET` | `/api/events/<event_id>` | Retrieve one event |
| `GET` | `/api/alerts` | List and filter alerts |
| `GET` | `/api/alerts/<alert_id>` | Retrieve an alert and latest stored summary |
| `POST` | `/api/detections/run` | Rerun every rule and store only new alerts |
| `POST` | `/api/alerts/<alert_id>/summarize` | Create or retrieve a local or AI summary |
| `GET` | `/api/stats` | Dashboard totals and grouped statistics |

Event query parameters are `ip`, `username`, `event_type`, `start_time`,
`end_time`, and `limit`. Alert query parameters are `severity`, `alert_type`,
`source_ip`, `start_time`, `end_time`, and `limit`. Filters are combined with
`AND`. Timestamps use the stored server-local format `YYYY-MM-DDTHH:MM:SS` and
range boundaries are inclusive. Limits must be from 1 through 1000.

Examples:

```powershell
curl.exe "http://127.0.0.1:5000/api/health"
curl.exe "http://127.0.0.1:5000/api/events?ip=192.0.2.10&limit=25"
curl.exe "http://127.0.0.1:5000/api/alerts?severity=High"
curl.exe "http://127.0.0.1:5000/api/alerts/1"
curl.exe -X POST "http://127.0.0.1:5000/api/detections/run"

# Local rule-based summary; this is the default and needs no request body
curl.exe -X POST "http://127.0.0.1:5000/api/alerts/1/summarize"

# Optional AI summary
curl.exe -X POST -H "Content-Type: application/json" `
  -d '{"use_ai":true}' `
  "http://127.0.0.1:5000/api/alerts/1/summarize"
```

A successful list response:

```json
{
  "success": true,
  "data": []
}
```

A missing-resource or validation response:

```json
{
  "success": false,
  "error": "Alert not found"
}
```

Local summaries return HTTP 201 when newly stored and HTTP 200 when the same
alert/provider/model summary already exists. AI summary requests return HTTP 400
when configuration is missing. The LLM only explains an existing alert and
cannot create alerts, change their severity, or run detections.

## Milestone 9: React investigation dashboard

The `frontend/` application is a dark, responsive SOC-style interface for the
existing Flask API. It keeps all HTTP calls in a typed service and does not
duplicate detection, database, or summary logic in the browser.

Dashboard capabilities include:

* event, alert, severity, authentication, and source-IP statistics;
* recent alert and rule-distribution views without a charting dependency;
* searchable and filterable alert and event tables;
* keyboard-accessible alert details with existing summary evidence;
* local rule-based and optional AI summary generation;
* detection execution with inserted/detected counts and automatic data refresh;
* connection, loading, empty, validation, success, and safe API error states.

### Frontend installation and configuration

Node.js 22 or newer is recommended. Install the frontend independently from the
Python backend:

```powershell
cd frontend
npm install
Copy-Item .env.example .env
```

`frontend/.env` contains only browser-visible Vite configuration:

```dotenv
VITE_API_BASE_URL=http://127.0.0.1:5000
```

Do not place `AI_API_KEY` or other secrets in a `VITE_` variable. Vite embeds
those variables in browser assets. AI credentials stay in the Flask process,
where the existing summary endpoint uses them.

### Run the backend and frontend together

Terminal 1, from the repository root:

```powershell
python -m pip install -r requirements.txt
$env:FRONTEND_ORIGIN = "http://localhost:5173"
python src/api.py
```

Terminal 2:

```powershell
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite, normally `http://localhost:5173`. The exact
origin must match `FRONTEND_ORIGIN`; the API intentionally does not allow every
cross-origin caller by default.

### Tests and production build check

Backend tests:

```powershell
python -m unittest discover -s tests -v
```

Frontend tests and build:

```powershell
cd frontend
npm test -- --run
npm run build
```

Frontend tests mock every API request and do not require Flask, network access,
or AI credentials. The Vite build is a verification artifact only; this
milestone does not add production deployment configuration.

## Milestone 10: Docker Compose packaging

Docker Compose can run the full application with a production-style local
topology:

```text
Browser -> Nginx frontend -> /api proxy -> Gunicorn/Flask -> SQLite volume
```

Nginx serves the compiled React assets and forwards relative `/api` requests to
the private Compose service name. Gunicorn runs Flask without debug mode. A
named volume stores SQLite data outside the image layers so events, alerts, and
summaries survive normal container replacement.

### Prerequisites and one-command startup

Install Docker Desktop (Windows or macOS) or Docker Engine with the Compose
plugin (Linux). Confirm the engine is running:

```powershell
docker --version
docker compose version
docker info
```

Optional: create a local Docker environment file. It is safe to skip this when
AI summaries are not needed.

```powershell
Copy-Item .env.docker.example .env
```

From the repository root, build and start both services:

```powershell
docker compose up --build
```

Open `http://localhost:8080`. The backend is also bound to the local machine at
`http://localhost:5000` for debugging. Both published ports use the loopback
interface and are not exposed on every host network interface.

Use detached mode when desired:

```powershell
docker compose up --build -d
docker compose ps
docker compose logs -f
```

The frontend waits for the backend health check before starting. Its own health
check goes through Nginx to `GET /api/health`, so it does not report healthy
while the API is unavailable.

### Optional sample data

A new named volume starts with an empty migrated database. Load the bundled
sample SSH events and rule-generated alerts for a portfolio demonstration:

```powershell
docker compose exec backend python src/main.py
```

The import is duplicate-safe. Refresh `http://localhost:8080` afterward.

### Stop, rebuild, and view logs

Stop and remove the containers while preserving SQLite data:

```powershell
docker compose down
```

Rebuild after dependency or Dockerfile changes:

```powershell
docker compose up --build -d
```

Inspect status and logs:

```powershell
docker compose ps
docker compose logs -f
docker compose logs -f backend
docker compose logs -f frontend
```

### Database persistence and intentional reset

SQLite is stored at `/app/data/threat_log.db` inside the backend and mounted
from the named volume `ai-threat-log-analyzer-data`. Keep `DATABASE_PATH` under
`/app/data` when overriding it or the file will not use the persistent mount.

Normal `docker compose down` preserves the volume. To intentionally and
irreversibly delete the Docker-managed events, alerts, and summaries:

```powershell
docker compose down --volumes
```

The next `docker compose up --build` creates a new empty database. This command
does not delete a separate database created by the non-Docker workflow.

### Optional AI configuration

Local rule-based summaries and every non-AI feature work with the AI variables
empty. For AI summaries, copy `.env.docker.example` to the Git-ignored `.env`
file and set:

```dotenv
AI_PROVIDER=openai
AI_MODEL=your-supported-model
AI_API_KEY=your-api-key
```

Never prefix the key with `VITE_`; Vite variables are embedded into browser
assets. Compose passes the key only to the backend process. AI output may still
be incorrect and must be checked against stored evidence.

### Troubleshooting

* If Compose cannot connect to the Docker API, start Docker Desktop or the
  Docker daemon and retry `docker info`.
* If port 8080 or 5000 is already in use, stop the conflicting local process or
  change the host-side port in `docker-compose.yml`.
* If a service is unhealthy, run `docker compose ps` and
  `docker compose logs --tail 100 backend frontend`.
* If the UI loads but API requests fail, verify both services are healthy and
  request `http://localhost:8080/api/health`.
* If an AI request reports missing configuration, either populate the optional
  AI variables and recreate the backend or use the local summary button.

The original non-Docker development workflow remains available:

```powershell
# Terminal 1
$env:FRONTEND_ORIGIN = "http://localhost:5173"
python src/api.py

# Terminal 2
cd frontend
npm run dev
```

## Milestone 11: Transparent local RAG enrichment

Retrieval-augmented generation (RAG) grounds an explanation in retrieved source
material. In this project, SQLite FTS5 searches a small local knowledge base and
returns ranked excerpts before any enrichment is generated. The detector remains
the only component that creates alerts.

```text
Rule-based detector -> stored alert -> FTS5 retrieval -> cited excerpts
                                                        |
                                                        v
                                  local rules or optional AI explanation
                                                        |
                                                        v
                              stored enrichment + immutable citations
```

The bundled corpus contains concise, attributed guidance for the existing SSH
detections from:

* MITRE ATT&CK T1110 Brute Force
* MITRE ATT&CK T1110.003 Password Spraying
* MITRE ATT&CK T1078 Valid Accounts
* MITRE ATT&CK T1087 Account Discovery
* CISA incident-response playbooks
* NIST SP 800-61 Revision 3

Each local JSON document preserves its title, organization, source URL, external
or technique ID, import date, and licensing or attribution note. The content is
paraphrased and intentionally small. © The MITRE Corporation. ATT&CK is a
registered trademark of The MITRE Corporation.

### Import, search, and enrich from the CLI

```powershell
# Import the bundled local JSON, Markdown, and text files
python src/cli.py knowledge ingest

# Search ranked excerpts without a network connection
python src/cli.py knowledge search --query "SSH password spraying"

# Generate deterministic, fully local guidance
python src/cli.py enrich --alert-id 1 --local

# Use the configured AI provider with only the alert and retrieved excerpts
python src/cli.py enrich --alert-id 1 --ai
```

Ingestion is repeatable: unchanged documents and chunks are skipped, while a
changed source is safely replaced without deleting events, alerts, summaries, or
other sources. Import knowledge before requesting enrichment. A clear message is
returned when the knowledge base is empty, no source matches, the alert does not
exist, or optional AI configuration is missing.

### RAG API

The API does not accept arbitrary knowledge paths. `POST /api/knowledge/ingest`
always uses the bundled `knowledge/` directory.

```powershell
# Import bundled sources
Invoke-RestMethod -Method Post http://localhost:5000/api/knowledge/ingest

# Search the local index
Invoke-RestMethod "http://localhost:5000/api/knowledge/search?q=password%20spraying&top_k=5"

# Generate or retrieve local enrichment
Invoke-RestMethod -Method Post `
  -ContentType "application/json" `
  -Body '{"use_ai":false}' `
  http://localhost:5000/api/alerts/1/enrich
Invoke-RestMethod http://localhost:5000/api/alerts/1/enrichment
```

All responses use the existing `{"success": true, "data": ...}` envelope. The
alert detail response also includes the latest stored enrichment.

### Sources, mappings, and safety boundaries

Every enrichment records:

* observed facts copied from the structured alert;
* a possible explanation that states uncertainty;
* data-driven ATT&CK mappings labeled `related`, never `proven`;
* investigation and response checklists;
* the exact retrieved excerpts, source metadata, and retrieval scores;
* local or AI method, provider, model, and creation time.

The dashboard shows those sections and opens only HTTP or HTTPS source links.
AI-assisted enrichment sends the structured alert and top retrieved excerpts,
not raw log messages or the full database. The prompt treats retrieved text as
untrusted, forbids invented evidence, and cannot change alerts, severity,
thresholds, or remediation state. API keys remain backend-only environment
variables and are never written to SQLite or browser assets.

Automated ATT&CK mappings describe resemblance, not attribution or proof of an
intrusion. FTS5 lexical ranking can miss synonymous wording. The small bundled
corpus is not a substitute for current organizational procedures, full threat
intelligence, or analyst judgment. AI output may be incomplete or incorrect and
must be validated against the original evidence.

### Docker usage

The backend image includes the local `knowledge/` directory. After Compose is
running, import and test local enrichment through the persistent database:

```powershell
docker compose up --build -d
docker compose exec backend python src/cli.py knowledge ingest
docker compose exec backend python src/cli.py enrich --alert-id 1 --local
```

Knowledge documents, chunks, enrichments, and citations use the existing SQLite
database in the `ai-threat-log-analyzer-data` volume. No vector database service
or AI key is required for local enrichment.

## Milestone 12: Secure log upload and end-to-end workflow

Analysts can now import OpenSSH authentication logs without copying files into
the repository or container. The dashboard's **Import Logs** page accepts a
`.log` or `.txt` file, shows its name and size before processing, optionally
runs the existing detection rules, reports accepted, duplicate, and rejected
line counts, and keeps a durable import history.

Uploaded content is processed in memory and is never saved as an upload on disk.
The backend stores only structured events, import metadata, a SHA-256 file hash,
and rejected line evidence. Original filenames are reduced to their basename
and are never interpreted as server paths. The API rejects:

* missing, empty, oversized, non-UTF-8, binary, or unsupported files;
* unexpected multipart fields and arbitrary server paths;
* invalid import identifiers, status filters, years, and limits.

The default maximum is 10 MiB. Set `MAX_UPLOAD_SIZE_MB` to a whole number from 1
through 63 before starting Flask or Compose to change the backend limit. Nginx
allows the configured range, while Flask remains the authoritative validator.
The UI provides an early 10 MiB check for the default configuration; the server
always enforces the actual configured value.

Rejected lines are displayed as inert text, never inserted as HTML. Re-uploading
the same file creates a new audit record but does not duplicate events or alerts.
Completely unrecognized text is recorded as a completed import with zero accepted
events and line-level rejection reasons, rather than being mistaken for a server
failure. Detection is skipped when an import contains no valid events, so an
invalid upload cannot generate alerts from unrelated stored evidence.

### Dashboard workflow

With Docker running, open `http://localhost:8080` and select **Import Logs**:

1. choose or drop a `.log` or `.txt` authentication log;
2. leave **Run detections after import** selected unless only ingestion is wanted;
3. optionally supply the year missing from traditional syslog timestamps;
4. select **Upload and import**;
5. use **View events** or **View alerts** to continue the investigation;
6. open an import-history row to review its hash, counts, detection result, and
   rejected-line evidence.

No AI service is called during import or detection. The deterministic detector
still decides whether an alert exists. Summary and RAG actions remain separate,
analyst-initiated operations.

### Import API

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/imports` | Upload and process one multipart log file |
| `GET` | `/api/imports` | List import history with `limit` and `status` filters |
| `GET` | `/api/imports/<import_id>` | Retrieve one import and its rejection details |
| `GET` | `/api/imports/<import_id>/errors` | Retrieve rejected lines for one import |

PowerShell example:

```powershell
curl.exe -X POST `
  -F "file=@tests/fixtures/valid_auth.log;type=text/plain" `
  -F "run_detections=true" `
  -F "year=2026" `
  http://127.0.0.1:5000/api/imports

curl.exe "http://127.0.0.1:5000/api/imports?status=completed&limit=20"
curl.exe "http://127.0.0.1:5000/api/imports/1"
```

The normal response envelope remains:

```json
{
  "success": true,
  "data": {
    "total_lines": 4,
    "parsed_events": 4,
    "inserted_events": 4,
    "duplicate_events": 0,
    "rejected_lines": 0,
    "alerts_inserted": 2
  }
}
```

### Import CLI

The CLI uses the same importer, parser, database functions, and detector as the
API:

```powershell
python src/cli.py import-log tests/fixtures/valid_auth.log
python src/cli.py import-log tests/fixtures/valid_auth.log --year 2026
python src/cli.py import-log tests/fixtures/valid_auth.log --no-detect
python src/cli.py imports
python src/cli.py imports --status completed --limit 20
python src/cli.py import-details --import-id 1
```

Only the explicit local path passed to `import-log` is read. The HTTP API never
accepts or reads a client-supplied server path.

### Automated browser tests

The Playwright suite runs against the production-style Docker stack and covers
the complete user journey: upload, updated statistics, event and alert filters,
local summary, local RAG enrichment with citations, duplicate re-upload, reload
persistence, invalid/empty/oversized/mixed inputs, safe rendering, and API
unavailability.

Install the pinned dependencies and Chromium once:

```powershell
cd frontend
npm ci
npx playwright install chromium
```

Start the stack and run the browser suite:

```powershell
cd ..
docker compose up --build -d
cd frontend
npm run test:e2e
```

Run all unit, component, build, and end-to-end checks:

```powershell
cd ..
python -m unittest discover -s tests -v
cd frontend
npm test -- --run
npm run build
npm run test:e2e
```

Import history and structured records persist in the existing SQLite volume
across normal container recreation. Raw uploaded files do not. There is no
authentication or per-user audit identity yet, so the API remains intended for
trusted local development and must not be exposed directly to untrusted
networks.

## Status

Milestone 12 is implemented on the
`codex/milestone-12-log-upload-e2e` branch.
