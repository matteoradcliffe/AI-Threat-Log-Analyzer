# AI Threat Log Analyzer

AI Threat Log Analyzer Version 1.0 is a portfolio-scale mini SIEM for Linux
OpenSSH authentication logs. It parses and normalizes evidence, runs four
deterministic time-window rules, stores investigations in SQLite, and exposes a
CLI, protected Flask API, and responsive React dashboard.

AI is optional. Rule-based detectors alone decide whether alerts exist and
assign severity. Local summaries and cited local enrichment work offline; an
environment-configured LLM can only explain evidence that already exists.

![Security overview showing normalized SSH events and six detected threats](docs/screenshots/dashboard-overview.png)

## Portfolio demo

The dashboard above is running the bundled synthetic SSH sample through the
real Docker stack. It produced 18 normalized events and six alerts across all
four detection rules—no mocked UI data. See the
[60–90 second demo walkthrough](docs/demo-walkthrough.md) for a concise
interview-ready presentation, or
[watch the captioned product tour](docs/demo/ai-threat-log-analyzer-demo.webm).

<details>
<summary>See the alert queue and investigation view</summary>

![Alert investigation queue with six security findings](docs/screenshots/alerts-workspace.png)

![Critical alert detail with rule evidence and local analyst summary](docs/screenshots/alert-investigation.png)

</details>

## Version 1.0 features

- Accepted/failed OpenSSH password parsing, invalid-user structure, normalized
  timestamps, raw evidence, safe migrations, and duplicate prevention.
- SSH brute-force, password-spraying, successful-login-after-failures, and
  invalid-user-enumeration rules with configurable windows.
- Event and alert search across the CLI, API, and browser. API/browser filters
  can be combined; the CLI accepts one primary event or alert filter per run.
- UTF-8 `.log`/`.txt` upload validation, rejected-line reasons, import history,
  optional post-import detection, and no retained uploaded file bytes.
- Deterministic local summaries and optional evidence-constrained AI summaries.
- SQLite FTS5 retrieval over bundled attributed MITRE ATT&CK, CISA, and NIST
  material, with frozen citations and cautious related-technique mappings.
- Local accounts with salted scrypt password hashing, temporary lockout,
  opaque server-side sessions, HttpOnly/SameSite cookies, idle and absolute
  expiry, revocation, and CSRF protection.
- Viewer, Analyst, and Admin authorization through one centralized permission
  map.
- Admin user/session management and secret-free audit logging.
- Non-root Gunicorn and Nginx containers with loopback publishing and a durable
  named SQLite volume.

## Architecture

```mermaid
flowchart LR
    L[Linux OpenSSH log] --> V[Upload validation and import audit]
    V --> P[Parser and timestamp normalization]
    P --> E[(SQLite authentication events)]
    E --> D[Deterministic detection engine]
    D --> A[(SQLite security alerts)]
    A --> X[Local or optional AI explanation]
    A --> R[FTS5 knowledge retrieval]
    R --> G[Cited MITRE / CISA / NIST enrichment]
    A --> API[Protected Flask API]
    X --> API
    G --> API
    API --> UI[React investigation dashboard]
    CLI[Python CLI] <--> E
    CLI <--> A
    U[Authenticated user] -->|HttpOnly session + CSRF token| UI
```

Responsibilities remain separated:

- `src/auth.py`: password, permission, session, CSRF, and identity policy
- `src/database.py`: schema upgrades and parameterized SQLite queries
- `src/parser.py`, `src/log_importer.py`: SSH parsing and safe ingestion
- `src/detector.py`: deterministic alert rules
- `src/ai_summary.py`: local and optional AI explanations
- `src/retriever.py`, `src/enrichment.py`: local retrieval and enrichment
- `src/cli.py`, `src/api.py`: validation and presentation
- `frontend/`: protected React application and centralized credentialed client

See [docs/architecture.md](docs/architecture.md) for trust boundaries and data
flow.

## Quick start with Docker

Requirements: Docker Engine with Compose v2.

```bash
docker compose up --build -d
docker compose ps
docker compose exec backend python src/cli.py users create \
  --username admin --display-name "Administrator" --role admin
```

The Admin command securely prompts twice with `getpass`. There are no default
credentials and normal plaintext password arguments are not accepted. Open
`http://127.0.0.1:8080` and sign in. The public health endpoint is
`http://127.0.0.1:5000/api/health`.

SQLite lives in the default `ai-threat-log-analyzer-data` volume (override it
with `DATA_VOLUME_NAME`). Container replacement and
`docker compose down` preserve it; `docker compose down -v` permanently removes
it. Copy `.env.docker.example` to `.env` for persistent configuration. `.env`
is ignored by Git.

## Local development

Requirements: Python 3.11+ and Node.js 22.12+.

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
npm run install:frontend
python src/cli.py users create --username admin --display-name "Administrator" --role admin
npm run dev
```

`npm run dev` is the single development startup command. It starts the Flask
API on `http://127.0.0.1:5000`, waits for its health check, and then starts the
React/Vite application on `http://localhost:5173`. Vite proxies `/api` to
Flask, so local development does not require a separate CORS setting. If a
healthy API is already listening on port 5000, the command reuses it. Press
Ctrl+C once to stop Vite and any Flask process that this command started. An
API that was already running and merely reused is left running.

On Windows PowerShell, if `npm` is blocked because `npm.ps1` scripts are
disabled, use `npm.cmd run install:frontend` during setup and
`npm.cmd run dev` for normal startup. These commands run the same npm program
without changing the project's behavior or your system execution policy.

Use `npm run dev:frontend` only when intentionally running the frontend by
itself against a separately managed API.

The host database (`data/threat_log.db`) is machine-local and Git-ignored. Its
users, password hashes, sessions, alerts, and investigations do not travel with
Git branches or pulls. Docker's named-volume database is separate from this
host file. Create an initial Admin once for every new database/computer. When
`npm run dev` reports that it is reusing port 5000, login uses that existing
API's database rather than automatically switching to the host database.

## Roles

| Capability | Viewer | Analyst | Admin |
|---|:---:|:---:|:---:|
| Dashboard, events, alerts, imports, stored explanations, knowledge search | Yes | Yes | Yes |
| Own password and sessions | Yes | Yes | Yes |
| Upload, detect, create summaries/enrichments, ingest bundled knowledge | No | Yes | Yes |
| Manage users/all sessions and view audit records | No | No | Yes |

The API returns `401` for missing or invalid authentication and `403` when an
authenticated role lacks permission. UI hiding is a convenience; Flask remains
authoritative. The final active Admin cannot be demoted or deactivated.

## Dashboard pages

- `/`: security totals, outcomes, severity/type distributions, active sources,
  and recent alerts
- `/events`: IP, username, type, time, and limit filters
- `/alerts`: filters, detector evidence, summaries, enrichment, techniques, and
  citations
- `/imports`: authorized upload plus visible import history
- `/account`: password change and own-session revocation
- `/admin/users`: Admin account, role, activation, password, and session tools
- `/admin/audit`: filtered authentication and mutation history

Protected direct links are restored after login. Viewer mutation controls and
Admin navigation are not rendered for unauthorized roles.

## Detection rules

| Rule | Default evidence | Window |
|---|---|---:|
| SSH brute force | 3 failures from one source | 5 minutes |
| Password spraying | failures against 3 distinct users from one source | 10 minutes |
| Successful login after failures | accepted password after 3 same-source failures | 15 minutes |
| Invalid-user enumeration | 3 distinct structured invalid users from one source | 10 minutes |

A match is an investigation lead, not proof of compromise.

## CLI

Commands use `DATABASE_PATH` or `data/threat_log.db`.

```bash
# Investigation
python src/cli.py events [--ip IP] [--user USER] [--type TYPE]
python src/cli.py alerts [--severity SEVERITY] [--type TYPE] [--id ID]
python src/cli.py detect
python src/cli.py import-log data/sample_auth.log --year 2026
python src/cli.py imports --limit 20
python src/cli.py import-details --import-id 1

# Explanation and knowledge
python src/cli.py summarize --alert-id 1 --local
python src/cli.py summarize --alert-id 1
python src/cli.py summarize --all
python src/cli.py knowledge ingest
python src/cli.py knowledge search --query "password spraying" --limit 5
python src/cli.py enrich --alert-id 1 --local
python src/cli.py enrich --alert-id 1 --ai

# Users: password input is interactive
python src/cli.py users create --username admin --display-name "Administrator" --role admin
python src/cli.py users list [--role viewer] [--active true]
python src/cli.py users set-role --username user1 --role analyst
python src/cli.py users activate --username user1
python src/cli.py users deactivate --username user1
python src/cli.py users reset-password --username user1

# Sessions
python src/cli.py sessions list --username user1
python src/cli.py sessions revoke --session-id 5
```

Run `python src/cli.py --help` or a subcommand’s `--help` for exact arguments.

## REST API

JSON uses `{"success": true, "data": ...}` or
`{"success": false, "error": "..."}`. Tracebacks and sensitive configuration
are never returned.

Public:

- `GET /api/health`
- `GET /api/auth/csrf`
- `POST /api/auth/login`

Authenticated identity:

- `POST /api/auth/logout`
- `GET /api/auth/me`
- `POST /api/auth/change-password`
- `GET /api/auth/sessions`
- `DELETE /api/auth/sessions/<id>`

Viewer reads:

- `GET /api/stats`
- `GET /api/events` and `/api/events/<id>`
- `GET /api/alerts` and `/api/alerts/<id>`
- `GET /api/imports`, `/api/imports/<id>`, `/api/imports/<id>/errors`
- `GET /api/knowledge/search`
- `GET /api/alerts/<id>/enrichment`

Analyst mutations:

- `POST /api/imports`
- `POST /api/detections/run`
- `POST /api/alerts/<id>/summarize`
- `POST /api/alerts/<id>/enrich`
- `POST /api/knowledge/ingest`

Admin:

- `GET/POST /api/users`
- `GET/PATCH /api/users/<id>`
- `POST /api/users/<id>/reset-password`
- `POST /api/users/<id>/activate`
- `POST /api/users/<id>/deactivate`
- `GET/DELETE /api/users/<id>/sessions`
- `GET /api/audit-events` and `/api/audit-events/<id>`

Event filters are `ip`, `username`, `event_type`, `start_time`, `end_time`, and
`limit`. Alert filters are `severity`, `alert_type`, `source_ip`, `start_time`,
`end_time`, and `limit`. Audit filters are `actor`, `action`, `outcome`, and
`limit`. Import-list filters are `status` and `limit`; user-list filters are
`search`, `role`, `active`, and `limit`; knowledge search uses `q` and `top_k`.
Summary and enrichment POST bodies accept `{"use_ai": true}` to explicitly
request configured AI generation; local deterministic generation is the
default.

All non-public routes require the HttpOnly cookie. Every state-changing request
also requires the session-bound `X-CSRF-Token`. The React service keeps CSRF
only in memory and automatically sends credentials; no auth material is placed
in URLs, localStorage, or sessionStorage.

## Configuration

The app reads environment variables; it does not load `.env` itself.

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_PATH` | `data/threat_log.db` | SQLite path |
| `FLASK_HOST` / `FLASK_PORT` | `127.0.0.1` / `5000` | development server |
| `FLASK_DEBUG` | `false` | never enabled by default |
| `FRONTEND_ORIGIN` | derived by `npm run dev`; otherwise unset | one exact direct-development CORS origin |
| `MAX_UPLOAD_SIZE_MB` | `10` | upload bound, 1–63 MiB |
| `MIN_PASSWORD_LENGTH` / `MAX_PASSWORD_LENGTH` | `12` / `256` | password bounds |
| `LOGIN_MAX_ATTEMPTS` | `5` | failures before lockout |
| `ACCOUNT_LOCKOUT_MINUTES` | `15` | lockout duration |
| `SESSION_IDLE_MINUTES` | `30` | sliding idle lifetime |
| `SESSION_ABSOLUTE_HOURS` | `12` | non-extendable lifetime |
| `SESSION_COOKIE_NAME` | `threat_analyzer_session` | opaque cookie name |
| `COOKIE_SECURE` | `false` | set `true` behind HTTPS |
| `COOKIE_SAMESITE` | `Lax` | `Lax`, `Strict`, or `None`; None requires Secure |
| `AI_PROVIDER` / `AI_MODEL` / `AI_API_KEY` | unset | optional AI explanation |
| `FRONTEND_PORT` | `5173` local / `8080` Docker | Vite or Docker frontend host port |
| `BACKEND_PORT` | `5000` | Docker backend loopback port (`FLASK_PORT` controls local Flask) |
| `DATA_VOLUME_NAME` | `ai-threat-log-analyzer-data` | durable Docker volume |

Invalid bounds, booleans, cookie names, SameSite values, wildcard CORS, and
SameSite=None without Secure fail at startup.

## Security and evidence boundaries

- Passwords use Werkzeug’s maintained salted scrypt implementation.
- Cryptographically random session and CSRF values are generated with
  `secrets`; SQLite stores only SHA-256 token hashes.
- Sessions have idle/absolute expiry and are revoked on logout, password
  change/reset, deactivation, or explicit action.
- Login failures are generic and temporary lockout does not reveal account
  existence.
- Audit metadata is bounded and strips secret-like password, hash, token, CSRF,
  cookie, authorization, and API-key keys.
- Parameterized SQL, strict allowlists, safe filenames, upload bounds, exact
  CORS, non-root containers, and generic errors reduce common attack paths.
- AI receives only stored alert/retrieved evidence, cannot create alerts or
  modify severity/thresholds, and is mocked in tests.
- AI output may be wrong and requires analyst validation. ATT&CK mappings show
  related behavior, not proof that a technique occurred.

Version 1.0 is designed as a portfolio and local/trusted-network platform.
Authentication does not replace TLS: enable `COOKIE_SECURE` and terminate TLS
before non-loopback use. SQLite and one Gunicorn worker do not provide
multi-instance production scalability. There is no automated blocking,
remediation, live collection, OAuth, public registration, or password recovery.
The browser's upload precheck is capped at the default 10 MiB; lowering
`MAX_UPLOAD_SIZE_MB` is enforced by Flask, while raising it does not currently
raise the browser-side cap.

## Knowledge attribution

Bundled JSON records attribute MITRE ATT&CK (Brute Force, Password Spraying,
Valid Accounts, Account Discovery), CISA incident-response playbooks, and NIST
SP 800-61r3. Each includes organization, source URL, identifier, license
information, and import date. Review the source metadata before redistribution.

## Testing

```bash
python -m unittest discover -s tests -v
python -m compileall src tests
python -m pip check

npm test
npm run build
npm run audit:frontend

# Against an isolated running stack and runtime-only Admin
E2E_BASE_URL=http://127.0.0.1:8080 \
E2E_ADMIN_USERNAME=admin E2E_ADMIN_PASSWORD='runtime-value' \
npm run test:e2e
```

External AI calls are mocked and backend tests use temporary databases.
Version 1.0 verification completed on 2026-07-30 and was repeated on 2026-07-31:
136 backend tests, 33 frontend
tests, and 34 Playwright journeys across Chromium, Firefox, and WebKit, with two
duplicate clean-install checks intentionally skipped. See
[docs/testing.md](docs/testing.md) and
[docs/final_validation_report.md](docs/final_validation_report.md).

## License

Project code is available under the [MIT License](LICENSE). Third-party
knowledge remains subject to attribution and license metadata in each source.
