# 60–90 second portfolio demo

This walkthrough presents the project as a small security product rather than
as a collection of code files. Use the bundled synthetic data so the demo is
safe and repeatable.

A ready-to-share silent, captioned version is included at
[`docs/demo/ai-threat-log-analyzer-demo.webm`](demo/ai-threat-log-analyzer-demo.webm).

## One-time setup

```bash
docker compose up --build -d
docker compose exec backend python src/cli.py import-log data/sample_auth.log --year 2026
docker compose exec backend python src/cli.py knowledge ingest
docker compose exec backend python src/cli.py summarize --all --local
```

Create the initial Admin with the documented CLI command if the database is
new. Never record a real password or show a populated `.env` file.

## Recording script

**0–15 seconds — Problem and result**

“This is a mini SIEM I built for Linux SSH authentication logs. It turns raw
OpenSSH records into searchable events and security alerts, then gives an
analyst a protected place to investigate them.” Show the dashboard totals and
severity distribution.

**15–35 seconds — Detection pipeline**

“The parser normalizes accepted, failed, and invalid-user events into SQLite.
Four deterministic time-window rules detect brute force, password spraying,
invalid-user enumeration, and a successful login after repeated failures.”
Open the alert queue and point to the different rule types.

**35–60 seconds — Investigation**

Open the critical “Successful login after failures” alert. Point out the source
IP, affected account, time window, related events, stored rule evidence, and
recommended investigation. Scroll to the local summary and cited enrichment.

**60–80 seconds — Engineering and security**

“The React dashboard talks to a Flask API protected by role-based access,
server-side sessions, CSRF controls, and an audit log. Docker runs Gunicorn and
Nginx as non-root users, while a named volume preserves the SQLite data.”

**80–90 seconds — Close**

“The important design choice is that AI never creates alerts. Deterministic
rules create the evidence; local retrieval or an optional LLM only explains
what already exists. The project is fully tested across the Python backend,
React frontend, API journeys, and Docker deployment.”

## Capture screenshots again

With the Docker app running and demo data loaded:

```powershell
$env:DEMO_USERNAME = "your-admin-username"
$env:DEMO_PASSWORD = "your-password"
node frontend/scripts/capture-portfolio-screenshots.mjs
```

The script writes consistent 1440-pixel portfolio images to
`docs/screenshots/`. Credentials are read only from the process environment
and are never written into the repository.
