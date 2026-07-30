# Milestone 13 validation report

Date: 2026-07-29

Branch: `codex/milestone-13-final-stabilization`

## Environment and commands

Validation ran on Windows in PowerShell with Python 3.14, Node.js 22, Docker
Desktop/Compose v2, and Playwright 1.61.1. The container runtime used the pinned
Python 3.13, Node 22, and Nginx 1.30 images.

Primary commands were:

```text
python -m unittest discover -s tests -v
python -m compileall -q src tests
npm test -- --run
npm run build
npm run test:e2e
docker compose config --quiet
docker compose up -d --build
git diff --check
python -m pip check
npm audit --audit-level=high
```

## Scope audit

Milestones 1–12 were traced from parser input through SQLite, detectors, CLI,
API, React UI, local/AI explanations, cited knowledge retrieval, upload history,
and containers. The implementation matches the planned product boundaries.

## Stabilization fixes

- Browser paths now preserve page state across refresh, history, and direct
  links.
- Dashboard recent alerts now query newest records rather than the oldest
  limited rows.
- Narrow import layouts no longer overflow horizontally.
- Dialogs trap keyboard focus, close with Escape, and restore opener focus.
- Client forms show their own friendly validation instead of browser-native
  interruptions.
- Multi-megabyte upload sizes display in MiB.
- Detection-run bodies and repeated query, form, or file fields are rejected.
- Nginx now runs unprivileged on port 8080; configurable loopback host ports and
  volume names support isolated testing.

Every behavior fix has automated regression coverage.

## Automated results

Final counts are recorded after the release commands complete:

- Python tests: 116 passed
- React tests: 21 passed
- Playwright: 13 passed, 2 intentionally skipped (the clean-database assertion
  runs once in Chromium); Chromium 5, Firefox 4, WebKit 4
- TypeScript production build: passed
- Python compile check: passed
- Docker build and health checks: passed

## Manual browser audit

The in-app browser opened the live dashboard, confirmed API connectivity,
visited direct investigation routes, reviewed alert evidence, and exercised the
dialog keyboard behavior. Escape closed alert details and focus returned to the
originating alert row. The real-browser flow also uploaded a log, viewed events
and alerts, reran detections, created and refreshed a local summary and local
enrichment, displayed ATT&CK context and safe citations, and checked unexpected
console/page errors. No real AI request was made.

## Docker and persistence

Both production services ran healthy. Backend UID was 999; frontend UID was 101.
The backend command was Gunicorn and the frontend image declared user `nginx`.
Direct `/`, `/events`, `/alerts`, `/imports`, and proxied `/api/health` requests
returned 200. Event/alert totals matched after `docker compose down` and
recreation with the same named volume. Image scans found no `.env`, test,
upload, or `node_modules` artifacts, and no frontend source tree.

## Performance and repeated-request smoke results

On the audit workstation:

| Input | Import | Detection | Duplicate re-import |
|---:|---:|---:|---:|
| 1,000 lines | 0.107 s | 0.014 s | 0.037 s |
| 10,000 lines | 0.235 s | 0.101 s | 0.254 s |

All lines parsed, all duplicate events were recognized, and the deliberately
distributed fixture produced no alerts. A batch of 500 concurrent API reads
completed successfully in 2.032 seconds (about 246 requests/second), with no
SQLite lock errors. Observed backend memory changed from 48.93 MiB to
49.28 MiB and frontend memory from 17.30 MiB to 17.18 MiB. These are local smoke
figures, not production benchmarks. A separate 100-request concurrent knowledge
search batch also completed without failure in 0.376 seconds.

## Security review

Verified parameterized SQL, request allowlists, numeric/time/type validation,
safe multipart handling, upload caps and strict UTF-8 parsing, basename-only
filenames, duplicate protection, generic errors, exact-origin CORS, loopback
Docker publishing, non-root containers, disabled production debug mode, no
committed secrets, no external calls in tests, and AI isolation from detection.
`pip check` found no broken Python requirements and `npm audit` reported zero
known vulnerabilities in the locked frontend dependency tree.

## Release limitations

The application is release-ready as a small trusted-network investigation tool.
It is not an internet-facing multi-tenant service: it has no authentication,
authorization, TLS, distributed queue, or automated response. It supports a
focused subset of OpenSSH password logs, requires an explicit year for syslog
input, uses a single-host SQLite/Gunicorn topology, and offers a small lexical
local knowledge corpus. AI and ATT&CK context require analyst verification.
