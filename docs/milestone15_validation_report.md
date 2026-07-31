# Milestone 15 feature-lab validation report

Date: 2026-07-30

Branch: `codex/post-v1-feature-lab`

Baseline: tagged Version 1.0 on `main`

## Delivered feature pack

- Alert states: open, investigating, resolved, and dismissed
- True-positive, false-positive, benign, duplicate, and inconclusive
  dispositions
- Assignment to an active Analyst or Admin
- Immutable, author-stamped investigation notes
- Single-alert and bulk triage
- Queue filters, unassigned counts, and dashboard status metrics
- Filtered CSV/JSON export with spreadsheet-formula protection
- One-command local startup with a same-origin Vite development proxy
- Permission checks and secret-free audit events for every mutation/export
- Backward-compatible SQLite column/table migrations
- Smaller Alpine backend image and removal of unused vulnerable Nginx modules

## Automated results

| Layer | Result |
|---|---|
| Backend unittest suite | 144 passed |
| Frontend Vitest suite | 36 passed |
| TypeScript/Vite production build | Passed |
| Combined local launcher and same-origin proxy smoke | Frontend 200, API healthy, CSRF handshake valid |
| Clean-stack Playwright matrix | 37 passed across Chromium, Firefox, and WebKit; 2 duplicate clean-install checks intentionally skipped |
| Final triage smoke after container hardening | 3 passed across Chromium, Firefox, and WebKit |
| Python compile/import check | Passed |
| Python dependency consistency | Passed |
| Ruff correctness rules (`E4`, `E7`, `E9`, `F`) | Passed |
| `pip-audit` | No known vulnerabilities |
| `npm audit` | No known vulnerabilities |
| Bandit high-severity scan | No findings |
| Docker Scout, backend final image | 0 critical, high, medium, or low findings |
| Docker Scout, frontend final image | 0 critical, high, medium, or low findings |

External AI calls remained mocked. Backend tests used temporary databases.
Browser tests used a dedicated Compose project, alternate loopback ports,
runtime-only Admin credentials, and a dedicated named volume.

## Production-stack checks

- Both services became healthy behind the Nginx same-origin proxy.
- Backend ran as UID 100 and frontend as UID 101.
- Gunicorn remained the backend command and `FLASK_DEBUG=false`.
- Container images contained no `.env`, credentials, tests, test artifacts,
  database files, uploaded logs, `node_modules`, or frontend source.
- Before and after forced container recreation, the isolated database retained
  identical counts: 16 users, 36 events, 16 alerts, 3 notes, 3 resolved alerts,
  and 157 audit events.
- The isolated containers, network, and volume were removed after validation.

## Defects found and corrected during validation

1. Low-level note storage depended on the authentication table already
   existing. The note keeps an immutable author snapshot without that schema
   coupling, while its alert foreign key still cascades correctly.
2. The browser created a detached export link, so real download events did not
   fire. The link now enters the document briefly and revokes its object URL
   after the click.
3. Empty UI filter values were sent to the strict export API and caused a 400.
   The centralized client now omits empty and UI-only values.
4. CSV cells could preserve a formula-like username. Formula-prefixed text is
   now escaped for spreadsheet use; JSON preserves the original stored value.
5. The original Debian backend base contained system CVEs. The final Alpine
   image has none detected and is approximately 19 MB.
6. Two unused Nginx dynamic modules pulled in a vulnerable XML library. The
   modules were removed; proxy health and the cross-browser triage journey
   still pass.
7. Repeated bulk resolution could replace the original resolution timestamp.
   Bulk updates now preserve the first resolution time until an alert reopens.

No test suite can prove the absence of every future defect. This report records
the tested state of the branch and the scanners' databases on the date above.
