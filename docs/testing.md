# Testing guide

## Automated layers

| Layer | Command | Main coverage |
|---|---|---|
| Python unit/integration | `python -m unittest discover -s tests -v` | parsing, migrations, queries, detection overlap/idempotency, summaries, RAG, imports, API validation |
| Python syntax | `python -m compileall -q src tests` | importable source and tests |
| React component | `npm test -- --run` in `frontend` | routing, loading/error/empty states, filters, dialog keyboard behavior, safe links, import state |
| Production build | `npm run build` in `frontend` | TypeScript and optimized bundle |
| Browser end-to-end | `npm run test:e2e` in `frontend` | Chromium, Firefox, WebKit; upload-to-investigation flow and responsive direct routes |
| Containers | `docker compose up --build -d` | image build, health, proxy routes, persistent volume, non-root runtime |

External AI calls are mocked. Backend tests use temporary SQLite databases.
Playwright uses a disposable database/volume when
`E2E_EXPECT_CLEAN_DB=1` is set; never point that mode at valued data.

## Release checklist

1. Start from a clean disposable database.
2. Run every automated layer above.
3. Confirm dashboard, events, alerts, and imports routes at desktop, laptop, and
   narrow mobile widths.
4. Upload valid, mixed, duplicate, invalid-extension, empty, binary, and
   oversized fixtures.
5. Confirm filters can be combined and reset, details show evidence, missing
   IDs are friendly, and local summaries/enrichments survive refresh.
6. Recreate containers without deleting the volume and compare API totals.
7. Check both containers have nonzero UIDs, Flask debug is false, Gunicorn is
   the backend command, and production images contain no `.env`, tests,
   `node_modules`, or source tree.
8. Scan logs for tracebacks, SQLite lock errors, and sensitive configuration.

## Performance smoke method

Milestone 13 generated valid in-memory SSH logs at 1,000 and 10,000 lines,
imported each into a new temporary database, timed all detection rules, and
re-imported the same bytes to verify deduplication. It also sent 500 concurrent
read requests across health, stats, events, alerts, and imports while observing
container memory and error logs.

These are bounded developer-machine smoke measurements, not a capacity promise.
Re-run them on intended deployment hardware and define service-level objectives
before production use.
