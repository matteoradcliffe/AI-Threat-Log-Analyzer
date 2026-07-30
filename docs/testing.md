# Version 1.0 testing guide

## Automated layers

| Layer | Command | Coverage |
|---|---|---|
| Backend | `python -m unittest discover -s tests -v` | parser, migrations, query parameterization, rules, summaries, RAG, uploads, alert triage/notes/export, auth/RBAC/CSRF/sessions/audit/CLI/API |
| Python syntax/deps | `python -m compileall src tests`; `python -m pip check` | imports/bytecode and requirement consistency |
| Frontend | `npm test -- --run` | investigation UI, alert workflow/bulk triage/notes, login/logout/expiry, roles, hidden actions, account/users/audit, XSS rendering, centralized CSRF/401/403, storage boundary, keyboard behavior |
| Build/deps | `npm run build`; `npm audit` | TypeScript/Vite production bundle and locked dependency audit |
| Browser | `npm run test:e2e` | Chromium, Firefox, WebKit real-cookie auth/RBAC, triage, assignment, notes, export, and persistence journeys |
| Containers | `docker compose config`; `docker compose build`; `docker compose up -d`; `docker compose ps` | production images, proxy, health, non-root runtime, volume |

External AI calls are mocked. Backend tests use temporary SQLite files. Browser
tests require an isolated database and Admin created at runtime; passwords are
supplied only through environment variables.

```bash
export E2E_BASE_URL=http://127.0.0.1:8080
export E2E_ADMIN_USERNAME=runtime-admin
export E2E_ADMIN_PASSWORD='runtime-only-value'
export E2E_EXPECT_CLEAN_DB=1
cd frontend
npm run test:e2e
```

The clean-database assertion runs once in Chromium; Firefox and WebKit skip
that duplicate assertion but run every role/security journey.

## Authentication/security matrix

Backend regression coverage includes:

- salted scrypt hashing, password bounds, safe serialization
- username normalization, case-insensitive uniqueness, and injection strings
- generic incorrect/inactive/unknown login failures and temporary lockout
- opaque session creation/hash storage, fixation prevention, tamper/malformed
  cookie handling, idle and absolute expiry
- logout, deactivation, reset, change-password, and explicit revocation
- valid/missing/wrong/cross-session CSRF; GET without CSRF
- Viewer, Analyst, Admin permissions; escalation and direct-route denial
- own vs cross-user session controls and final active Admin protection
- open-redirect rejection, oversized inputs, untrusted CORS, secret-free errors
- route inventory for every non-public Flask view
- audit metadata stripping and safe API fields

Frontend/browser coverage includes login success/failure, protected return
paths, logout invalidation, session expiration, role navigation/actions,
Admin user/audit tools, password/session workflows, CSRF rejection, lockout,
responsive widths, focus behavior, inert XSS strings, triage persistence,
filtered exports, and no auth writes to browser storage.

## Isolated Docker release procedure

1. Choose alternate loopback ports, Compose project, and named volume.
2. Build and start both services.
3. Create a runtime Admin using the interactive CLI.
4. Run all Playwright projects against Nginx.
5. Create Viewer/Analyst users and exercise restrictions.
6. Upload, detect, summarize, enrich, verify citations, and inspect audit.
7. Change a password and confirm all old sessions fail.
8. Recreate containers without removing the volume and verify data/users/audit
   records and non-revoked sessions persist.
9. Confirm backend/frontend UIDs are nonzero, Gunicorn is the backend command,
   debug is false, and production images contain no `.env`, tests, test output,
   credentials, databases, uploads, or frontend source.
10. Remove only the isolated project/volume.

Never use `E2E_EXPECT_CLEAN_DB=1`, destructive session/password checks, or
`docker compose down -v` against valued data.

## Release commands

```text
python -m unittest discover -s tests -v
python -m compileall src tests
python -m pip check
cd frontend
npm test -- --run
npm run build
npm audit
npm run test:e2e
cd ..
docker compose config
docker compose build
docker compose up -d
docker compose ps
git diff --check
git status
git ls-files
```
