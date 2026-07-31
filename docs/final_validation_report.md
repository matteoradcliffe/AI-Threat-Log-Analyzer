# Version 1.0 / Milestone 14 validation report

Release date: 2026-07-30

Post-release audit: 2026-07-31

Implementation branch: `codex/milestone-14-auth-rbac`
Annotated release tag: `v1.0.0` at `e050c22`

## Release scope

Milestone 14 adds local authentication, Viewer/Analyst/Admin permissions,
server-side session hashes, HttpOnly/SameSite cookies, session-bound CSRF,
lockout/expiry/revocation, interactive user/session CLI tools, Admin user and
audit interfaces, complete API protection, and audit records for authentication
and existing mutations. No Milestone 15 work was started.

## Security design

- Werkzeug salted scrypt password hashing; passwords are never stored or
  accepted as ordinary CLI arguments.
- `secrets.token_urlsafe` session/CSRF values; SQLite stores SHA-256 hashes.
- Pre-login and authenticated CSRF bindings.
- Idle and absolute expiry plus logout, password, deactivation, and manual
  revocation.
- Generic login errors and configurable temporary lockout.
- Central named-permission map and route-inventory enforcement.
- Final active Admin protection.
- Secret-key stripping and value bounds for audit metadata.
- Exact optional CORS origin; credentialed wildcard rejected.

## Automated results

- Backend: 136 tests passed.
- Frontend: 33 Vitest/React/API-service tests passed.
- Playwright: 34 passed across Chromium, Firefox, and WebKit; 2 duplicate
  non-Chromium clean-install checks intentionally skipped.
- Python compilation and `pip check`: passed.
- TypeScript/Vite production build: passed.
- `npm audit`: zero known vulnerabilities.
- Docker Compose configuration, image builds, health checks, and proxy: passed.

All external AI/network provider calls remained mocked; local explanation paths
were used.

## Real issues found and fixed

- Old API tests bypassed the new auth boundary; the fixture now creates a
  runtime Admin and uses the real CSRF/cookie flow.
- The authenticated React bootstrap initially called `/auth/me` for signed-out
  users, causing expected 401 console noise. It now uses the public CSRF
  handshake’s authenticated state first.
- Older component tests clicked navigation before async session bootstrap
  finished; readiness is now explicit.
- Admin navigation overflowed at narrow mobile widths; the navigation bar now
  scrolls internally without document overflow.
- A long authenticated display name could still overflow the mobile header;
  the final tagged fix stacks the header actions and safely truncates the name.
- Overlapping unfiltered/filtered alert requests could let a stale response
  overwrite the newest filters; a request serial discards stale completions.
- Admin session/password dialogs lacked complete keyboard handling; Escape,
  focus trap, and opener restoration were added.
- Password reset initially relied on a browser prompt; it now uses a masked,
  accessible application dialog.
- Browser selectors ambiguous between navigation/action labels were tightened.

Each behavior has regression coverage.

## Post-release startup maintenance

After `v1.0.0`, `main` added root npm aliases and the combined `npm run dev`
supervisor. It starts or reuses Flask, waits for API health, launches Vite, and
uses a same-origin local `/api` proxy. These maintenance commits do not change
the Version 1.0 feature boundary and are not Milestone 15.

The 2026-07-31 audit repeated all 136 backend tests, all 33 frontend tests, the
production build, compilation/dependency checks, npm audit, a real combined-
startup/auth-bootstrap smoke test, and all Playwright projects (34 passed; 2
duplicate clean-install checks intentionally skipped). At the time of that
audit, it also inspected every remote head, commit, PR ref, tag, and local
reflog and found no pushed experimental commit outside `main`. A post-v1
feature lab was subsequently pushed to `origin/codex/post-v1-feature-lab`; it
remains intentionally separate from `main` and is not part of the Version 1.0
validation boundary.

## Browser and role validation

Real browsers verified unauthenticated return-to-login, Viewer read-only
controls/direct Admin denial, Analyst upload/detection/local
summary/enrichment, Admin user management/audit visibility, logout invalidation,
missing-CSRF rejection, temporary lockout, password-change revocation across
two sessions, direct protected routes, and desktop/tablet/mobile overflow.

No real AI request was made.

## Docker and persistence

Validation used an isolated Compose project, alternate loopback ports, and a
disposable named volume. Backend and frontend ran healthy as non-root users;
Gunicorn served Flask, Nginx served/proxied React, Flask debug remained false,
and same-origin cookies/CSRF worked through Nginx.

Events, alerts, imports, users, password hashes, sessions/revocations, audit
records, knowledge, summaries, and enrichment survived container recreation
with the same volume. No default Admin was created: setup used the interactive
CLI. Image/file audits found no `.env`, credentials, tests, test output,
databases, uploads, or frontend source in production images.

## Knowledge and AI boundaries

The bundled MITRE ATT&CK, CISA, and NIST JSON records retain source, identifier,
license, and import metadata. Retrieval is local lexical FTS5 over this small
curated corpus. ATT&CK mappings indicate related behavior, not proof. AI is
optional, explanation-only, and requires analyst validation.

## Remaining limitations

Version 1.0 is a portfolio and local/trusted-network platform. Authentication
does not replace TLS; `COOKIE_SECURE=true` and HTTPS termination are required
outside loopback use. SQLite/single-worker topology limits multi-instance
production scalability. Only selected OpenSSH password lines are supported and
syslog input requires an operator-supplied year. There is no public
registration, OAuth, email recovery, automated blocking, live collection, or
autonomous remediation.

## Release conclusion

Milestone 14 was fast-forwarded to `main`, critical checks passed on `main`, and
the annotated `v1.0.0` tag was pushed at `e050c22`. Version 1.0 is complete.
Later startup/documentation maintenance remains on `main`; no further feature
milestone has been started.
