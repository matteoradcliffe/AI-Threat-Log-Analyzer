## Completed milestones

### Milestone 4

Implemented SQLite alert storage and four SSH authentication rules: brute force,
password spraying, successful login after failures, and invalid-user enumeration.

### Milestone 5

Implemented explicit-year timestamp normalization, structured invalid-user data,
safe SQLite migrations, timestamp ordering, configurable sliding detection
windows, window-aware alert evidence and deduplication, representative sample
data, and regression tests.

### Milestone 6

Implemented an argparse command-line investigation interface with readable event
and alert tables, reusable parameterized database filters, shared detection
orchestration, friendly empty results, and temporary-database CLI tests.

### Milestone 7

Implemented optional evidence-bound AI explanations for existing alerts, an
offline rule-based fallback, environment-only provider configuration, separate
deduplicated summary storage, alert-detail display, safe database migration, and
fully mocked AI tests. Detection remains rule-based and independent of AI.

### Milestone 8

Implemented a Flask REST API for filtered events and alerts, alert detail with
summaries, detection reruns, local or optional AI summaries, dashboard statistics,
strict request validation, consistent JSON errors, configurable exact-origin
CORS, environment-based server configuration, and temporary-database API tests.
