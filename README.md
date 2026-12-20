# Spotzy Parking Management System

The authentication module connects a React frontend to FastAPI and PostgreSQL.
It supports password and Google sign-in, account recovery, linked sign-in methods
and separate user and administrator dashboards.

- [How Spotzy authentication works, with diagrams](document/spotzy-authentication.md)
- [Backend setup, database migrations and API reference](backend/README.md)
- [React setup and browser routes](frontend/README.md)
- [Authentication design and implementation plan](backend/spotzy_authentication_module_plan.md)

## Run the automated checks

Use Python 3.12, uv, Node 22.22 or a compatible version, npm and PostgreSQL server
tools. Run as a non-root user. From the project root, install the frontend before
running pytest so the React integration test is available.

```sh
(cd frontend && npm ci && npm test && npm run lint && npm run build && npm run check:deployment)
(cd backend && uv sync --locked && uv run --locked ruff check app migrations tests && uv run --locked ruff format --check app migrations tests)
(cd backend && uv run --locked pytest -q -rs)
```

The tests use temporary databases. There is no need to migrate the application
database for this suite. Review any skipped tests before accepting the result.
Run the HTTP integration journeys separately with the following command.

```sh
(cd backend && uv run --locked pytest -q -rs -s tests/test_frontend_integration.py)
```

The [pytest harness](backend/tests/test_frontend_integration.py) starts FastAPI
on an ephemeral loopback port and applies the migrations to a private PostgreSQL
cluster with TCP disabled. It runs the [React forms](frontend/integration/registration.jsx)
in jsdom over HTTP using the real API client and a test cookie jar. The suite
checks password registration, email verification, reload, password change and reset,
both logout modes, new and returning Google users, and an administrator's dashboard.
It checks the persisted account records and session revocation before teardown.

The Google provider uses local RSA keys and simulated authorization responses.
The SMTP client captures email links in a temporary test inbox. The suite never
requires a real mailbox, Google account or application database.

## Before deploying

| Area | What the automated checks cover | What still needs a deployed environment |
| --- | --- | --- |
| Database | Alembic upgrade, downgrade, schema parity, locking and rollback on disposable PostgreSQL | Confirm the intended target and backup, apply migrations there and run the [database checks](backend/README.md#database-migrations). |
| Web hosting | Production bundle, same-origin fallback, HTTPS API override and rejection of invalid API origins | Serve React routes through the SPA fallback. Route `/api/` to FastAPI first when using one origin. Check HTTPS, deep links, CORS, cookies, reloads and multiple tabs in a real browser. |
| Google | Authorization URL, code exchange, signed claims, identity collisions, linking and first-password proof against a simulated provider | Register the exact callback URI, enable the [Google auth_time claim](https://developers.google.com/identity/openid-connect/openid-connect) and test fresh authentication, cancellation and both login journeys with a test account. |
| Email | Message generation, link consumption, expiry, replacement and mocked STARTTLS authentication | Verify authenticated SMTP, sender identity and delivery of both emails to a test inbox. |
| Operations | Configuration validation, role enforcement, rate limits, retry headers and secret redaction tests | Set `APP_ENV` to staging or production, provide persistent secrets, check proxy handling of client addresses and exclude request bodies, OAuth query strings, authorization headers, cookies and redirect URLs from logs. |

Use a single API worker and replica while OAuth state, one-use Google proofs and
rate limits live in process. Restarts discard pending attempts and reset counters.
Email tasks also run in process and have no durable delivery queue. Move shared
state to atomic storage before scaling. Access JWTs can remain usable for up to
15 minutes after logout or recovery. Administrator MFA remains a separate
pre-production task in the authentication plan.
