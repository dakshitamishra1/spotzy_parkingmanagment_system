# Spotzy backend

FastAPI exposes `GET /api/health`, password registration, email verification, password
and Google login, account linking, password setup and recovery, session management,
the current profile and an admin summary.
See `/docs` for request schemas and the
[authentication plan](spotzy_authentication_module_plan.md) for the implementation sequence.

## Run locally

Run the following commands from `backend/` with Python 3.12 and uv.

```sh
uv sync --locked
test -f .env || cp .env.example .env
```

Set `DATABASE_URL` in `.env` to the PostgreSQL connection string for your local database.
Keep this file private. Start the API with `uv run uvicorn app.main:app --reload`.
Visit [the health route](http://localhost:8000/api/health) to check that the API responds.
The health route does not connect to PostgreSQL.

For the React app, run `npm ci` and `npm run dev` from the repository's `frontend/` directory.
See the [frontend guide](../frontend/README.md) for React routes and session behavior.
Use `localhost` for both services. The browser origin must match `FRONTEND_ORIGIN` exactly,
including its port. If you change ports, update the origins and the server launch commands.

## Configuration

Environment variables override the values in [the example configuration](.env.example)
once copied to `.env`. Setting `APP_ENV=test` in the process skips the local file.

- **Signing.** In development or test, an empty `JWT_SECRET` creates a temporary key.
  Access tokens signed with it will stop working after restart. For a persistent key,
  generate a private random value as shown in the example. Staging and production
  require a key of at least 32 bytes shared by the API workers. Never put it in React.
- **Browser.** Allow credentialed requests from the configured frontend origin only.
  Use same-site HTTPS origins in staging and production. The API allows the
  `X-Spotzy-CSRF` header in preflight responses. Cookie-authenticated POSTs check its value
  and the exact request origin. See [FastAPI CORS](https://fastapi.tiangolo.com/tutorial/cors/).
- **Google.** Set the client ID and secret together. The registered callback is
  `API_ORIGIN` followed by `/api/v1/auth/google/callback`. The local default is
  `http://localhost:8000/api/v1/auth/google/callback`.
- **Email.** The local defaults target an SMTP capture server on port 1025.
  Staging and production require a configured sender, SMTP host and authenticated STARTTLS.
  Registration, resend and recovery use this provider. Run a local SMTP capture server to receive
  development mail. Never use production credentials in the frontend.
- **Rate limits.** Per-minute budgets cover login, registration, verification, resend
  and recovery requests. The current counters are in memory per API process.
  Choose shared
  [limits storage](https://limits.readthedocs.io/en/stable/storage.html) before running
  multiple production workers so that they enforce the same budgets.

## Temporary local sign-in without verification

Set `REQUIRE_EMAIL_VERIFICATION=false` in `backend/.env` and restart FastAPI to
skip email verification in development. Registration goes to sign-in. Active
password accounts, including pending ones, can sign in with their existing password.
Registration and resend skip mail and return `verification_required: false`
regardless of whether the address exists. No account is marked verified by this
setting. The verified account count and password recovery still require actual
email verification. Google continues to require a verified provider identity.

Set the option back to `true` and restart FastAPI to restore the requirement.
Users without a verified email can then request a fresh link when they sign in.
The default is `true`. Staging and production reject `false`.

## Verification mail troubleshooting

The default `localhost:1025` expects a running local mail capture server. Look in
that server's test inbox. To deliver to a real inbox, put your outgoing provider's
SMTP settings in the private `backend/.env`. Google sign-in credentials do not
configure email delivery.

For example, a Gmail sender with an eligible [app password](https://support.google.com/accounts/answer/185833)
can use these [Gmail STARTTLS settings](https://support.google.com/mail/answer/7104828).
Enable 2-Step Verification on the sender account and create an app password for Spotzy.
Use your own sender address in both address fields. Keep credentials out of Git and chat.

```dotenv
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_STARTTLS=true
SMTP_USERNAME=your-sender@gmail.com
SMTP_PASSWORD=replace_with_sender_app_password
EMAIL_FROM=your-sender@gmail.com
```

From `backend/`, run `uv run --locked python -m app.config.check_smtp`. This checks
the connection, configured TLS and login without sending mail. A successful check
does not establish inbox delivery. Restart FastAPI after configuration changes.

For an existing pending account, open [email verification](http://localhost:5173/verify-email),
enter the registered address and select **Resend verification email**. Repeating
registration does not send another link. Only the newest link works. If the message
is missing, check the backend log for an SMTP error and the recipient's spam folder.
For local development, open the link on the computer running the React app because
`FRONTEND_ORIGIN` defaults to localhost.

## Database migrations

Run these commands from `backend/` after checking that `DATABASE_URL` points to the
intended database. The API and Alembic share the SQLAlchemy engine and metadata.

```sh
uv run --locked python -m app.config.test_connection
uv run --locked alembic current
uv run --locked alembic upgrade head
uv run --locked alembic check
```

Revision `1692919b3336` adds `users`, `refresh_tokens` and `verification_tokens`.
Alembic records the applied revision in `alembic_version`. Review the SQL without
connecting by running `uv run --locked alembic upgrade head --sql`.
Downgrading this revision drops all three authentication tables and their data.
Use the isolated test below for rollback checks.

## Passwords and opaque tokens

Use [the shared helpers](app/utils/security.py) from a synchronous service or worker
thread. Argon2id hashing uses 64 MiB, three iterations and four lanes. Benchmark this
configuration under expected concurrency before deployment.

- Pass the exact password to `hash_password` after validating the new-password policy.
  Save the result in `users.password_hash`. Never trim or lowercase the password.
- Call `verify_password` even when the lookup failed. Pass `None` for a missing password
  hash so unknown accounts and Google-only accounts also perform an Argon2id check.
- For refresh, verification and reset tokens, use `generate_opaque_token`. Store only
  the SHA-256 digest returned by `hash_opaque_token`. Reveal the generated `SecretStr`
  with `get_secret_value()` only when delivering the cookie or email. Hash the incoming
  token for lookup and check its purpose, expiry and status in the relevant service.
  Treat invalid token formats as authentication failures. Never log credentials or hashes.

See [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
and [FastAPI's dummy password check](https://fastapi.tiangolo.com/tutorial/security/oauth2-jwt/).

## Registration, verification and login

Apply the database migration first. Send JSON by POST under `/api/v1/auth`.
The table describes the default policy. Registration and resend return the server's
`verification_required` flag so the UI can also follow the [local setting](#temporary-local-sign-in-without-verification).
The API rejects extra fields, including `role` and `is_active`, with 422.

| Path | JSON fields | Outcome |
| --- | --- | --- |
| `/register` | `full_name`, `username`, `email`, `password` | 202 for valid submissions. Only a new account receives a link. Duplicates leave the existing credentials and verification link unchanged. |
| `/resend-verification` | `email` | 202 whether or not the account exists. For active pending users, a fresh link replaces the previous one. |
| `/verify-email` | `token` | 200 once. Invalid, expired, replaced and consumed links return 400. Verification does not create a session. |
| `/login` | `identifier`, `password` | A verified, active account gets a bearer token and a refresh cookie. Invalid credentials and inactive accounts receive 401. A correct password for a pending account receives 403. |

Full names are trimmed and limited to 120 characters. Usernames contain 3–32 ASCII
letters, digits, dots, underscores or hyphens. Email and username lookups ignore case.
Use either as the login identifier. New passwords accept 10–128 characters, including
Unicode and spaces. Blank passwords are rejected. Password confirmation belongs in the UI.
See [NIST password guidance](https://pages.nist.gov/800-63-4/sp800-63b.html).

The server schedules SMTP delivery after the database transaction commits. A 202 response
does not guarantee delivery. If delivery fails, check the SMTP configuration and request
a resend. The background task runs in the API process and has no persistent retry queue.

The verification link uses `FRONTEND_ORIGIN/verify-email#token=…`. The React page
removes the fragment from browser history. Select **Verify email** to submit the token
to `POST /api/v1/auth/verify-email`.
Opening the link alone does not verify the address. Links expire after 60 minutes by default.

Each endpoint has a moving one-minute limit per client IP. Registration and resend also
limit by email, and login by normalized identifier. The defaults are three registrations,
two resends, five verifications and five login requests. Rate-limited requests receive
429 with a `Retry-After` header in seconds.

## Google registration and login

1. Use a [Google web application OAuth client](https://developers.google.com/identity/openid-connect/openid-connect).
   Register the exact callback URL `http://localhost:8000/api/v1/auth/google/callback`
   for local development. The backend derives this URL from `API_ORIGIN`.
2. Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in the backend environment and
   restart the API. If both are blank in development, starting Google login returns 503.
3. Navigate the browser to `GET /api/v1/auth/google` on the API origin. The 302 redirect
   starts the Google authorization-code flow with PKCE S256. A temporary HttpOnly
   cookie binds the callback to the browser. Use the same hostname throughout.
4. Google returns to `GET /api/v1/auth/google/callback`. The server consumes the state,
   exchanges the code, verifies the signed ID token and issues a Spotzy refresh cookie.
   A 303 redirect sends the browser to `FRONTEND_ORIGIN/auth/google/complete`.
   React calls refresh once and loads the current profile before choosing a dashboard.
   No credentials are included in the frontend redirect.

The server looks up the case-sensitive Google subject. A known identity keeps its
original email and database role. A new identity with an unused verified email creates
a `USER` without a password or username. A matching email alone never signs the user in
or links accounts. The login page receives one of three error codes on failure.

| Redirect to `/login` | Meaning |
| --- | --- |
| `?error=google_link_required` | Sign in to the existing account before linking Google in settings. |
| `?error=google_sign_in_failed` | Sign-in was declined, invalid, expired, replayed or unavailable for this account. |
| `?error=google_unavailable` | The provider or signing keys were unavailable. Start a fresh sign-in later. |

Run one API process for this configuration. Up to 4,096 pending Google attempts are
kept in memory for `OAUTH_STATE_MINUTES` (default 5). A restart invalidates pending
attempts. Before using multiple workers, move pending state to shared storage with
atomic one-time consumption. Both routes use the login rate limit per IP. Exclude
callback query strings, cookies and redirect headers from reverse proxy and tracing logs.

## Account settings and password recovery

Use JSON POST requests under `/api/v1/auth`. For these four settings operations send
`Authorization: Bearer <access_token>`, `X-Spotzy-CSRF: 1` and `credentials: 'include'`
from the configured frontend origin. The token and refresh cookie must belong to the
same active login. These requests use `LOGIN_PER_MINUTE` per IP and account for each route.

| Path | JSON fields | Result |
| --- | --- | --- |
| `/google/link` | `current_password` | Verifies the password and returns `authorization_url`. An existing link returns 409. |
| `/google/reauthenticate` | No body | Returns `authorization_url` for a Google-only user to confirm their identity. |
| `/set-password` | `new_password`, `username` if missing | Requires the confirmation cookie. Saves the first password and preserves the Google identity. A missing username returns 400 and a taken username returns 409. |
| `/change-password` | `current_password`, `new_password` | Checks the current password, invalidates unused reset links and ends other refresh sessions. The current login stays active. |

New passwords follow the registration rules. A missing or mismatched session returns 401.
An untrusted browser request, incorrect current password or missing fresh proof returns 403.

Open the returned Google URL in the same browser. The existing callback checks the
original session again, including after a normal refresh. Linking saves only the Google
subject. It preserves the original email, username, role and ID, even if the verified
Google email differs. A subject already attached to another account cannot be linked.
The callback redirects to `/settings?google=linked` or `/settings?google=reauthenticated`
on the frontend. Recognized account actions that fail return to settings with
`error=google_action_failed` or `error=google_unavailable`. Neither action issues a login.

For first-password setup, enable the [Google ID token auth_time claim](https://developers.google.com/identity/openid-connect/openid-connect)
in the OAuth client settings. The API requests fresh authentication with `max_age=0`
and requires a signed authentication time from this attempt and the same Google subject.
If Google omits the claim or reuses an older session, verification fails. Test this with
the deployed client before rollout. A successful callback sets an HttpOnly
`spotzy_password_proof` cookie scoped to `/api/v1/auth/set-password`. Its one-use proof
expires after `OAUTH_STATE_MINUTES` (default 5). Repeat verification after a username
conflict or expired proof. Up to 4,096 proofs are stored as digests in the API process.
A restart discards them. Use shared, atomic storage before adding workers.

### Forgot and reset password

These two public POSTs need no existing session.

1. Submit `email` to `/forgot-password`. Every valid submission within the rate limit
   gets the same 202 response. A background task looks up the account and emails a link
   only for an active, verified password account. Google-only users should sign in
   with Google and set their first password in settings. The task runs in-process, so
   an interrupted delivery may require another request.
2. Read the token from `FRONTEND_ORIGIN/reset-password#token=…` and remove the fragment
   from browser history. Submit `token` and `new_password` to `/reset-password` after
   the user chooses a password. Opening the link alone does nothing. A replacement
   link invalidates older reset links. Expired, invalid and used links return 400.
3. On 200, clear any in-memory login for the recovered account and require a new login.
   The password update, token consumption and revocation of all refresh sessions commit
   together. Previously issued access JWTs can still work until expiry on routes that
   only require a bearer token.

Reset links default to 15 minutes (`PASSWORD_RESET_MINUTES`). Recovery requests use
`RECOVERY_PER_MINUTE` per IP and email. Reset attempts use `VERIFY_PER_MINUTE` per IP.
The [React frontend](../frontend/README.md) handles settings, confirmation and recovery.

## Sessions

Send login, refresh, logout and logout-all from `FRONTEND_ORIGIN` with `credentials: 'include'` and
the header `X-Spotzy-CSRF: 1`. Browsers supply the Origin header. For local API clients,
set `Origin: http://localhost:5173` explicitly. All four endpoints reject
untrusted origins and absent or incorrect headers with 403 before changing any cookies.

| Endpoint | Result |
| --- | --- |
| `POST /api/v1/auth/refresh` | Returns 200 with `access_token` and `token_type` set to `bearer`. Replaces the HttpOnly `spotzy_refresh` cookie. An invalid or unavailable session returns 401 and clears the cookie. |
| `POST /api/v1/auth/logout` | Revokes the current login and clears the cookie. Repeated requests return 204 with no body. Other devices stay signed in. |
| `POST /api/v1/auth/logout-all` | Also requires the access JWT. Returns 204 after revoking every refresh session for that account and clearing the current browser cookie. No request body is needed. |

The cookie is host-only, scoped to `/api/v1/auth`, SameSite=Lax and Secure on HTTPS.
The refresh deadline defaults to seven days from sign-in. Each rotation preserves that
deadline. Reusing a replaced cookie revokes that login's current refresh token. Coordinate
refreshes across tabs and concurrent requests to avoid sending the same cookie twice.
Access JWTs can remain valid for up to 15 minutes after logout. Keep them in memory.

Use [token_service.py](app/services/token_service.py) inside a database transaction.
Call `create_session` only after authentication. Commit a rejected refresh before returning
401 so replay revocation persists. After either logout operation, clear the access JWT
from frontend memory. Already issued access JWTs remain valid until expiry unless the
account becomes ineligible.

## Profile and admin access

Send the login or refresh response's `access_token` in the `Authorization: Bearer <token>`
header for these two GET routes and logout-all. The GET routes need no refresh cookie
or CSRF header. The **Authorize** button in `/docs` accepts the access token alone.

| Endpoint | Response |
| --- | --- |
| `GET /api/v1/auth/me` | Returns `id`, `full_name`, `username`, `email`, `role`, `has_password` and `google_linked` for the authenticated user. The username may be null. |
| `GET /api/v1/admin/dashboard` | Returns account counts in `total_users`, `verified_users` and `admins`. Counts include disabled accounts. Admins are included in the user total. |

The [authorization dependencies](app/dependencies/auth.py) validate the JWT and load the
account from PostgreSQL on each request. A missing or invalid JWT or a deleted, inactive
or unverified account returns 401 with a Bearer challenge. A signed-in user without the
current `ADMIN` role receives 403 on admin routes. Only an authorized database administrator
changes roles in PostgreSQL. A committed role change applies on the next request, even
if the JWT still contains the previous role.

Use `CurrentUser` for authenticated handlers and keep admin operations on the router
protected by `require_admin`. The lookup starts a transaction in the shared request session.
Write handlers should commit that transaction after the operation succeeds.

## API contract

With FastAPI running, open [interactive documentation](http://localhost:8000/docs)
or [the OpenAPI schema](http://localhost:8000/openapi.json). The schema lists
request bodies, response models, bearer requirements, headers, cookie names and
redirects. Browsers supply the Origin header and HttpOnly cookies automatically.
For cookie-protected operations, use the React app at the configured frontend
origin. The API documentation page hosted on a different origin cannot substitute
for that frontend.

| Status | Handling |
| --- | --- |
| 200 or 202 | Parse the declared response. A 202 acknowledges the request without promising delivery. |
| 204 | Logout succeeded. There is no JSON body. |
| 302 or 303 | Follow the browser redirect for Google sign-in or account actions. |
| 400 | Check the link or username. Request a replacement link if needed. |
| 401 | For a protected operation, renew once if eligible. A failed renewal ends the local session. |
| 403 | Check the operation-specific error for origin, verification, password or authorization failures. |
| 409 | Check the account's existing sign-in methods or choose an available username. |
| 422 | Correct the fields in the validation error list. Auth responses omit submitted input values. |
| 429 | Wait for the number of seconds in `Retry-After`. CORS exposes it to the configured frontend. |
| 503 | Google sign-in cannot start. Check provider configuration or try again later. |

## Verify Steps 1 through 10

```sh
uv run --locked pytest -q -rs
uv run --locked ruff check app migrations tests
uv run --locked ruff format --check app migrations tests
```

Tests cover settings, CORS, API health, the schema, credentials, verification, sessions
and authorization, including role changes made while a JWT is valid. They also cover
account linking, Google proof expiry and reuse, simultaneous resets and rollback.
Registration tests capture email with a mocked SMTP client. Google tests use local RSA
keys and simulated provider responses. No external mail or live Google account is needed.
Migration tests use PostgreSQL's single-user mode in a temporary directory. Run as a
non-root user with `pg_config`, `initdb` and `postgres` installed. These tests skip if
the tools are missing or the process runs as root. They never connect to the application
database. Session integration tests additionally require `pg_ctl` and permission to create
a private Unix socket. They start a temporary PostgreSQL server with TCP disabled, apply
the migrations there, check schema parity and exercise concurrent refreshes. The manual
connection command above checks the configured database separately.

The React integration test also requires Node and the frontend dependencies.
It opens an ephemeral loopback port for Uvicorn and uses the disposable PostgreSQL
fixture. See the [full test commands](../README.md#run-the-automated-checks) and
[deployment checklist](../README.md#before-deploying) for provider and browser checks.
