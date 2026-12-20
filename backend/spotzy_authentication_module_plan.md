# Spotzy authentication design and implementation plan

**Step 10 · Local implementation and automated verification complete.** The React forms
were exercised over HTTP against FastAPI and disposable PostgreSQL. Google and SMTP
were simulated. See the [test commands](../README.md#run-the-automated-checks),
[API guide](README.md#api-contract) and [outstanding live checks](../README.md#before-deploying).
No application database migration or deployment was performed during these checks.

**Local development exception.** [Optional verification](README.md#temporary-local-sign-in-without-verification)
allows password sign-in without mail delivery while keeping email ownership unconfirmed.
The verification requirements below describe the default and deployed behavior.

Spotzy gives each person one account. They can sign in with Google, a password, or both.
The same account holds their role, so adding a sign-in method never changes their permissions.

## 1. How this fits the repository

| Existing location | Implementation decision |
| --- | --- |
| `backend/app/main.py` | Register the API routers and middleware here. Preserve `GET /api/health`. The separate `backend/main.py` is a starter script. |
| `backend/app/config/settings.py` | Extend the existing Pydantic settings. Document configuration names and safe placeholders in `backend/.env.example`. |
| `backend/app/config/database.py` | Reuse the synchronous SQLAlchemy engine, `Base`, `SessionLocal` and `get_db()`. Keep blocking database work off the async event loop. |
| `backend/migrations/env.py` and `backend/alembic.ini` | Alembic reuses the application engine and loads the models before reading `Base.metadata`. Review each generated migration. |
| `backend/app/models/` and `schemas/` | Define PostgreSQL models and separate Pydantic input and public response schemas. |
| `backend/app/routes/` and `controllers/` | Routes declare HTTP contracts. Keep any coordinating controller thin and put shared business rules in services. |
| `backend/app/services/` | Share authentication, Google, token and email services across both roles. |
| `backend/app/utils/security.py` and `backend/app/dependencies/auth.py` | Add password helpers and reusable request checks for authenticated users and administrators. |
| `frontend/src/` | Use the React and Vite project rooted at `frontend/`. Add API calls, authentication state, pages and route guards here. |
| `backend/tests/` | Add pytest coverage against an isolated PostgreSQL database. Ensure the existing connection check fails on a database error instead of only printing it. |

Use the existing `uv` and npm projects. Step 1 adds `pwdlib[argon2]`, `PyJWT[crypto]`,
`Authlib`, `email-validator`, `limits`, React Router, Vitest, jsdom and React Testing Library.
Authlib and Starlette use `httpx2` for OAuth and API testing. Use SMTP for delivery and keep
provider secrets on the backend. See the [configuration guide](README.md).

## 2. Account registration and sign-in

### Password registration

1. Collect full name, username, email, password and password confirmation. React checks the
   confirmation. FastAPI independently validates all submitted fields and rejects role or
   privilege fields.
2. Normalize email and username consistently on writes and lookups. Enforce case-insensitive
   uniqueness in PostgreSQL. Reserve `@` for email addresses so each login identifier is unambiguous.
3. Hash the password with Argon2id and create a `USER` with an unverified email. Never store the
   plaintext password. A duplicate registration must never overwrite an existing account.
4. Send a single-use email verification link. Allow rate-limited resend. Confirming the link
   records `email_verified_at` without changing `is_active` or the role. Require verification
   before issuing a session. An administrator can still disable a verified account.

### Password login

Accept `identifier` and `password`. Look up the normalized username or email and verify the
Argon2id hash. Use a generic failure response for unknown accounts, missing passwords and
incorrect credentials. Reject inactive accounts. After a correct password, an unverified
user may request a fresh verification email. Only eligible users receive a session.

### Google sign-in

Use the OpenID Connect authorization-code flow with PKCE S256. FastAPI starts the flow,
uses a registered callback URL, and exchanges the code on the server. Keep short-lived,
one-use state bound to the initiating browser, purpose and PKCE verifier. Validate state
and the ID token's signature, issuer, audience, expiry, nonce and verified email.

Look up Google's stable `sub` claim first. Store it as `google_subject`. Preserve the existing
account's email and role when a known identity signs in.

| Google result | Spotzy response |
| --- | --- |
| Known subject on an active, verified account | Sign in to that account, including an existing `ADMIN`. |
| Known subject on an inactive account | Deny access. Never create a replacement account. |
| New subject and unused normalized email | Create one `USER` using the verified Google identity. Set `email_verified_at` and leave `username` and `password_hash` null. |
| New subject and an existing email | Do not sign in, merge, link or create a duplicate. Ask the person to authenticate the existing account and link Google in settings. |
| Invalid, expired or replayed callback | Reject the request without creating an account, linking an identity or issuing a session. |

For Google login, set the Spotzy refresh cookie and redirect to a fixed frontend completion
page. React then uses the normal refresh flow. Keep Spotzy tokens out of redirect URLs.
Linking and reauthentication callbacks must return to the initiating account's settings.

See [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)
and [OAuth security best practices](https://www.rfc-editor.org/rfc/rfc9700.html).

## 3. Linking, password changes and recovery

| Action | Required proof and outcome |
| --- | --- |
| Link Google | Verify the signed-in user's current password when starting the link. Bind the request to that user, session and action. Recheck the session before saving the verified Google subject. Reject a subject owned by another account or an attempt to replace an existing link. |
| Set a first password | Require a signed-in Google user to reauthenticate with the same Google subject. Collect a unique username if missing. Save the Argon2id hash on the existing user. |
| Change a password | Require the current password and a valid session. Replace the hash after validation. |
| Request recovery | Return the same public message and comparable response time for every email. Only send a reset link to an eligible, verified account with a password. Google-only users must use the first-password flow. |
| Complete recovery | Consume a valid reset token once, replace the hash, invalidate outstanding reset tokens and revoke all refresh sessions in one transaction. Require a new login. |

A successful link or password setup preserves the user's UUID, role and existing login method.
Verification and recovery links use distinct purposes, random secrets, short expiry times and
single-use checks. Store only token hashes. A replacement link invalidates older links for
that purpose. Use a trusted frontend URL and submit the secret by POST so opening an email
link alone cannot consume it.

See [OWASP email verification](https://cheatsheetseries.owasp.org/cheatsheets/Email_Validation_and_Verification_Cheat_Sheet.html)
and [password recovery](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html).

## 4. PostgreSQL design

Use three tables initially. Prefer PostgreSQL-generated UUID primary keys and timezone-aware timestamps.

| Table | Columns | Rules |
| --- | --- | --- |
| `users` | `id`, `full_name`, `username`, `email`, `password_hash`, `google_subject`, `role`, `is_active`, `email_verified_at`, `last_login_at`, `created_at`, `updated_at` | Require a unique normalized email, a unique username when present, and a unique case-sensitive Google subject when present. Require at least one login method and a username for password accounts. Restrict roles to `USER` and `ADMIN` with a database default of `USER`. |
| `refresh_tokens` | `id`, `user_id`, `family_id`, `token_hash`, `created_at`, `expires_at`, `revoked_at`, `replaced_by` | Each login starts a family. Each rotation creates a row. Keep the prior hash and a reference to its replacement so reuse can be detected. |
| `verification_tokens` | `id`, `user_id`, `token_hash`, `purpose`, `created_at`, `expires_at`, `used_at` | Restrict purpose to `EMAIL_VERIFICATION` or `PASSWORD_RESET`. Check purpose, expiry and unused status together. |

Both token tables reference `users.id` and enforce unique token hashes within each table.
Index user, family and expiry lookups as appropriate. Handle uniqueness conflicts during
concurrent registrations or linking without leaving partial records.

## 5. Sessions, cookies and logout

Both login methods and both roles use the same Spotzy session service.

- **Access token.** Return a 15-minute JWT in JSON. React keeps it in memory and sends it
  as a bearer token. Validate a fixed signing algorithm, signature, issuer, audience, expiry,
  issued-at time, token ID and user UUID subject. Bind the session ID to the login's
  refresh-token family for linking and reauthentication. Include the role for display only.
- **Refresh token.** Generate an opaque random secret. Deliver it in an HttpOnly cookie
  marked Secure in production. The default is a seven-day absolute
  lifetime from login. Rotation never extends the family beyond that deadline.
- **Rotation.** Check the user is still active and verified. Lock the token row, revoke it
  and insert its replacement atomically. Reuse of a replaced token revokes its entire
  family. Commit revocation before returning an error. Keep unrelated sessions active.
- **Browser coordination.** Share one in-flight refresh across pending requests and coordinate
  across tabs. Retry an eligible request at most once. A failed refresh clears local state.
- **Logout.** Revoke the current family, clear the cookie with matching scope and clear
  React state. Logout-all revokes every family for the authenticated user.

**Access after logout.** Revoking refresh tokens stops renewal. In this design an already
issued access JWT may remain valid for up to 15 minutes after logout or password reset.
Disabling the account or removing its admin role takes effect on the next protected request.
Immediate invalidation of issued JWTs would require an additional session check.

Require HTTPS in production. Prefer a same-site frontend and API with a host-only
`SameSite=Lax` cookie. For credentialed browser requests, allow only configured frontend
origins. Require a trusted Origin and `X-Spotzy-CSRF: 1` on cookie-authenticated
POSTs to protect against cross-site request forgery (CSRF). Review cookie settings against
the actual deployment in Step 1. OAuth callbacks use their own state and nonce checks.

See [refresh token protection](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14)
and [OWASP CSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).

## 6. Roles and backend authorization

An authorized database administrator provisions an admin by creating or identifying an
eligible account and manually setting its role to `ADMIN` in PostgreSQL. There is no
separate admin table, public promotion endpoint or automatic promotion through Google.

- `get_current_user` validates the access JWT, loads the user from PostgreSQL and checks
  active and verified status. Missing or invalid authentication returns `401 Unauthorized`.
- `require_admin` checks the current database role on every admin operation. A signed-in
  user without permission receives `403 Forbidden`. Editing a URL, React state or JWT role
  cannot grant access.
- Apply rate limits to registration, login, resend, recovery and verification attempts.
  Record sign-in outcomes, credential changes, account linking and session revocation.
  Exclude passwords, hashes, cookies, authorization codes, tokens and secrets from logs,
  including callback query strings and validation errors.

**Production follow-up.** Plan mandatory multi-factor authentication (MFA) for administrators
before production. Enrollment, recovery and enforcement need a separate design before rollout.
The initial module supports the two login methods above.

## 7. API and React contract

New routes use the `/api/v1` prefix. Paths below are relative to that prefix.
Document request bodies, public response schemas, cookies and error cases in FastAPI OpenAPI.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/auth/register` | Create a pending account and send verification. |
| POST | `/auth/verify-email` | Consume an email verification token. |
| POST | `/auth/resend-verification` | Request a replacement verification link. |
| POST | `/auth/login` | Authenticate with username or email and password. |
| GET | `/auth/google` | Begin Google sign-in. |
| GET | `/auth/google/callback` | Validate the bound login, linking or reauthentication request. |
| POST | `/auth/google/link` | Start linking for the authenticated account after reauthentication. |
| POST | `/auth/google/reauthenticate` | Start fresh Google verification for first-password setup. |
| POST | `/auth/set-password` | Set a first password using fresh, one-use proof bound to this user and action. |
| POST | `/auth/change-password` | Change a known password. |
| POST | `/auth/forgot-password` | Request recovery without disclosing account existence. |
| POST | `/auth/reset-password` | Consume a reset token and replace the password. |
| POST | `/auth/refresh` | Rotate the refresh cookie and return a new access JWT. |
| POST | `/auth/logout` | End the current session. |
| POST | `/auth/logout-all` | End all refresh sessions for the authenticated user. |
| GET | `/auth/me` | Return the current public profile, role and available sign-in methods. |
| GET | `/admin/dashboard` | Serve the protected admin dashboard API. |

Use `api/client.js` and `api/authApi.js` for requests. `AuthContext` and `useAuth` expose the
current user and loading state. On reload or Google completion, refresh once and call
`/auth/me` before route guards choose a destination. Never write tokens to localStorage,
sessionStorage or IndexedDB.

- Login offers **Continue with Google**, email or username, password, login, forgot password
  and create account. Registration offers Google and all password registration fields.
- Add verification and resend, forgot and reset password, and profile settings for linking
  Google or setting and changing a password.
- `ProtectedRoute` and `AdminRoute` wait for session restoration. Send `USER` to the user
  dashboard and `ADMIN` to the admin dashboard. Handle a server permission denial by
  refreshing the current profile and leaving the restricted view.

## 8. Implementation and approval process

Session handling comes before login because both sign-in methods issue the same tokens.
Authorization comes before linking because linking requires an authenticated account.

| Step | Deliverable | Verification before approval |
| --- | --- | --- |
| 0 | Review the repository and present this revised design. | Check the document for consistency and confirm scope. |
| 1 | Configure dependencies, environment examples, origins, token settings, Google, email and rate limits. | Validate settings, missing secrets and the existing health route. |
| 2 | Connect Alembic to application metadata and migrate the three tables. | Upgrade, downgrade and upgrade an isolated database. Check uniqueness, constraints and model parity. |
| 3 | Add password hashing and authentication helpers. | Test Argon2id verification, malformed input and secret handling. |
| 4 | Implement JWTs, refresh rotation, CSRF protection and session revocation. | Test expiry, concurrency, replay, inactive users, cookie flags and per-device logout using test users. |
| 5 | Implement registration, email verification, resend and password login. | Test duplicates, role injection, both identifiers, unverified accounts and reused verification links. |
| 6 | Add current-user and admin dependencies, `/auth/me`, protected logout-all and admin access. | Check 401 and 403 responses, immediate demotion and account deactivation with a valid JWT. |
| 7 | Add Google registration and login. | Mock Google and test invalid state, nonce, claims, email collisions and existing admins. |
| 8 | Add account linking, first-password setup, password changes and recovery. | Check fresh proof, unchanged account IDs, token purpose, single use and session revocation. |
| 9 | Build React pages, context, API integration and guarded dashboards. | Test reloads, simultaneous refreshes, redirects, role changes, login and logout. Run lint and build. |
| 10 | Complete integration tests, API documentation and deployment checks. | Run backend and frontend suites, verify both login journeys and record any untested provider or deployment dependencies. |

For each step, explain the work and its purpose in beginner-friendly language. List files
created or modified, dependency and database changes, commands run, results and remaining
limitations. Update API documentation and tests alongside each feature. Preserve the
project structure, avoid duplicate services and leave unrelated modules untouched.

**Stop after each step and wait for explicit approval before beginning the next one.**
