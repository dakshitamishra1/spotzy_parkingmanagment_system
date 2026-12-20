# How authentication works in Spotzy

**A walkthrough of the React app, FastAPI backend and PostgreSQL database**

Checked against the project on 17 December 2026.

> **Your current local flow** — Create account → Sign in → Dashboard.  
> Email verification is temporarily off in development. A new password needs **10–128 characters**. Existing pending password accounts can sign in with their original credentials. Registration does **not** automatically sign you in.

Imagine Mina creates a Spotzy account, signs in on her laptop, reloads the page and later adds Google. Follow her through sections 1–6 to see how Spotzy knows she is the same person. Sections 7–11 cover recovery, logout, database records and debugging. Sections 12–14 show which functions run, how we connected them and how to extend the code.

| I want to understand… | Go to |
| --- | --- |
| Which part of the app does what? | [1. The system](#1-the-system) |
| Why did I skip the email screen? | [2. Registration and email verification](#2-registration-and-email-verification) |
| How does Spotzy know who signed in? | [3. Password login](#3-password-login) |
| Why am I still signed in after a reload? | [4. Sessions and refresh](#4-sessions-and-refresh) |
| How does Google sign-in work? | [5. Google sign-in](#5-google-sign-in) |
| How do I add another sign-in method? | [6. Account settings](#6-account-settings) |
| Why did I receive no reset email? | [7. Password recovery](#7-password-recovery) |
| Who can see admin data and what does logout do? | [8. Roles and logout](#8-roles-and-logout) |
| Which records does PostgreSQL store? | [9. Database records](#9-database-records) |
| Which API does each button call? | [10. API reference](#10-api-reference) |
| How do I follow a request or investigate a problem? | [11. Hands-on checks](#11-hands-on-checks) |
| Which functions run when I click a button? | [12. Major authentication functions](#12-major-authentication-functions) |
| How did we connect React, FastAPI and the database? | [13. How we connected the functions](#13-how-we-connected-the-functions) |
| How would I add a protected feature? | [14. Worked example](#14-worked-example) |

The diagrams use Mermaid. Open this Markdown file in a Mermaid-enabled preview to see the drawings. Each section also explains the flow in words.

## 1. The system

**Authentication** answers “Who is Mina?” **Authorization** answers “What is Mina allowed to do?” A valid login proves her identity. Her current database role determines whether she can access admin data.

```mermaid
flowchart LR
    Person["Person using Spotzy"] --> UI["React in the browser"]
    UI -->|"Requests and cookies"| API["FastAPI"]
    API -->|"Results and redirects"| UI
    API <-->|"Accounts and sessions"| DB[("PostgreSQL")]
    UI -->|"Choose an account"| Google["Google"]
    Google -->|"Browser returns with a code"| API
    API -->|"Exchange code and check identity"| Google
    API -->|"When a link is needed"| Mail["SMTP mail server"]
    Mail -->|"Verification or reset link"| Person
```

| Part | Responsibility | Start reading here |
| --- | --- | --- |
| React | Shows forms, checks confirmation, calls the API and chooses the next screen. | [App.jsx](../frontend/src/App.jsx) · [AccountAccess.jsx](../frontend/src/pages/AccountAccess.jsx) |
| Browser | Stores server-issued cookies and follows Google redirects. React holds the short-lived access token in memory. | [client.js](../frontend/src/api/client.js) |
| FastAPI | Validates input, checks credentials and permissions, creates sessions and schedules mail. | [Auth routes](../backend/app/routes/auth.py) · [Account service](../backend/app/services/auth_service.py) |
| PostgreSQL | Keeps the account, sign-in methods, role, session history and one-use link records. | [Database models](../backend/app/models/) |
| Google | Confirms the selected Google identity. Spotzy issues its own session. | [Google service](../backend/app/services/google_service.py) |
| SMTP | Accepts outgoing emails from Spotzy for delivery or local testing. Google sign-in credentials do not configure this service. | [Email service](../backend/app/services/email_service.py) |

**Two different addresses are involved.** Mina opens [React on port 5173](http://localhost:5173). Clicking **Sign in** sends a request to FastAPI on port 8000. The page is `/login`. The API is `POST /api/v1/auth/login`. Throughout this guide, short API paths such as `/auth/login` use the prefix `/api/v1`.

## 2. Registration and email verification

Mina opens `/register`, enters her full name, username, email and password twice, then selects **Create account**.

1. [The React form](../frontend/src/components.jsx) compares the two passwords. It removes the confirmation field before sending the request.
2. [FastAPI's request schema](../backend/app/schemas/auth.py) independently checks the four allowed fields. Extra fields such as `role` are rejected.
3. [The account service](../backend/app/services/auth_service.py) hashes the password with Argon2id and tries to insert an active `USER`. A password hash lets the server check a future password without saving the original text.
4. PostgreSQL enforces uniqueness. An existing email or username leaves the original account and credentials untouched. A valid submission receives the same `202 Accepted` response whether or not a new account was created. This avoids revealing which addresses are registered.
5. React reads `verification_required` from the response. This flag describes the server's policy for everyone. It says nothing about whether that particular email is already registered.

| Field | Rule |
| --- | --- |
| Full name | 1–120 printable characters after trimming |
| Username | 3–32 letters A–Z, digits, dots, underscores or hyphens. Stored lowercase. No `@`. |
| Email | Validated, trimmed and normalized to lowercase. Lookup ignores case. |
| New password | 10–128 characters. Spaces count, but an all-whitespace password fails. Case and spaces are preserved. |
| Confirm password | Must match exactly in React. Only the password goes to the server. |

```mermaid
flowchart TD
    A["Submit registration"] --> B{"Valid fields?"}
    B -->|No| C["Correct the form"]
    B -->|Yes| D["Try to create a USER without replacing duplicates"]
    D --> E{"Verification required?"}
    E -->|"No, current local mode"| F["Skip verification mail and open sign-in"]
    E -->|Yes| G["Show Check your email"]
    G --> H["New account receives a link if delivery succeeds"]
    G --> I["Pending account can request a replacement"]
    H --> J["Open link and select Verify email"]
    I --> J
    J --> K["Check token, consume it once and record verification"]
    K --> L["Sign in"]
    F --> L
```

### What the local switch changes

The current private `backend/.env` contains `REQUIRE_EMAIL_VERIFICATION=false`. The [settings default](../backend/app/config/settings.py) is `true`. The backend rejects `false` in staging and production.

| Question | Current local setting, false | Verification required, true |
| --- | --- | --- |
| Where does React go after registration? | Sign-in with the email filled in | Check your email |
| Does registration create a verification token? | No | Yes, for a newly inserted account |
| What if Mina was already waiting for an email? | She can sign in with her existing password. | A correct password leads to verification and resend. |
| Does skipping verification mark the address verified? | No. `email_verified_at` stays empty. | The successful confirmation sets the timestamp. |
| Can an unverified address receive a password reset? | No | No |

**When verification is enabled**, a background task sends a link to `/verify-email#token=…`. The part after `#` is the URL fragment. React reads it, replaces the history entry to remove it and waits for **Verify email**. Only the confirmation POST consumes the token. It must be unused, have the correct purpose and be less than **60 minutes** old. Resending invalidates the previous link. Opening the page alone creates no session.

**To re-enable verification**, configure and check SMTP first, set `REQUIRE_EMAIL_VERIFICATION=true` in `backend/.env`, then restart FastAPI. Previously unverified accounts will need to verify. Their next protected request or refresh can fail as soon as the server enforces the setting. They can sign in with the correct password to reach resend. See [mail setup](../backend/README.md#verification-mail-troubleshooting).

## 3. Password login

Mina can use either `mina.driver` or `mina@example.com`. An `@` tells the API to look up an email. Otherwise it looks up a username.

```mermaid
sequenceDiagram
    actor Mina
    participant UI as React and browser
    participant API as FastAPI
    participant DB as PostgreSQL
    Mina->>UI: Enter identifier and password
    UI->>API: POST /auth/login
    API->>DB: Find and lock the account
    DB-->>API: Account or no match
    API->>API: Check password, active status and email policy
    alt Wrong credentials or inactive account
        API-->>UI: 401 Invalid credentials
    else Correct password but verification required
        API-->>UI: 403 Email verification required
    else Eligible account
        API->>DB: Record login and create refresh session
        API-->>UI: 200 Access token in JSON and refresh cookie
        UI->>API: GET /auth/me with access token
        API->>DB: Read current account and role
        API-->>UI: Public profile
        UI-->>Mina: Open the appropriate dashboard
    end
```

The server uses a generic failure for an unknown account, a wrong password, a Google-only account and an inactive account. [Password verification](../backend/app/utils/security.py) also checks a dummy hash when no valid stored hash is available. A pending user sees the verification prompt only after entering a valid password.

After a successful login, React calls `/auth/me`. A fictional response for Mina is shown below.

```json
{
  "id": "f0ad1900-fdf5-48b2-ac95-8da0b553392c",
  "full_name": "Mina Patel",
  "username": "mina.driver",
  "email": "mina@example.com",
  "role": "USER",
  "has_password": true,
  "google_linked": false
}
```

The two sign-in flags control which options appear in Settings. The profile excludes the password hash, Google identifier, session secrets and email verification timestamp. In local mode, a successful login alone does not prove ownership of the email address.

## 4. Sessions and refresh

A **session** lets Mina make more requests without typing her password again. Spotzy gives the browser two different credentials.

| | Access token | Refresh token |
| --- | --- | --- |
| Job | Authorize API requests | Obtain a new access token |
| Form | Signed JSON Web Token, or JWT | Random secret with no user details encoded in it |
| Location | React client memory, lost on reload | Browser-managed `spotzy_refresh` cookie |
| How it travels | `Authorization: Bearer <access_token>` | Browser sends it to matching API paths |
| Lifetime | 15 minutes | Up to 7 days from the original login |
| Server check | Signature, claims and current account | SHA-256 digest lookup, account and session state |

The JWT includes the user ID (`sub`), login family ID (`sid`), token ID (`jti`), role, issuer, audience, issue time and expiry. The server checks the signature and expected claims. The database supplies the current role. React does not save either token in localStorage, sessionStorage or IndexedDB.

### What happens on reload

```mermaid
flowchart TD
    A["Open or reload Spotzy"] --> B["React waits for session restoration"]
    B --> C["POST /auth/refresh with browser cookie"]
    C --> D{"Usable refresh session?"}
    D -->|No| E["Clear local login state"]
    E --> F["Protected page goes to sign-in"]
    D -->|Yes| G["Retire the old cookie and issue a replacement"]
    G --> H["Keep new access token in memory"]
    H --> I["GET /auth/me"]
    I --> J{"Current profile available?"}
    J -->|No| E
    J -->|Yes| K["Apply page and role rules"]
```

A first visit may show a **401 from refresh** in the Network panel. This is expected when the browser has no session. Public pages remain usable. The protected pages wait until [AuthProvider](../frontend/src/auth/AuthProvider.jsx) knows the result.

### What happens while Mina is using the app

- **Expiry.** There is no 15-minute countdown that logs Mina out. When a protected request returns `401`, [the API client](../frontend/src/api/client.js) can renew and retry it once. A failed renewal clears local state. A rejected profile immediately after login or restoration does not trigger another refresh loop.
- **Rotation.** Suppose Mina signs in Monday at 09:00 and refreshes at 09:20. Token R1 is retired, R2 replaces it and both belong to the same login family. R2 still expires the following Monday at 09:00. Another login on her phone starts its own family.
- **Replay.** Presenting replaced R1 to the refresh endpoint again causes the server to revoke the remaining refresh tokens in that family. The phone's separate family survives.
- **Several requests or tabs.** Pending calls in one tab share a refresh. Where available, Web Locks serialize cookie changes across tabs, and BroadcastChannel carries sign-in and sign-out events. Tabs never broadcast the tokens. Without these browser features, coordination is limited to the tab.

The server sets the refresh cookie as `HttpOnly` so page JavaScript cannot read it. Its path is `/api/v1/auth`, its same-site policy is `Lax`, and HTTPS enables `Secure`. The browser can send it on matching requests even when an endpoint such as `/auth/me` authorizes using the bearer token alone.

## 5. Google sign-in

Both **Continue with Google** buttons start the same process. FastAPI handles the Google callback. React handles the completion page. Those addresses have different jobs.

| Step | Local URL |
| --- | --- |
| Browser starts sign-in | `http://localhost:8000/api/v1/auth/google` |
| Google returns to FastAPI | `http://localhost:8000/api/v1/auth/google/callback` |
| FastAPI sends the browser back to React | `http://localhost:5173/auth/google/complete` |

Use the **second** URL as the authorized redirect URI in the Google OAuth client. Match the scheme, hostname, port and path exactly.

```mermaid
sequenceDiagram
    participant B as Browser
    participant API as FastAPI
    participant G as Google
    participant DB as PostgreSQL
    B->>API: GET /auth/google
    API-->>B: 302 Google URL and browser binding cookie
    B->>G: Select account and approve
    G-->>B: Redirect with a temporary code and state
    B->>API: GET /auth/google/callback
    API->>API: Match browser and consume attempt once
    API->>G: Exchange code with PKCE verifier
    G-->>API: Signed Google ID token
    API->>API: Validate identity and verified email
    API->>DB: Find Google subject or create eligible user
    alt Account resolved
        API-->>B: 303 Completion page and Spotzy refresh cookie
        B->>API: POST /auth/refresh then GET /auth/me
        API-->>B: Spotzy access token and profile
    else Email belongs to another sign-in
        API-->>B: Redirect to login with google_link_required
    end
```

### How the server checks Google's response

- **State** connects the callback to the request that started it. A short-lived `spotzy_google_login` cookie binds the attempt to the browser. The attempt expires in five minutes and can be consumed once.
- **PKCE** pairs a challenge sent at the start with a secret verifier kept by FastAPI. FastAPI presents the verifier when exchanging the code.
- **Nonce** is a random value that must also appear in the signed Google ID token. It ties that token to this attempt.
- FastAPI checks the signature, issuer, intended client, timestamps, subject and verified email. The local email switch does not relax these Google checks.

### Which Spotzy account opens?

| Google result | Spotzy decision |
| --- | --- |
| Known Google subject | Use the existing eligible account. Keep its original email, ID and database role. |
| New subject and unused verified email | Create a verified `USER` with no password or username, then sign in. |
| New subject and email already used | Stop. Ask the user to sign in to the existing account and link Google in Settings. |
| Denied, expired, invalid or replayed attempt | Reject it without issuing a new login. Start again. |

A **Google subject** is the identifier Google supplies in its `sub` claim. Spotzy stores it as `users.google_subject`. A **Spotzy access token** uses its own `sub` for the Spotzy user ID. The two IDs serve different systems.

**Mina's example.** She registered with a password first. Choosing Google with the same email does not automatically connect the accounts. She signs in with her password and uses **Link Google**. After linking, either sign-in method takes her to the same profile.

Code to follow — [Google protocol checks](../backend/app/services/google_service.py), [account lookup](../backend/app/services/auth_service.py) and [callback routes](../backend/app/routes/auth.py).

## 6. Account settings

Open `/settings`. The available actions depend on `has_password` and `google_linked`.

```mermaid
flowchart TD
    A["Signed-in account"] --> B{"Current sign-in methods"}
    B -->|"Password only"| C["Link Google with current password"]
    C --> D["Choose Google account and complete callback"]
    D --> E["Save an unused Google subject"]
    B -->|"Google only"| F["Verify again with the same Google account"]
    F --> G["Receive short-lived proof cookie"]
    G --> H["Choose a username if missing and set password"]
    E --> I["Both methods use the original user ID and role"]
    H --> I
    B -->|"Both"| I
    B -->|"Has a password"| J["Change password using the current one"]
```

**Why a signed-in user must prove identity again.** For linking, Google reauthentication, first-password setup and password changes, FastAPI checks the bearer token and a live refresh cookie belonging to the same user and login family. It also checks the browser origin and CSRF header. This prevents a still-valid access token from completing one of these actions after its refresh session has ended.

### Add Google to a password account

1. Enter the current password and select **Link Google**. React sends `current_password` to `/auth/google/link`.
2. FastAPI checks the password and returns an `authorization_url`. The server remembers the user, login family, action and a fingerprint of the current password hash.
3. The callback checks the Google identity and rechecks the original session. Normal cookie rotation within that family is allowed. Logout, switching accounts or changing the password during the attempt invalidates it.
4. Success redirects to `/settings?google=linked`. The Google email may differ from the Spotzy address. Only the Google subject is attached. Linking does not verify the original Spotzy address. An existing link cannot be overwritten, and a Google identity already owned by another account cannot be taken.

### Add a password to a Google account

1. Select **Verify with Google**. FastAPI starts a separate `/auth/google/reauthenticate` request. Choose the same Google account.
2. FastAPI requires a signed `auth_time` from this attempt. A missing, stale or future timestamp fails. See [Google client setup](../backend/README.md#account-settings-and-password-recovery).
3. The callback returns to `/settings?google=reauthenticated` and sets `spotzy_password_proof`, an HttpOnly cookie scoped to `/api/v1/auth/set-password`. It expires after five minutes. Typing the success URL manually cannot produce the proof.
4. Choose a unique username if missing, enter and confirm a password, then select **Set password**. FastAPI consumes the proof and saves the hash on the original account. If the name is taken, repeat Google verification before retrying. React reloads the profile after success.

### Change a known password

Any signed-in account with a password can use **Change password**, including a password-only account. Enter the current password and confirm the new one. FastAPI replaces the hash, invalidates unused reset links and revokes other login families. This browser's family stays active.

## 7. Password recovery

**Forgot password** is for someone who cannot provide the current password. **Change password** is for a signed-in user who knows it. **Set password** is for a Google-only user creating one for the first time.

```mermaid
flowchart TD
    A["Submit email on Forgot password"] --> B["202 Generic response"]
    B --> C{"Active account with verified email and a password?"}
    C -->|No| D["No reset message"]
    C -->|Yes| E["Retire older reset links and store a new token hash"]
    E --> F["Try to send email after commit"]
    F --> G["Open link and enter new password twice"]
    G --> H{"Unused reset token, correct purpose, still valid?"}
    H -->|No| I["Reject the reset"]
    H -->|Yes| J["Consume token, replace hash and revoke all refresh sessions"]
    J --> K["Sign in again"]
```

The public response is the same for eligible and ineligible addresses. This prevents the page from disclosing who has an account. The backend checks eligibility in a background task. A `202` tells you the request was accepted. It cannot confirm inbox delivery.

The email link opens `/reset-password#token=…`. React removes the fragment from the URL and submits the token only after the user chooses a password. The reset token expires in **15 minutes**. A verification token cannot reset a password. The database commits the password change, token consumption and revocations together. If any part fails, the transaction rolls back.

**What this means locally.** Mina registered while verification was off, so her email is still unverified. Forgot password will send her no link. If she knows her password, she can change it in Settings. If she linked Google, she can also use that login. For email recovery, both a verified address and working SMTP delivery are necessary. The local default `localhost:1025` expects a mail capture service. Google OAuth credentials alone cannot deliver messages.

## 8. Roles and logout

### How the dashboard is chosen

```mermaid
flowchart TD
    A["React requests the current profile"] --> B{"Signed in?"}
    B -->|No| C["Protected route opens login"]
    B -->|Yes| D{"Database role"}
    D -->|USER| E["User dashboard"]
    D -->|ADMIN| F["Admin dashboard requests account counts"]
    F --> G{"FastAPI checks current admin role"}
    G -->|Allowed| H["Show total, verified and admin counts"]
    G -->|Denied| I["Refresh profile and leave admin page"]
```

- `GuestRoute` sends signed-in users away from login and registration. `ProtectedRoute` waits for restoration. `AdminRoute` keeps regular users out of the admin screen.
- FastAPI independently validates the bearer token and reads the current account. `require_admin` checks the database role on each admin request. Editing a URL or changing React state cannot grant access.
- New accounts start as `USER`. An authorized database administrator provisions `ADMIN` manually. There is no public role-selection or promotion API.
- On window focus, React rechecks the profile for signed-in users. If admin access is removed, the next admin operation is denied. Deactivating a user blocks the next protected request, including refresh.
- `/dashboard` shows the profile and sign-in methods. `/admin/dashboard` shows account counts, including disabled accounts in the total. The verified count only includes records with an actual verification timestamp.

### What ends each session?

Suppose Mina signs in separately on a laptop and a phone. Each login creates a separate refresh family.

| Action on the laptop | Laptop can renew? | Phone can renew? |
| --- | --- | --- |
| Reload the page with a valid cookie | Yes | Yes |
| Sign out | No | Yes |
| Sign out on all devices | No | No |
| Change the password while signed in | Yes | No |
| Complete a password reset | No | No |
| Reuse an already replaced laptop refresh token | No | Yes |
| Administrator disables the account | No | No |

**Sign out** revokes the presented login family, clears the cookie and returns `204` even if repeated. **Sign out on all devices** requires the bearer token, revokes all refresh families for that account and clears the current browser's cookie. React drops the local profile and access token and tells other open tabs to sign out.

**Important timing detail.** Revoking a refresh family prevents renewal immediately. An already issued access token can still work on bearer-only endpoints until it expires, for up to 15 minutes. A remote device may therefore still display an old page. Sensitive settings operations check the live session as well. Account deactivation and admin demotion take effect on the next relevant backend check.

Code to follow — [React route guards](../frontend/src/App.jsx), [dashboard and settings](../frontend/src/pages/Dashboards.jsx), [backend permission checks](../backend/app/dependencies/auth.py) and [admin counts](../backend/app/routes/admin.py).

## 9. Database records

Spotzy uses **one user record per account**. Both login methods share its ID and role. The diagram shows the fields most useful when following a login. A user can have zero or many rows in each token table.

```mermaid
erDiagram
    USERS ||--o{ REFRESH_TOKENS : owns
    USERS ||--o{ VERIFICATION_TOKENS : receives
    USERS {
        uuid id PK
        string full_name
        string email
        string username
        string password_hash
        string google_subject
        string role
        boolean is_active
        timestamp email_verified_at
        timestamp last_login_at
    }
    REFRESH_TOKENS {
        uuid id PK
        uuid user_id FK
        uuid family_id
        string token_hash
        timestamp expires_at
        timestamp revoked_at
        uuid replaced_by
    }
    VERIFICATION_TOKENS {
        uuid id PK
        uuid user_id FK
        string token_hash
        string purpose
        timestamp expires_at
        timestamp used_at
    }
```

| Table | What changes during Mina's example |
| --- | --- |
| [users](../backend/app/models/user.py) | Registration creates her ID and password hash. Login updates `last_login_at`. Linking Google adds `google_subject` to the same row. |
| [refresh_tokens](../backend/app/models/refresh_token.py) | Login creates a row. A refresh adds another in the same family and marks the old one revoked with `replaced_by` pointing to its successor. Logout revokes sessions. |
| [verification_tokens](../backend/app/models/verification_token.py) | Holds one-use email links with purpose `EMAIL_VERIFICATION` or `PASSWORD_RESET`. When local verification is off, registration adds no row here. |

**Reading the fields.** A primary key (PK) identifies one row. A foreign key (FK) connects a row to another table. `user_id` points to the account. `family_id` groups rotations from one login. An empty `used_at` means the link has not been consumed or superseded. Its expiry and purpose still need checking.

**What lives elsewhere.** Passwords use Argon2id. Random refresh and email secrets are stored as SHA-256 digests in PostgreSQL. The raw secrets travel in cookies or email links. Access JWTs have no database table. Pending Google attempts, first-password proofs and rate-limit counters live in the API process. Restarting it discards those temporary records. Use one worker and one replica until shared storage handles these operations. Email tasks also run in the API process and have no durable retry queue.

## 10. API reference

All 17 application endpoints below are relative to `/api/v1`. The separate [health endpoint](http://localhost:8000/api/health) checks that the API responds. It does not test database connectivity. Open [FastAPI docs](http://localhost:8000/docs) for complete schemas.

### How to read the access column

- **Public** — no current login required. Link confirmation still requires the correct secret.
- **Browser** — FastAPI requires the exact frontend `Origin` and one `X-Spotzy-CSRF: 1` header. React uses `credentials: 'include'` so the browser can handle cookies. These checks protect cookie operations against cross-site request forgery.
- **Bearer** — React adds the access token to the `Authorization` header. FastAPI verifies it and checks the account in PostgreSQL.
- **Live** — browser checks plus a bearer token and an active refresh cookie from the same user and family.
- **Google redirect** — browser navigation using the server's OAuth state and callback cookie. Linking and reauthentication callbacks also require the initiating refresh session.

| Method | API path | Access | Request or action | Success |
| --- | --- | --- | --- | --- |
| POST | `/auth/register` | Public | `full_name`, `username`, `email`, `password` | 202 · Read `verification_required` |
| POST | `/auth/resend-verification` | Public | `email` | 202 · Replace pending link when enabled |
| POST | `/auth/verify-email` | Public | `token` | 200 · Confirm email |
| POST | `/auth/login` | Browser | `identifier`, `password` | 200 · Access token and refresh cookie |
| GET | `/auth/google` | Public | Open in the browser | 302 · Go to Google |
| GET | `/auth/google/callback` | Google redirect | `state` plus `code` or `error` | 303 · Return to React, including error redirects |
| POST | `/auth/google/link` | Live | `current_password` | 200 · Google authorization URL |
| POST | `/auth/google/reauthenticate` | Live | No body | 200 · Google authorization URL |
| POST | `/auth/set-password` | Live + proof cookie | `new_password`, `username` if missing | 200 · First password saved |
| POST | `/auth/change-password` | Live | `current_password`, `new_password` | 200 · Other refresh sessions revoked |
| POST | `/auth/forgot-password` | Public | `email` | 202 · Generic recovery response |
| POST | `/auth/reset-password` | Public | `token`, `new_password` | 200 · Sign in again |
| POST | `/auth/refresh` | Browser + refresh cookie | No body | 200 · Access token and rotated cookie |
| POST | `/auth/logout` | Browser | Current cookie if present | 204 · Clear this login |
| POST | `/auth/logout-all` | Browser + bearer | No body | 204 · End all refresh sessions |
| GET | `/auth/me` | Bearer | No body | 200 · Public profile |
| GET | `/admin/dashboard` | Bearer + admin role | No body | 200 · Account counts |

### How many attempts are allowed?

[The limiter](../backend/app/services/rate_limit.py) uses a moving one-minute window. Each listed path has its own IP budget. Some also have a second budget for the target account, identifier or email.

| Action | Requests per minute | Additional limit by |
| --- | ---: | --- |
| Register | 3 | Email |
| Resend verification | 2 | Email |
| Password login | 5 | Normalized identifier |
| Google start and callback | 5 each | IP only |
| Link, reauthenticate, set or change password | 5 each | Account ID |
| Forgot password | 3 | Email |
| Verify email and reset password | 5 each | IP only |

## 11. Hands-on checks

### Follow a login without reading any secrets

Use a test account on a configured development database. If the services are already running, start with step 2.

1. Follow [backend setup](../backend/README.md#run-locally) and [frontend setup](../frontend/README.md). Start FastAPI and React in separate terminals. The database needs the existing [schema migration](../backend/README.md#database-migrations). Confirm your database target before applying any migration.
2. Open [registration](http://localhost:5173/register). Open Developer Tools → Network, filter by `/api/v1/` and watch **method, path and status**. Avoid sharing request bodies, cookies, authorization headers or callback URLs.
3. Create a new test account. Expect `register 202`. With verification off, React returns to sign-in. A `202` also covers duplicate submissions.
4. Sign in. Expect `login 200` followed by `me 200`. Open Settings to see the sign-in methods.
5. Reload. Expect `refresh 200` followed by `me 200`. The password is not submitted again.
6. Visit `/admin/dashboard` as a regular user. React redirects to `/dashboard`. A direct admin API request by that user would receive `403`.
7. Sign out. Expect `logout 204`. Reload a protected page. A fresh `refresh 401` followed by the sign-in screen confirms that this browser cannot renew the session.

### Find the relevant code

To trace **Sign in**, follow these files in order. The same pattern applies to most forms.

| Step | File and function |
| --- | --- |
| Read the form | [AccountAccess.jsx](../frontend/src/pages/AccountAccess.jsx) → `Login` and [components.jsx](../frontend/src/components.jsx) → `Form` |
| Start the request | [authApi.js](../frontend/src/api/authApi.js) → `login`, then [client.js](../frontend/src/api/client.js) → `send` |
| Accept and validate it | [auth.py routes](../backend/app/routes/auth.py) → `login` and [auth.py schemas](../backend/app/schemas/auth.py) → `LoginRequest` |
| Check the user | [auth_service.py](../backend/app/services/auth_service.py) → `password_login`, then [security.py](../backend/app/utils/security.py) → `verify_password` |
| Issue a session | [token_service.py](../backend/app/services/token_service.py) → `create_session` and `_issue`. The route calls `set_refresh_cookie`. |
| Choose a page | [authApi.js](../frontend/src/api/authApi.js) → `profile`, [AuthProvider.jsx](../frontend/src/auth/AuthProvider.jsx) → shared user state, then [App.jsx](../frontend/src/App.jsx) → route guards |

### Troubleshooting

| Symptom | What it means and what to check |
| --- | --- |
| The form still asks for 15 characters | Both fields and the API currently use 10. Reload the latest frontend and check which build is running. |
| Check your email appears unexpectedly | Inspect `verification_required` on the registration response. Confirm which backend is running and restart it after changing its environment. |
| No verification or reset mail | Check the policy and account eligibility first. From `backend/`, run `uv run --locked python -m app.config.check_smtp` to test the transport without sending mail. |
| 400 from an email link | Use the newest link of the correct type. If you reloaded after the fragment was removed, reopen the original email. |
| 401 after signing in | Check that both services use `localhost` consistently, cookie credentials are included and the session has not expired or been revoked. |
| 403 on a form or protected page | Read the specific message. Check origin, CSRF header, current password, email policy, Google proof or role as appropriate. |
| 409 while adding a method | The username may be taken or the account may already have that sign-in method. Refresh Settings. |
| 422 on submission | Check the named fields against the input rules. The server rejects extra fields too. |
| 429 after several attempts | Wait the number of seconds in `Retry-After`. |
| Google shows `redirect_uri_mismatch` | Compare the Google client's redirect URI with the callback in section 5, including any trailing slash. |
| Google returns `google_link_required` | Sign in to the existing account and link Google in Settings. |
| Google fails to start or returns 503 | Check backend OAuth configuration and availability. After a restart, start a new attempt. |

### What was actually verified

The review reran the [automated checks](../README.md#run-the-automated-checks). **214 backend tests and 27 frontend tests passed.** The backend suite includes a harness that ran three React journeys over local HTTP with FastAPI and disposable PostgreSQL. It exercised password registration and recovery, new and returning Google sign-in, and the admin dashboard. Separate tests cover the temporary verification switch in both states. Frontend lint, production build and API origin checks passed.

The integration harness used jsdom, a simulated Google provider and captured email. These checks did not send real mail, use a live Google account, inspect a real browser or change the application's database. See the [deployment checklist](../README.md#before-deploying) for the remaining live checks.

## 12. Major authentication functions

**Start with a button you recognize and read across the row.** For example, clicking **Sign in** runs JavaScript in the browser. An HTTP request connects that JavaScript to a Python function in FastAPI. The Python function calls other functions to check the password and start a session.

These four functions each handle one part of signing in.

| Name | Where it runs | What goes in and what comes back |
| --- | --- | --- |
| [`Login()`](../frontend/src/pages/AccountAccess.jsx#L31) | React page | Displays the form and passes the entered fields to `api.login`. |
| [`api.login(data)`](../frontend/src/api/authApi.js#L86) | React API module | Accepts the form data, starts the HTTP request and loads the profile on success. |
| [`login(...)`](../backend/app/routes/auth.py#L361) | FastAPI route | Receives a validated `LoginRequest`. Returns an access token in JSON and sets a refresh cookie, or returns an error. |
| [`password_login(db, data)`](../backend/app/services/auth_service.py#L241) | Python account service | Checks the account and credentials. Returns session tokens on success, returns `None` for invalid credentials or raises `EmailVerificationRequired` for a pending account when verification is required. |

### Functions by user action

The React methods below come from [createAuthApi()](../frontend/src/api/authApi.js#L5). The Python handlers live in [auth.py](../backend/app/routes/auth.py), except for the [admin dashboard](../backend/app/routes/admin.py). The service column shows the main work behind each handler. Use [section 10](#10-api-reference) for the matching HTTP paths and fields.

| User action | React caller | FastAPI handler | Main work behind the handler |
| --- | --- | --- | --- |
| Create account | `Register` → `api.register` | [register](../backend/app/routes/auth.py#L298) | `register_user` calls `hash_password` and inserts the account. When required, `_issue_token` creates a link secret and the route schedules `send_verification_email`. |
| Resend verification | `VerifyEmail` → `api.resend` | [resend_verification](../backend/app/routes/auth.py#L313) | `auth_service.resend_verification` replaces the link only for an eligible pending account when verification is enabled. |
| Confirm email | `VerifyEmail` → `api.verify` | [verify_email](../backend/app/routes/auth.py#L334) | `auth_service.verify_email` calls `_consume_token` with the email verification purpose, then records the time. |
| Sign in with a password | `Login` → `api.login` | [login](../backend/app/routes/auth.py#L361) | `password_login` calls `verify_password` and then `create_session`. The route calls `set_refresh_cookie`. |
| Continue with Google | `GoogleButton` opens the `googleSignIn` URL | [google_start](../backend/app/routes/auth.py#L155) | `_start_google` calls `start_authorization` to prepare Google's URL and bind this attempt to the browser. |
| Return from Google | Browser follows Google's redirect | [google_callback](../backend/app/routes/auth.py#L247) | `consume_attempt` checks the state. `exchange_code` calls `_verify_identity`. The callback chooses `google_login` or `complete_google_action` based on the stored purpose. |
| Link Google | `AccountSettings` → `api.beginGoogle(true, password)` | [google_link](../backend/app/routes/auth.py#L169) | `_require_password` confirms the password. `AccountAction.link` binds the attempt to this account and session. The callback saves the Google identity. |
| Confirm Google again | `AccountSettings` → `api.beginGoogle(false)` | [reauthenticate](../backend/app/routes/auth.py#L185) | `AccountAction.reauthenticate` starts a fresh check. After it succeeds, `issue_password_proof` creates one-use proof for the next action. |
| Set a first password | `updatePassword` → `api.password(true, fields)` | [set_password](../backend/app/routes/auth.py#L489) | `consume_password_proof` checks the proof. `set_first_password` checks the username and adds a password to the same account. |
| Change a password | `updatePassword` → `api.password(false, fields)` | [change_password](../backend/app/routes/auth.py#L532) | `_require_password` checks the old password. `auth_service.change_password` replaces it and calls `revoke_other_sessions`. |
| Request a reset | `ForgotPassword` → `api.forgot` | [forgot_password](../backend/app/routes/auth.py#L556) | The route schedules `_deliver_password_reset`. It calls `request_password_reset` and sends mail only if it obtained a token. |
| Complete a reset | `ResetPassword` → `api.reset` | [reset_password](../backend/app/routes/auth.py#L574) | `auth_service.reset_password` consumes the reset token, replaces the hash and calls `revoke_all_sessions` in one transaction. |
| Restore or renew a session | `restore` or `request` → `refresh` | [refresh](../backend/app/routes/auth.py#L395) | `rotate_session` checks the submitted cookie, retires the old token and issues a replacement. |
| Load the current profile | `api.profile()` | [current_profile](../backend/app/routes/auth.py#L437) | `get_current_user` loads the signed-in account. `current_profile` selects the public fields for `UserProfile`. |
| Sign out | `SignOut` → `api.logout(false)` | [logout](../backend/app/routes/auth.py#L418) | `revoke_session` ends this login family. `clear_refresh_cookie` tells the browser to remove the cookie. |
| Sign out everywhere | `SignOut` → `api.logout(true)` | [logout_all](../backend/app/routes/auth.py#L460) | `revoke_all_sessions` ends every refresh family belonging to the authenticated user. |
| View admin counts | `AdminDashboard` → `api.admin()` | [dashboard](../backend/app/routes/admin.py#L23) | `require_admin` runs first. The handler then counts total accounts, verified accounts and administrators. |

### Shared functions you will see in several places

| File | Functions | Why Spotzy uses them |
| --- | --- | --- |
| [components.jsx](../frontend/src/components.jsx#L73) | `Form`, `handleSubmit` | Collect fields, prevent repeat submissions while busy, compare new passwords and pass the cleaned fields to the page's submit function. |
| [client.js](../frontend/src/api/client.js) | `send`, `request`, `refresh`, `clear` | `send` performs HTTP. `request` handles protected calls and one retry. `refresh` shares a pending renewal. `clear` forgets the access token and invalidates older in-flight work. |
| [AuthProvider.jsx](../frontend/src/auth/AuthProvider.jsx) and [useAuth.js](../frontend/src/auth/useAuth.js) | `AuthProvider`, `useAuth`, `dashboard` | The provider subscribes to the current profile. A page calls `useAuth()` to access `api`, `user` and `loading`. `dashboard(user)` chooses the destination by role. |
| [App.jsx](../frontend/src/App.jsx#L12) | `GuestRoute`, `ProtectedRoute`, `AdminRoute` | Wait for restoration and decide which page to show. FastAPI separately checks access to the data. |
| [Database configuration](../backend/app/config/database.py) | `get_db` | Supplies a SQLAlchemy session for a request and closes it afterward. A database session is the connection to stored data. A login session represents a signed-in browser. |
| [Authentication dependencies](../backend/app/dependencies/auth.py) | `get_access_claims`, `get_current_user`, `require_admin` | Read and validate the bearer token, load the eligible account and enforce the current database role. |
| [Auth routes](../backend/app/routes/auth.py#L66) and [rate limiter](../backend/app/services/rate_limit.py) | `require_browser_request`, `get_active_user`, `check_limit` | Check the origin and CSRF header, match sensitive actions to a live session and limit repeated attempts. |
| [Security helpers](../backend/app/utils/security.py) | `hash_password`, `verify_password`, `generate_opaque_token`, `hash_opaque_token` | Hash and verify passwords with Argon2id. Generate random link and cookie secrets and calculate their SHA-256 lookup values. |
| [Token service](../backend/app/services/token_service.py) | `create_access_token`, `decode_access_token`, `can_use_session`, `active_session_user` | Sign and validate JWTs, check account eligibility and confirm that a live refresh cookie belongs to the expected account and family. |
| [Account service](../backend/app/services/auth_service.py#L71) | `_issue_token`, `_consume_token`, `_invalidate_tokens` | Issue, use or retire email links by purpose. A leading underscore marks a helper intended for internal use. |
| [Google service](../backend/app/services/google_service.py) and [email service](../backend/app/services/email_service.py) | `start_authorization`, `exchange_code`, `send_verification_email`, `send_password_reset_email` | Keep provider-specific work in one place. Google handles identity. SMTP handles outgoing messages. |

## 13. How we connected the functions

Follow **Change password** to see how a feature gets added. The snippets below show the existing pieces in a shorter form. They are already wired into the application.

```mermaid
sequenceDiagram
    actor Mina
    participant Form as React form
    participant Client as React API client
    participant Route as FastAPI route
    participant Service as Account service
    participant DB as PostgreSQL
    Mina->>Form: Enter current and new passwords
    Form->>Form: Compare confirmation and remove it
    Form->>Client: api.password(false, fields)
    Client->>Route: POST /api/v1/auth/change-password
    Route->>Route: Validate input, browser, live session and password
    alt A check fails
        Route-->>Client: Return an error
        Client-->>Form: Show the error
    else Checks pass
        Route->>Service: change_password with user and family ID
        Service->>DB: Replace hash, retire reset links and revoke other sessions
        Route->>DB: Commit the transaction
        Route-->>Client: 200 Password changed
        Client-->>Form: Show success and clear fields
    end
```

### Step A. Define what the server accepts

[ChangePasswordRequest](../backend/app/schemas/auth.py#L106) describes the request body. FastAPI reads it from JSON and checks it before the handler changes any data.

```python
class ChangePasswordRequest(AuthRequest):
    current_password: SecretStr = Field(min_length=1, max_length=128)
    new_password: NewPassword
```

The current password is checked against the stored hash. The new password must satisfy the shared `NewPassword` rules. React checks the confirmation locally. The server gets the user's identity from the session, so this form needs no `user_id` field.

### Step B. Put the database changes in a service

[auth_service.change_password](../backend/app/services/auth_service.py#L219) calls two helpers.

```python
_replace_password(db, user, password)
revoke_other_sessions(db, user.id, family_id)
```

The first helper saves the new password hash and retires pending reset links. The second keeps the current login family and revokes the others. The route commits both changes together. This is also why password recovery has its own function. Recovery must revoke **every** login family.

### Step C. Register the endpoint and choose the access checks

In [the auth router](../backend/app/routes/auth.py#L527), `@router.post` associates an HTTP method and path with a Python function. [main.py](../backend/app/main.py) attaches the auth router using `app.include_router(auth_router)`. The router prefix `/api/v1/auth` plus `/change-password` gives the full URL path.

```python
@router.post("/change-password")
def change_password(
    data: ChangePasswordRequest, user: ActiveUser, claims: CurrentClaims, db: Database
) -> AuthMessage:
    _require_password(user, data.current_password)
    auth_service.change_password(db, user, claims.sid, data.new_password)
    db.commit()
    return AuthMessage(detail="Password changed. Other refresh sessions have ended.")
```

**Where do the arguments come from?** FastAPI runs the functions named by `Depends(...)` and supplies their results to the handler. This is called dependency injection. The actual route also includes API documentation and records a successful change.

| Argument | Supplied by | What the handler receives |
| --- | --- | --- |
| `data` | `ChangePasswordRequest` | The two validated fields |
| `user` | `ActiveUser` → `get_active_user` | The account after checking the browser, bearer token and matching active refresh session |
| `claims` | `CurrentClaims` → `get_access_claims` | Validated JWT fields, including the login family in `sid` |
| `db` | `Database` → `get_db` | The request's database session, already in a transaction after the user lookup |

### Step D. Call the endpoint from React

[AccountSettings](../frontend/src/pages/Dashboards.jsx#L120) reads `user` and `api` through `useAuth()`. The expression `const first = !user.has_password` tells the form which operation is available. For someone who already has a password, the form simplifies to this JSX.

```jsx
<Form action="Change password" submit={updatePassword}>
  <Password />
  <NewPassword />
</Form>
```

`submit={updatePassword}` passes a function to `Form`. When Mina clicks the button, [handleSubmit](../frontend/src/components.jsx#L77) collects the fields, checks the confirmation and calls `submit(fields)`. That runs `updatePassword(fields)`, which calls `api.password(first, fields)`. Here `first` is `false`.

The method in [authApi.js](../frontend/src/api/authApi.js) selects the endpoint.

```js
async function password(first, data) {
  await client.request(first ? '/auth/set-password' : '/auth/change-password', 'POST', data)
  if (first) await profile()
}
```

The client already adds `/api/v1`, the bearer token, browser credentials and the CSRF header. On first-password setup, `profile()` reloads `has_password` and the username so Settings can display the new options. For an ordinary change, the sign-in methods stay the same.

### Step E. Test both success and failure

[The backend tests](../backend/tests/test_registration.py) check the current password, session match, reset-link invalidation and which devices stay signed in. [The React tests](../frontend/src/App.test.jsx) check the submitted fields and user feedback. [The integration test](../frontend/integration/registration.jsx) submits the React form to FastAPI over HTTP and exercises the database changes.

## 14. Worked example

**How would we show Mina her last sign-in time?** This is an example for learning. The current dashboard does not display this field. The example reuses the existing protected profile endpoint, so it needs no new database table, token or route.

1. **Find where the value comes from.** [User.last_login_at](../backend/app/models/user.py) already exists. [create_session](../backend/app/services/token_service.py#L103) updates it at sign-in. Refreshing the page rotates tokens without changing this timestamp. The value means the most recent successful sign-in, which can be the current one.
2. **Allow the field in the response.** Import `datetime` with `from datetime import datetime` in [schemas/user.py](../backend/app/schemas/user.py). Add `last_login_at: datetime | None` inside `UserProfile`. The `None` case allows an account with no recorded login.
3. **Supply the field.** Inside the `UserProfile(...)` call in [current_profile](../backend/app/routes/auth.py#L437), add `last_login_at=user.last_login_at,`. The existing `CurrentUser` dependency limits the result to the signed-in user's record.
4. **Display it.** [api.profile()](../frontend/src/api/authApi.js) already publishes the JSON returned by `/auth/me`. Add this row inside the `<dl>` in [Profile](../frontend/src/pages/Dashboards.jsx#L43).

```jsx
<div>
  <dt>Last sign-in</dt>
  <dd>
    {user.last_login_at
      ? new Date(user.last_login_at).toLocaleString()
      : 'No sign-in recorded'}
  </dd>
</div>
```

5. **Verify the change.** Update the exact public-field expectations in [test_authorization.py](../backend/tests/test_authorization.py) and [test_openapi.py](../backend/tests/test_openapi.py). Add React tests for a timestamp and a missing value. Verify that signing in updates the time, refreshing leaves it unchanged and an unauthenticated profile request still returns `401`. Run the [project checks](../README.md#run-the-automated-checks).

### Choosing a pattern for the next feature

| What you want to add | Existing pattern to reuse |
| --- | --- |
| Display another public field from the current account | Extend `UserProfile` and `current_profile`, then read `user` with `useAuth()`. |
| Read a signed-in user's own records | Use `CurrentUser`, filter the database query by `user.id` and call the route through `client.request`. Place the screen under `ProtectedRoute`. |
| Change a sign-in method | Follow `change_password`. Require `ActiveUser`, validate the action-specific proof, apply the change in one transaction and test session revocation. |
| Add an administrator-only report | Use the existing [admin router](../backend/app/routes/admin.py), which applies `Depends(require_admin)` to its routes. Place the screen under `AdminRoute` and handle a server denial. |

Before adding a new API function, check whether the existing response already contains the data you need. For example, [Methods](../frontend/src/pages/Dashboards.jsx#L57) already reads `user.google_linked` to show whether Google is connected. You can reuse the same field on another screen with `useAuth()`.
