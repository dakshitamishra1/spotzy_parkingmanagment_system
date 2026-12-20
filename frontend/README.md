# Spotzy React frontend

Start Vite from this directory. Use the same hostname for the frontend and FastAPI.

```sh
npm ci
npm run dev
```

Open [Spotzy](http://localhost:5173). The development API origin defaults to
`http://localhost:8000`. To change it, set `VITE_API_ORIGIN` to the API origin
without a path in a frontend `.env.local` file and restart Vite. Never expose Google,
SMTP, database or JWT secrets through Vite. Configure the matching `FRONTEND_ORIGIN`
in FastAPI.

Production builds default to the origin serving React. Forward `/api/` to FastAPI
before applying the frontend route fallback. If the API has a separate origin,
set `VITE_API_ORIGIN` to its HTTPS origin at build time, for example
`https://api.spotzy.example`. Omit paths, credentials and query parameters. Keep
HTTP overrides in `.env.development.local` so they do not affect production builds.
See [backend setup](../backend/README.md) for database, SMTP and Google
configuration. The public forms can render with the API offline, but authentication
and recovery require the configured services.

When [local email verification](../backend/README.md#temporary-local-sign-in-without-verification)
is disabled, registration goes straight to sign-in with the submitted email address.
The backend supplies the policy. No frontend environment flag is needed.

## Browser routes

| Page | Purpose |
| --- | --- |
| `/` | Restore the session and select sign-in or the appropriate dashboard. |
| `/login`, `/register` | Use a password or continue with Google. Registration checks password confirmation locally. |
| `/verify-email` | Confirm the emailed link or request another one. |
| `/forgot-password`, `/reset-password` | Request an email and choose a new password. Sign in again after recovery. |
| `/auth/google/complete` | Restore the new Google session from the backend cookie. |
| `/dashboard` | View the current user's account and sign-in methods. |
| `/admin/dashboard` | Load account counts through the protected admin API. |
| `/settings` | Link Google, verify Google before setting a first password, change a password or sign out on all devices. |

Email links carry the secret in the URL fragment. React replaces the history entry
and keeps the secret in the page component until the user submits. If the page is
reloaded, reopen the email link. The Google settings redirect carries a status only.
The API requires the server-issued HttpOnly proof cookie for first-password setup.

## Session behavior

- `src/api/client.js` keeps the access token in memory. It includes credentials
  and sends `X-Spotzy-CSRF: 1` for POST requests. A protected request can retry
  once after a 401. Pending requests share a single refresh.
- `src/api/authApi.js` loads the profile after sign-in and restoration. React
  waits for that profile before choosing a protected route. Focus changes trigger
  a fresh profile lookup. Admin permission denial also triggers a lookup and
  leaves the restricted view. Authorization is enforced by FastAPI.
- Use a modern browser with Web Locks and BroadcastChannel on localhost or HTTPS
  for multi-tab sessions. Web Locks serialize cookie rotation across tabs.
  BroadcastChannel carries sign-in and sign-out events only. Without these APIs,
  coordination is limited to the current tab.
- Configure the web host to serve `index.html` for client routes on direct visits
  and reloads. Keep the API on a same-site origin and serve both over HTTPS in production.

## Checks

```sh
npm test
npm run lint
npm run build
npm run check:deployment
```

Vitest runs React Testing Library in jsdom with simulated API responses and browser
coordination. It needs no database or live provider. Check browser cookies, OAuth
redirects, email delivery and responsive layouts in a connected environment before rollout.

The deployment check builds in memory and verifies production API origins without
overwriting `dist`. The [HTTP integration journeys](../README.md#run-the-automated-checks)
run through pytest, which supplies an isolated FastAPI server and a private test inbox.
