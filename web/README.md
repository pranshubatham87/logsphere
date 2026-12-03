# LogSphere dashboard (web/)

React 18 + TypeScript + Vite, tested with Vitest, Testing Library and jsdom.

**Deviation from the plan:** the blueprint suggests Next.js. This dashboard is a plain Vite single-page app
because Next.js is heavy on the low-memory development machine and the dashboard needs no server rendering.
Dependencies are `react`, `react-dom`, `react-router-dom` only (plus the dev tools).

## Commands

```
npm install
npm test            # vitest run (mocked fetch, no backend needed)
npx tsc --noEmit
npm run build       # typecheck + production bundle in dist/
npm run dev         # dev server on 127.0.0.1:5173
```

The dev server proxies (prefix stripped): `/control` -> 127.0.0.1:8000, `/query` -> :8002, `/alerts` -> :8003.
Production needs a reverse proxy with the same prefixes, an SPA fallback to `index.html`, and the response
headers `Content-Security-Policy` (with `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff` and
`Referrer-Policy: no-referrer`. A `<meta>` CSP cannot express `frame-ancestors`.
Ingestion (`/v1/ingest/logs`) is not proxied; the snippets contain a placeholder host.

## Security decisions

- **Tokens.** The access token AND the refresh token are held only in memory (`ApiClient`). Nothing is written
  to localStorage, sessionStorage, cookies, IndexedDB or a URL. Why: the backend returns the refresh token in
  the JSON body (no HttpOnly cookie), so any storage readable by scripts would let an XSS steal a long-lived
  credential. The price: a page reload or a new tab signs the user out. Moving to an HttpOnly, SameSite cookie
  for the refresh token needs a backend change.
- **Refresh.** On 401 the client refreshes once, shared by all concurrent requests (the server revokes a
  session when a refresh token is presented twice), replays the request once, and otherwise signs out.
- **CSP** (`index.html`): `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'` and more.
  No inline script or style exists in the app (no `style=` attributes). Only `vite dev` relaxes it.
- **Untrusted content.** Log messages, attributes, field names and every API string are rendered as React text
  nodes. There is no `dangerouslySetInnerHTML`, no `href` built from data, no `innerHTML`. Tests inject
  `<script>`, `<img onerror>` and `javascript:` payloads. Field names from the server only become filters
  when they match the allowed attribute-path pattern.
- **Open redirects.** `?next=` goes through `safeNext` (same-origin absolute paths only).
- **Email-link tokens** (the mailer builds `<base>/reset-password#token=`, `/accept-invitation#token=`, `/verify-email#token=`; `?token=` also works) are read once and
  removed from the address bar with `history.replaceState`; a pending invitation token is kept in memory only.
  The page sends no Referer (`<meta name="referrer">`).
- **API key secret.** Held in component state of the create page only; shown once with copy buttons and
  Python / Node / curl snippets; gone on dismiss, navigation or reload.
- **Double submit.** Every mutation goes through `useAction` (a ref lock) and buttons are disabled while pending.
  Destructive actions need a second confirmation click; project deletion needs the typed project name.
- **Races.** `useLoad` aborts superseded requests and ignores out-of-order answers; the Log Explorer has the same
  guard (AbortController + sequence number) and reuses the exact query for cursor pages (cursors are bound to it).

- **MFA / account security** (`/account/security`): two-step login (challenge token kept in component state only),
  enrollment with recovery codes shown once, personal access tokens shown once, own security events.

## Known limits

- Alerts, destinations, MFA, tokens and verification follow the real routers, but were only tested against mocked fetch.
- The OTLP snippet uses `OTEL_EXPORTER_OTLP_LOGS_HEADERS` with `Bearer%20<key>`; not tried with a real OTel exporter.
- Explorer state is not mirrored in the URL; saved searches are the way to share a query.
