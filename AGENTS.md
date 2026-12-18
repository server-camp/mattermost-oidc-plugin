# AGENT.md

This file provides guidance to Coding Agents when working with code in this repository.

## Agent workflow

Never create commits yourself: leave all changes uncommitted in the working tree for the user to review and commit. The same applies to pushing to any remote — only do it when explicitly asked.

## Project

Mattermost / Mostlymatter plugin (`mattermost-oidc-plugin`) that adds OpenID Connect SSO authentication without requiring an Enterprise license. Implements the full OAuth2 Authorization Code Flow as a plugin with a Go backend and React frontend.

## Build Commands

```bash
make all          # Build complete plugin bundle (server + webapp + tarball)
make server       # Cross-compile Go binaries (linux/darwin, amd64/arm64, CGO_ENABLED=0)
make webapp       # npm install + webpack production build
make bundle       # Package into dist/mattermost-oidc-{version}.tar.gz
make clean        # Remove all build artifacts including node_modules
make deploy       # Upload to Mattermost (requires MM_SERVICESETTINGS_SITEURL and MM_ADMIN_TOKEN)
```

## Testing

```bash
cd server && go test ./...    # Run all Go tests
cd webapp && npm test         # Run webapp unit tests (node --test)
cd webapp && npm run dev      # Webpack watch mode for frontend iteration
```

Tests cover configuration validation, scope parsing, username sanitization, OIDC claim extraction, random key generation, and HMAC state signing/verification, and OIDC discovery retry on login. Webapp tests cover the desktop code redemption flow and the core sign-in availability mirror. No integration tests exist.

## Local Development Environment

```bash
docker-compose -f docker-compose.dev.yml up -d
# Mattermost: http://localhost:8065
# Keycloak (OIDC provider): http://localhost:8080 (admin/admin)
```

## Architecture

**Server (Go):** Three files in `server/` with clear separation:
- `main.go` — Entry point, calls `plugin.ClientMain(&Plugin{})`
- `plugin.go` — Plugin struct, lifecycle hooks (`OnActivate`/`OnDeactivate`/`OnConfigurationChange`), HTTP router setup with three paths: `GET /oauth2/connect`, `GET|POST /oauth2/callback` (POST = desktop code redemption), `GET /api/v1/config`
- `oauth2.go` — Full OAuth2 flow: state generation with HMAC-SHA256 signing, authorization redirect, callback handling, ID token verification via JWKS, user claim extraction, Mattermost user creation/linking, session cookie management. Also contains the **mobile branch**: `mobile_redirect` is read on `/oauth2/connect` and validated against `allowedMobileSchemes` (`mmauth://callback`, `mmauthbeta://callback` — exact match or `…?`-prefixed; anything else is rejected and logged). The redirect target is carried through the signed state (`MobileRedirect`); when set, the callback uses `SessionLengthMobileInHours`, marks the session with `model.UserAuthServiceIsMobile`, and instead of setting the `MMAUTHTOKEN` cookie hands the token back via `renderMobileAuthComplete` (an HTML auto-redirect page to the app's custom URL scheme with `MMAUTHTOKEN` + `MMCSRF` + `srv` (SiteURL) appended), mirroring core's `utils.RenderMobileAuthComplete`. And the **desktop branch**: the Mattermost Desktop app (Electron) cannot navigate its main window to an external IdP, so the webapp (`webapp/src/desktop_login.js`) calls `/oauth2/connect?desktop_challenge=<SHA256(verifier)>` (verifier kept in `localStorage` with a short expiry so a deep link opened in a new app tab can redeem it), which returns JSON `{authorize_url}` instead of a 302 and sets no state cookie; the app opens that URL in the system browser. The callback creates no session: it stores a single-use, 120 s code (`oidc_desktop_code_<sha256(code)>` in KV) and renders `renderAppRedirect` to `mattermost://<SiteURL host+path>/login?desktop_code=…`. The app then `POST`s `{code, verifier}` as JSON to `/oauth2/callback` (`handleDesktopRedeem`: the plugin must be enabled; `Origin` must equal the SiteURL origin, compared case-insensitively with default ports ignored (`originMatchesSite`); the code is consumed atomically and the verifier must hash to the stored challenge), which creates the session, sets the cookies and returns `return_to` prefixed with the SiteURL subpath.
- `configuration.go` — Configuration struct with validation (requires discovery endpoint, client ID/secret, "openid" scope)
- `autolink.go` — Auto-link policy (#48/#51): `AutoLinkMode` (`off`/`local`/`migrate`) and `AutoLinkMigrateFrom` (comma-separated auth services, `autoLinkSources`). `getOrCreateUser` first repairs a lost KV mapping when the email-matched account already carries this very subject (independent of the mode), then links only accounts `canAutoLink` allows: local accounts in `local`/`migrate`, plus the selected services in `migrate`. `oidc` (another subject of this plugin) is only re-linked when explicitly selected (IdP switch); the old subject's KV mapping is then deleted. Bot and remote (shared-channel) accounts are never linked. The KV fast path only grants access while the mapped account still carries `oidc` + this subject; otherwise the mapping is dropped and the email path decides. The legacy boolean `AutoLinkByEmail` maps to `local`/`off` (`GetAutoLinkMode`); `migrateLegacyAutoLinkConfig` (in `OnActivate`) derives the mode from the *stored* config map and writes it, keeping the legacy key so a downgrade to 0.8.x keeps working. `AutoLinkMode` deliberately has no default in `plugin.json`, so Mattermost cannot fill one in before the migration runs.

**Mobile bridge (Go):** `mobile-bridge/` is an optional, standalone reverse-proxy shim (separate `go.mod`, own `main.go`, `Dockerfile`, `README.md`) that enables native-app and third-party-client OIDC login on servers without the built-in OpenID provider. It is **not** part of the plugin bundle. It sits in the ingress and intercepts the client-config path and the six legacy core SSO routes `/oauth/{openid,gitlab}/{login,signup,mobile_login}`. User-Agent matching (`MOBILE_UA_MATCH`, comma-separated substrings, e.g. `Mattermost Mobile/,MattCha`; whitespace around commas is ignored) gates the config path (`/api/v4/config/client` via an `httputil.ReverseProxy` + `ModifyResponse` hook; injects `EnableSignUpWithOpenId=true` for matching UAs only — **and only when the plugin's public config reports `enable=true`**, so a client never shows a button that dead-ends) and the web `login`/`signup` routes, but NOT the `mobile_login` routes: the app hands the `mobile_login` URL to an OS auth session / Custom Tab / external browser (openAuthSessionAsync in the mobile app), so that request arrives with the browser's User-Agent; the native callback scheme in `redirect_to` (`mmauth://callback`, `mmauthbeta://callback`) is what marks the app flow there. All SSO routes 302-redirect into the plugin's `/oauth2/connect`: `mobile_login` requires `redirect_to` to be a native callback scheme (else `400`, no silent cookie fallback that would hang the app), `login`/`signup` go to the plain connect endpoint, carrying `redirect_to` only when it is a native callback scheme and rejecting other non-http(s) values (foreign app callbacks) with `400` as well. Requests carrying core's own SSO parameters (`desktop_token`, `login_hint`, `t`, `id` — a real "Log in with SSO" click or an invited signup) are proxied to Mattermost untouched even for matching clients: the bridge implements no invite flow, and core answers such clicks with its own (on a Team Edition: 501) response instead of a redirect that could hang a desktop app. Everything else passes through to Mattermost untouched (web/desktop responses stream through with their original encoding). Button text/color default to values pulled from the plugin's public config (`enable`/button fields cached ~60s). It also carries a **desktop same-origin shunt (#52)**: when routed `/plugins/mattermost-oidc/oauth2/connect` (rewrites only a `desktop_challenge` JSON response **whose authorize URL shares Mattermost's public origin** — checked against the inbound request's client-facing origin via `X-Forwarded-Proto`/`X-Forwarded-Host`/`Host` first, then the client config's `SiteURL`, keeping the old always-shunt behavior when `SiteURL` lookup fails; the URL is swapped for a relative `/oauth/start?token=…`, plus an `authorize_url_external` flag (strictly `true`) the webapp's `desktop_login.js` honors to relax its same-origin guard for http(s) URLs only) and `/oauth/start` (verifies the stateless HMAC-signed, 10-min TTL token → `302` to the real authorize URL; invalid/tampered/expired → `410`), the desktop app opens the flow in the system browser instead of in-app. A cross-origin authorize URL is passed through untouched, so those desktop logins keep their direct flow. Route checks use the inbound public path, so `UPSTREAM` may include a path prefix. Tokens are stateless (signed with `DESKTOP_SIGNING_KEY`, or an ephemeral per-process random key if unset). Covered by `mobile-bridge/main_test.go`. Configured via env vars (`UPSTREAM`, `LISTEN`, `MOBILE_UA_MATCH`, `OPENID_BUTTON_TEXT`/`COLOR`, `DESKTOP_SIGNING_KEY`, …). See `mobile-bridge/README.md` for ingress wiring (nginx/Traefik/Caddy) and the licensing caveat. The `docker-compose.dev.yml` includes the bridge for local testing.

**Webapp (React):** `webapp/src/index.js` exports the Mattermost plugin class, with helpers in `webapp/src/desktop_login.js` and `webapp/src/core_login_state.js`. `webapp/src/auto_link.js` holds the auto-link logic for the `custom` setting `AutoLinkMigrateFrom` (source list, parse/toggle/saved-mode helpers) as JSX-free plain JS so the `node --test` webapp tests can import it directly; `webapp/src/auto_link_setting.js` is the System Console component (one checkbox per login method, registered via `registerAdminConsoleCustomSetting`) and must stay the only file importing React there. The source list in `auto_link.js` must match `autoLinkSources` in `server/configuration.go`, which a webapp test checks:
- `OIDCLoginButton` component fetches public config from `/api/v1/config` (via a shared, cached loader) and renders a styled login button
- Injects the button into the login page via DOM manipulation (MutationObserver) — there is no registry hook: `registerCustomLoginButtonComponent` does not exist in any Mattermost release (verified across v7–v12), so the takeover below always runs through this path
- When neither email nor username sign-in is enabled, core's `login.tsx` renders no login card but the `login.noMethods` error screen (`ColumnLayout`, `.content-layout-column`), leaving the injected button without a host. The injection therefore additionally detects that screen on `/login` — gated on the plugin's config being enabled and on `coreSignInAvailable()` (`core_login_state.js`), a version-agnostic mirror of core's `enableBaseLogin`/`enableExternalSignup` formula evaluated against the client config and license from the app's Redux store — hides the error block via `display:none` (never removing React-owned nodes) and mounts the button into a sibling card reusing core's `login-body-card` classes. Covers browser and desktop app; reverts automatically if core's card (re)appears.
- Built with Webpack 5 as UMD bundle, React provided as external by Mattermost

**OAuth2 flow:** Connect endpoint **re-runs OIDC discovery if it failed at activation (one attempt at a time, at most one per 10 s; `initOIDCProvider` discards a result whose configuration changed during discovery)**, generates HMAC-signed state stored in KV with 10-min expiry **and sets it in a browser-bound `MMOIDCSTATE` cookie** (HttpOnly, SameSite=Lax), sends **PKCE S256** and an OIDC **nonce** on the authorization redirect → redirects to OIDC provider → callback validates state signature/expiry, **and for web requires the `MMOIDCSTATE` cookie to match the state token (login-CSRF protection; the mobile and desktop flows are exempt — desktop is bound by the verifier at redeem)** → exchanges code for tokens (with `code_verifier`) → verifies ID token via JWKS and checks the nonce claim → extracts claims using configurable claim mappings (including optional `email_verified` sync to the Mattermost user's `EmailVerified` field; optional `RequireEmailVerified` rejects login when the claim is absent or false) → creates/links/updates Mattermost user → **web:** sets MMAUTHTOKEN session cookie and 302-redirects; **desktop** (state carries `DesktopChallenge`; no cookie check, no session in the system browser): renders an HTML redirect to the app's `mattermost://` deep link with a one-time code, redeemed with the app's verifier via `POST /oauth2/callback`; **mobile** (state carries a valid `MobileRedirect`): renders an HTML auto-redirect to the app's custom URL scheme (`mmauth://callback?MMAUTHTOKEN=…&MMCSRF=…&srv=…`) instead of the cookie.

**Plugin settings** are defined in `plugin.json` (19 settings) and managed through the Mattermost System Console. The `EncryptionKey` for state signing is auto-generated on first activation. The OIDC `ClientSecret` setting can be overridden by the `MM_OIDC_CLIENT_SECRET` environment variable of the Mattermost server process (read at activation and on configuration change; non-empty value wins).

## CI

GitHub Actions (`.github/workflows/ci.yml`) mit folgenden Jobs:

- `set-version` — Liest Version aus Git-Tag (`v1.2.0 → 1.2.0`) oder `plugin.json`
- `test-server` — `go test ./... -race -coverprofile`
- `test-mobile-bridge` — `go vet` + `go test -race` im `mobile-bridge`-Modul
- `lint-server` — `golangci-lint` (non-blocking)
- `build-server` — Cross-compile für `linux/darwin × amd64/arm64`
- `build-webapp` — `npm ci && npm run build`
- `build-bundle` — Packt alle Artefakte zu `.tar.gz`
- `build-mobile-bridge` — Multi-arch Container-Image (ghcr.io), gated auf `test-mobile-bridge`
- `release` — Erstellt GitHub Release mit Changelog (nur bei `v*`-Tags)

Dependabot (`.github/dependabot.yml`) aktualisiert wöchentlich Go-Module, npm-Pakete und GitHub Actions.

## Key Dependencies

- `github.com/coreos/go-oidc/v3` — OIDC discovery and ID token verification
- `golang.org/x/oauth2` — OAuth2 token exchange
- `github.com/gorilla/mux` — HTTP routing
- Go 1.27.3+, Node 22+, React >=16.8 (peer)
