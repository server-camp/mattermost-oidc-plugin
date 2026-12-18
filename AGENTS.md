# AGENT.md

This file provides guidance to Coding Agents when working with code in this repository.

## Agent workflow

Never create commits yourself: leave all changes uncommitted in the working tree for the user to review and commit. The same applies to pushing to any remote — only do it when explicitly asked.

## Code style

No line length limit: do not wrap Go lines or comments at a fixed column. `gofmt` (which the toolchain applies) does not enforce or introduce wrapping either. Do not add any other line-width-enforcing linter or formatter.

When writing comments, break lines only where it aids understanding — at a sentence boundary, or where a genuinely new aspect begins — never just to fit a column budget; prefer letting a sentence run long over splitting it. The same applies to code: multi-argument calls (log/error helpers, struct literals, etc.) go on one line unless the structure itself (e.g. a multi-line raw string, a table-driven test row) benefits from more layout.

## Project

Mattermost / Mostlymatter plugin (`mattermost-oidc-plugin`) that adds OpenID Connect SSO authentication without requiring an Enterprise license, with a Go backend and React frontend. The product overview, login flows, configuration and provider examples live in [README.md](README.md).

## Build & Test

Building, installation, deployment and the Docker development environment are documented in [README.md](README.md) ("Build", "Installation", "Development"). The commands agents most often need:

```bash
make all                           # Build complete plugin bundle (server + webapp + tarball)
cd server && go test ./...         # Go unit tests
cd mobile-bridge && go test ./...  # Mobile-bridge unit tests (separate Go module)
cd webapp && npm test              # Webapp unit tests (node --test)
cd webapp && npm run dev           # Webpack watch mode for frontend iteration
```

Tests cover configuration validation, scope parsing, username sanitization, OIDC claim extraction, random key generation, and HMAC state signing/verification, and OIDC discovery retry on login. Webapp tests cover the desktop code redemption flow and the core sign-in availability mirror. No integration tests exist.

## Architecture

**Server (Go):** Files in `server/` with clear separation; the end-to-end login behavior per client is documented in the README's "Login flows" section, so only the code-level facts are repeated here:
- `main.go` — Entry point, calls `plugin.ClientMain(&Plugin{})`
- `plugin.go` — Plugin struct, lifecycle hooks (`OnActivate`/`OnDeactivate`/`OnConfigurationChange`), HTTP router setup with three paths: `GET /oauth2/connect`, `GET|POST /oauth2/callback` (POST = desktop code redemption), `GET /api/v1/config`
- `oauth2.go` — Full OAuth2 flow: state generation with HMAC-SHA256 signing, authorization redirect, callback handling, ID token verification via JWKS, user claim extraction, Mattermost user creation/linking, session cookie management. Contains the **mobile branch** (`mobile_redirect` on connect, `renderMobileAuthComplete` on callback) and the **desktop branch** (`desktop_challenge`, one-time KV code, verifier redemption) — see `oauth2.go`'s comments and the README flows for details. Notable invariants: connect re-runs OIDC discovery if it failed at activation (one attempt at a time, at most one per 10 s; `initOIDCProvider` discards a result whose configuration changed during discovery); for web, the callback requires the `MMOIDCSTATE` cookie to match the state token (login-CSRF protection; mobile and desktop are exempt — desktop is bound by the verifier at redeem); sessions are created with `IsOAuth=false` (see the comment in `createLoginSession` for why).
- `desktop.go` — Desktop code issuance/redemption and origin checks (`originMatchesSite`, `siteOrigin`, `sitePath`).
- `configuration.go` — Configuration struct with validation (requires discovery endpoint, client ID/secret, "openid" scope), scope parsing, and the **auto-link policy** (#48/#51): `AutoLinkMode` (`off`/`local`/`migrate`) and `AutoLinkMigrateFrom` (comma-separated login methods, `autoLinkSources`). The user-facing semantics are documented in the README ("Linking existing accounts"); code-level invariants: `getOrCreateUser` (in `oauth2.go`) first repairs a lost KV mapping when the email-matched account already carries this very subject (independent of the mode), then links only accounts `CanAutoLink` allows. `oidc` (another subject of this plugin) is only re-linked when explicitly selected (IdP switch), deleting the old subject's KV mapping. Bot and remote (shared-channel) accounts are never linked. The KV fast path only grants access while the mapped account still carries `oidc` + this subject; otherwise the mapping is dropped and the email path decides. The legacy boolean `AutoLinkByEmail` maps to `local`/`off` (`GetAutoLinkMode`); `migrateLegacyAutoLinkConfig` (in `OnActivate`) derives the mode from the *stored* config map and writes it, keeping the legacy key so a downgrade to 0.8.x keeps working. `AutoLinkMode` deliberately has no default in `plugin.json`, so Mattermost cannot fill one in before the migration runs.

**Mobile bridge (Go):** `mobile-bridge/` is an optional, standalone reverse-proxy shim (separate `go.mod`, own `main.go`/`utils.go`, `Dockerfile`, `README.md`) that enables native-app and third-party-client OIDC login on servers without the built-in OpenID provider. It is **not** part of the plugin bundle. Its behavior — client-config spoofing, the legacy SSO route bridging with their User-Agent gating rules, and the desktop same-origin shunt (#52) — is documented in detail in [mobile-bridge/README.md](mobile-bridge/README.md) ("How it works", "Endpoints", "Same-origin IdP"), including the env-var configuration. Code-level notes: route checks use the inbound public path, so `UPSTREAM` may include a path prefix; the proxy carries the inbound path and client-facing origin to `ModifyResponse` via context keys (`requestPathKey`, `clientOriginKey`) because `SetURL` overwrites `Host`/path on the outbound request; desktop tokens are stateless and HMAC-signed (`DESKTOP_SIGNING_KEY`, or an ephemeral per-process random key if unset). Covered by `mobile-bridge/main_test.go` and `mobile-bridge/utils_test.go`.

**Webapp (React):** `webapp/src/index.js` exports the Mattermost plugin class, with helpers in `webapp/src/desktop_login.js` and `webapp/src/core_login_state.js`. `webapp/src/auto_link.js` holds the auto-link logic for the `custom` setting `AutoLinkMigrateFrom` (source list, parse/toggle/saved-mode helpers) as JSX-free plain JS so the `node --test` webapp tests can import it directly; `webapp/src/auto_link_setting.js` is the System Console component (one checkbox per login method, registered via `registerAdminConsoleCustomSetting`) and must stay the only file importing React there. The source list in `auto_link.js` must match `autoLinkSources` in `server/configuration.go`, which a webapp test checks:
- `OIDCLoginButton` component fetches public config from `/api/v1/config` (via a shared, cached loader) and renders a styled login button
- Injects the button into the login page via DOM manipulation (MutationObserver) — there is no registry hook: `registerCustomLoginButtonComponent` does not exist in any Mattermost release (verified across v7–v12), so the takeover below always runs through this path
- When neither email nor username sign-in is enabled, core's `login.tsx` renders no login card but the `login.noMethods` error screen (`ColumnLayout`, `.content-layout-column`), leaving the injected button without a host. The injection therefore additionally detects that screen on `/login` — gated on the plugin's config being enabled and on `coreSignInAvailable()` (`core_login_state.js`), a version-agnostic mirror of core's `enableBaseLogin`/`enableExternalSignup` formula evaluated against the client config and license from the app's Redux store — hides the error block via `display:none` (never removing React-owned nodes) and mounts the button into a sibling card reusing core's `login-body-card` classes. Covers browser and desktop app; reverts automatically if core's card (re)appears.
- Built with Webpack 5 as UMD bundle, React provided as external by Mattermost

**OAuth2 flow:** the end-to-end behavior for web, desktop and mobile clients is documented in the README ("Login flows", "Security"); the code-level invariants are noted on the `oauth2.go` bullet above and in the file's own comments.

**Plugin settings** are defined in `plugin.json` (19 settings) and documented in the README ("Configuration"). The `EncryptionKey` for state signing is auto-generated on first activation and kept out of the plugin config entirely. The `ClientSecret` setting can be overridden by the `MM_OIDC_CLIENT_SECRET` environment variable of the Mattermost server process (read at activation and on configuration change; non-empty value wins — see the README's "Client secret from the environment").

## CI

GitHub Actions (`.github/workflows/ci.yml`) — the README's "CI/CD" section lists the main jobs. Not listed there: `set-version` (reads the version from the git tag, `v1.2.0 → 1.2.0`, or falls back to `plugin.json`), `test-mobile-bridge` (`go vet` + `go test -race` in the separate `mobile-bridge` module), and `build-mobile-bridge` (multi-arch container image on ghcr.io, gated on `test-mobile-bridge`). Dependabot (`.github/dependabot.yml`) updates Go modules, npm packages and GitHub Actions weekly.

## Key Dependencies

- `github.com/coreos/go-oidc/v3` — OIDC discovery and ID token verification
- `golang.org/x/oauth2` — OAuth2 token exchange
- `github.com/gorilla/mux` — HTTP routing
- Go 1.27.3+, Node 22+, React >=16.8 (peer)
