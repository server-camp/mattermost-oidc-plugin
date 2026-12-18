# Mattermost / Mostlymatter OIDC Plugin

A Mattermost / Mostlymatter plugin that adds **OpenID Connect (OIDC)** authentication for [Mattermost](https://mattermost.com) and [Mostlymatter](https://framagit.org/framasoft/framateam/mostlymatter) without an Enterprise license.

## Why this plugin?

Mattermost restricts generic OIDC authentication to the Enterprise/Professional editions. The free Team Edition only supports GitLab as an SSO provider (and even this only in version 10). This plugin bypasses that limitation by implementing a full OIDC flow as a plugin that works with any standards-compliant OIDC provider.

### Supported OIDC Providers

- **Keycloak**
- **Authentik**
- **Authelia**
- **Zitadel**
- **Dex**
- **LemonLDAP::NG**
- **Okta**
- **Auth0**
- **Azure AD / Entra ID**
- **Google Workspace**
- **Any other OIDC-compliant provider**

Please note that the OIDC provider must support **PKCE S256** (standard with OAuth 2.1) and the OpenID Connect `nonce` claim, which is virtually the case for any modern OIDC provider though.

## Architecture

```
┌──────────────┐    ┌──────────────────┐    ┌───────────────┐
│   Browser    │───▶│    Mattermost    │───▶│ OIDC Provider │
│ (Login Page) │◀───│   Mostlymatter   │◀───│  (Keycloak…)  │
│              │    │   OIDC Plugin    │    │               │
└──────────────┘    └──────────────────┘    └───────────────┘
```

**Flow:**

1. User clicks the OIDC login button
2. Plugin redirects to the OIDC provider (Authorization Code Flow)
3. User authenticates with the provider
4. Provider redirects back to the plugin callback
5. Plugin exchanges the code for tokens, verifies the ID token
6. Plugin creates/updates the Mattermost user and creates a session

This covers **web and desktop** clients out of the box. For the **native mobile app**, an optional reverse-proxy shim ([`mobile-bridge/`](mobile-bridge/README.md)) is required — see [Native mobile app](#native-mobile-app) below.

## Prerequisites

- **Go** 1.26+
- **Node.js** 22+ and npm
- **Make**
- Mattermost / Mostlymatter Server v9.0+

## Build

```bash
# Clone the repository
git clone <this-repo>
cd mattermost-oidc-plugin

# Build the plugin (server + webapp + bundle)
make all

# The bundle will be at:
# dist/mattermost-oidc-0.1.0.tar.gz
```

### Build server or webapp only

```bash
make server   # Go binaries for all platforms
make webapp   # Webpack bundle
```

### Build bundle for specific platform only
```bash
make bundle SERVER_PLATFORMS=linux/amd64
```

## Tests

```bash
# Run Go tests with race detection
make test

# Go linting (requires golangci-lint)
make lint
```

## Installation

### Method 1: System Console

1. Go to **System Console → Plugin Management**
2. Click **Upload Plugin**
3. Download the latest `.tar.gz` from the [Releases page](https://github.com/server-camp/mattermost-oidc-plugin/releases)
4. Enable the plugin

### Method 2: CLI Deploy

```bash
export MM_SERVICESETTINGS_SITEURL=https://chat.example.com
export MM_ADMIN_TOKEN=your-admin-token
make deploy
```

## Configuration

### 1. Set up your OIDC provider

Create a new OIDC application/client with your provider using the following settings:

| Setting          | Value                                                              |
|------------------|--------------------------------------------------------------------|
| **Client Type**  | Confidential                                                       |
| **Grant Type**   | Authorization Code                                                 |
| **Redirect URI** | `https://chat.example.com/plugins/mattermost-oidc/oauth2/callback` |
| **Scopes**       | `openid profile email`                                             |

### 2. Configure the plugin

Go to **System Console → Plugins → OIDC Authentication**:

| Field                                    | Description                       | Example                                               |
|------------------------------------------|-----------------------------------|-------------------------------------------------------|
| **Enable**                               | Enable the plugin                 | `true`                                                |
| **Issuer URL**                           | OIDC Issuer URL                   | `https://idp.example.com/application/o/mostlymatter/` |
| **Client ID**                            | Client ID from your provider      | `mostlymatter`                                        |
| **Client Secret**                        | Client secret from your provider  | `secret123`                                           |
| **Scopes**                               | Requested scopes                  | `openid profile email`                                |
| **Button Text**                          | Text on the login button          | `Log in with SSO`                                     |
| **Button Color**                         | Color of the login button         | `#0058CC`                                             |
| **Username Claim**                       | OIDC claim for username           | `preferred_username`                                  |
| **Email Claim**                          | OIDC claim for email              | `email`                                               |
| **First Name Claim**                     | OIDC claim for first name         | `given_name`                                          |
| **Last Name Claim**                      | OIDC claim for last name          | `family_name`                                         |
| **Position Claim**                       | OIDC claim for position/job title | `position`                                            |
| **Email Verified Claim**                 | OIDC claim for email verification | _(empty, set to `email_verified` to enable)_          |
| **Require Email Verified**               | Reject login if claim is not true | `false`                                               |
| **Auto-Create Accounts**                 | Automatically create new accounts | `true`                                                |
| **Auto-Link Existing Accounts by Email** | Off, local accounts, or migration | `Local accounts only`                                 |
| **Migrate Accounts From**                | Login methods to migrate from     | `GitLab`                                              |
| **Update Usernames on Login**            | Rename to the username claim      | `false`                                               |
| **Default Team**                         | Team slug for new users           | `main`                                                |

#### Linking existing accounts

**Auto-Link Existing Accounts by Email** decides whether the first OIDC login of a subject the plugin doesn't know yet may take over an existing Mattermost account with the same email address:

- **Off**: never; the login is refused.
- **Local accounts only**: local email/password accounts are moved to OIDC. Accounts that log in through another method are refused and the refusal is logged.
- **Migration**: additionally moves accounts of the login methods ticked under **Migrate Accounts From** (GitLab, Mattermost's built-in OpenID Connect, Google, Entra ID / Office 365, SAML, AD/LDAP, magic-link guests). Use it to move a server from GitLab SSO or another login method to this plugin, then switch back to **Local accounts only**. While it is active, the server log reminds you on every start.

Once an account is linked to an OIDC subject, it belongs to that subject: another subject with the same email address can never take it over. The only exception is ticking **OIDC (this plugin)**, which is meant for switching the identity provider, when every user gets a new subject. The previous subject then loses access to the account.

Linking trusts the email claim on first contact, so only enable it if your identity provider enforces unique email addresses that users cannot change themselves. Otherwise a second provider user could claim an account that shares their address. Consider also enabling **Require Email Verified** after setting **Email Verified Claim** to `email_verified` (or your provider's claim name) if your identity provider sends that claim.

Configurations from versions before 0.9 are converted on the first start: the former on/off setting becomes **Local accounts only** or **Off**, which is what it did since 0.8.0. **Migration** is never chosen automatically.

Usernames are set when an account is created. With **Update Usernames on Login** enabled, a username changed at the identity provider reaches Mattermost the next time that person logs in, as it does for Mattermost's built-in OAuth providers. The account keeps its current name, and the server log records why, when the new name is taken by another account or is not a valid Mattermost username (reserved names such as `system` and `all` are refused). An account created as `joe_ab12cd` because `joe` was taken keeps that name until `joe` is free. If the provider does not send the username claim, the name derived from the email address is never applied to existing accounts. Mattermost sends its usual username-change email.

#### Client secret from the environment

Instead of storing the client secret in the plugin configuration, set the
`MM_OIDC_CLIENT_SECRET` environment variable on the Mattermost server process, e.g.
inject it from a Kubernetes Secret using `env.valueFrom.secretKeyRef` or from a Compose
env file. A non-empty value of this variable takes precedence over the **Client Secret**
setting. Leave the setting empty so the credential stays out of plugin settings and the
System Console database entirely.

The variable is read when the plugin starts and whenever the plugin configuration is
saved, so a server restart (or saving any plugin setting) is required after changing it.
In high-availability deployments, set it on every Mattermost app node, including job
servers. The plugin only keeps the resolved secret in memory for OAuth2 requests.

#### Desktop app

The Mattermost Desktop app signs in through the system browser and returns to the app via `mattermost://`. This requires that:

- the app's server URL equals the configured `SiteURL`,
- `mattermost://` is registered for the app, and
- the identity provider is not served from the `SiteURL` origin.

### 3. Restart the server

After saving, the Mattermost / Mostlymatter server must be restarted.

## Example: Keycloak Configuration

1. Create a new client
   - Client ID: mostlymatter
   - Client Protocol: openid-connect
   - Access Type: confidential
   - Valid Redirect URIs: https://chat.example.com/plugins/mattermost-oidc/oauth2/callback
2. Ensure client scopes are assigned:
   - `openid`, `profile`, `email` must be assigned
3. Discovery Endpoint:
   https://keycloak.example.com/realms/myrealm/.well-known/openid-configuration

## Example: Authentik Configuration

1. Create an OAuth2/OpenID Provider
   - Name: Mostlymatter
   - Authorization flow: `default-provider-authorization-explicit-consent`
   - Redirect URIs: https://chat.example.com/plugins/mattermost-oidc/oauth2/callback
   - Scopes: `openid`, `profile`, `email`
   - Signing key: _select a valid certificate (may be self-signed)_
2. Create an application and assign the provider
3. Discovery Endpoint:
   https://sso.example.com/application/o/mostlymatter/.well-known/openid-configuration

Note that Authentik doesn't have a `family_name` claim. Mattermost optimistically skips parsing the family name if not present.

## Security

- **HMAC-signed state parameters** prevent CSRF attacks
- **PKCE S256** is always sent on the authorization request
- **`nonce`** is always sent and checked on the ID token
- **State tokens** are stored in the KV store with an expiry time
- **ID token verification** via the provider's JWKS
- **No client secret** is sent to the browser
- **Secure cookies** are set when HTTPS is configured
- **Username sanitization** prevents injection attacks

### MFA

This plugin creates sessions directly after a successful OIDC flow and does **not** evaluate Mattermost's built-in MFA. If users have Mattermost-level MFA configured, it will be bypassed when logging in via OIDC.

**Recommendation:** Enforce MFA at the OIDC provider level instead (Keycloak, Authentik, Authelia, etc. all support this). This is the more robust approach — MFA is enforced for every login regardless of which client or plugin is used.

## Native mobile app

The plugin's login button only renders in the web and desktop clients. Native and third-party clients hardcode their SSO to legacy core endpoints, which on a Team Edition server permanently return 501: the **native Mattermost mobile app** shows an OpenID button only when the *client config* advertises it and always posts the flow to `/oauth/openid/mobile_login`; third-party clients (e.g. MattCha) hit `/oauth/openid/login` or the GitLab route `/oauth/gitlab/{login,signup,mobile_login}` — none of which a plugin can influence.

To bridge this, the repository ships an optional reverse-proxy shim in [`mobile-bridge/`](mobile-bridge/README.md). Placed in front of Mattermost in your ingress, it intercepts the config path and the six legacy SSO paths and forwards everything else (REST, WebSocket, files, `/plugins/...`) untouched. The config rewrite and the web `login`/`signup` routes are gated by the User-Agent match (`MOBILE_UA_MATCH`, comma-separated, e.g. `Mattermost Mobile/,MattCha`); the `mobile_login` hop is not, because the app hands that request to an OS auth session / Custom Tab / external browser, which sends the browser's (not the app's) User-Agent — there, a native callback scheme in `redirect_to` (`mmauth://callback`) marks the app flow:

```
mobile app ──▶ ingress ──▶ /api/v4/config/client      → bridge (inject EnableSignUpWithOpenId=true, matching UA only)
                           /oauth/{openid,gitlab}/    → bridge (mobile_login: 302 → plugin connect with mobile_redirect;
                           {login,signup,mobile_login}   login/signup: 302 → plain connect unless native callback;
                           everything else            → Mattermost)
```

Requests that carry core's own SSO parameters (`desktop_token`, `login_hint`, `t`, `id` — a real "Log in with SSO" click or an invited signup) are proxied to Mattermost untouched, as are non-matching clients.

The plugin side handles the mobile callback by handing the session token back to the app via its custom URL scheme (`mmauth://callback?MMAUTHTOKEN=…&MMCSRF=…&srv=…`), mirroring Mattermost core's `mobile_login` flow. Web clients matching `MOBILE_UA_MATCH` go through the plugin's normal connect flow (cookie session in the same browser); all other clients are completely unaffected.


## Troubleshooting

**"OIDC provider not initialized"**
→ Check the discovery endpoint, review server logs

**"Authentication session expired"**
→ Ensure that the clocks of Mattermost / Mostlymatter and the OIDC provider are synchronized

**"email claim is empty"**
→ Check that the OIDC provider returns the `email` scope and that the claim name is correct

**Login button not visible**
→ Enable the plugin in the System Console, clear browser cache

**Login page shows "This server doesn't have any sign-in methods enabled" without an OIDC button**
→ The plugin's login card takeover needs the plugin to be enabled with a valid configuration (check the server logs) and its webapp bundle to load before login.

**"failed to create user"**
→ Check that auto-create is enabled and that the username doesn't already exist

## Development

### Docker Development Environment

The repository includes a `docker-compose.dev.yml` with Mattermost / Mostlymatter and Keycloak as an OIDC provider:

```bash
# Start the environment
docker-compose -f docker-compose.dev.yml up -d

# Mattermost:  http://localhost:8065
# Keycloak:    http://localhost:8080 (Admin: admin / admin)

# Stop the environment
docker-compose -f docker-compose.dev.yml down
```

After starting Mattermost / Mostlymatter: create an admin account, enable plugin uploads under **System Console → Plugin Management**, then upload the built bundle.

### Build & Deploy

```bash
export MM_SERVICESETTINGS_SITEURL=http://localhost:8065
export MM_ADMIN_TOKEN=your-token

# Build and deploy the plugin
make deploy

# Or use watch mode for the webapp:
cd webapp && npm run dev
```

### Creating a Release

```bash
make release
# Current version: 0.1.0
# New version (without v): 1.0.0
# Tagged v1.0.0 — push with: git push && git push origin v1.0.0
```

Updates `plugin.json` and `webapp/package.json`, commits the version bump, creates an annotated git tag, and prints the push command. The CI/CD pipeline then builds and publishes the release automatically.

## CI/CD

The repository uses GitHub Actions (`.github/workflows/ci.yml`):

| Job             | Trigger          | Description                                              |
|-----------------|------------------|----------------------------------------------------------|
| `test-server`   | every push / PR  | Go tests with race detection and coverage                |
| `lint-server`   | every push / PR  | golangci-lint (non-blocking)                             |
| `build-server`  | every push / PR  | Cross-compile for linux/darwin × amd64/arm64             |
| `build-webapp`  | every push / PR  | `npm ci && webpack` production build                     |
| `build-bundle`  | every push / PR  | Package all artifacts into `.tar.gz`                     |
| `release`       | `v*` tags only   | Publish GitHub Release with the bundle as release asset  |

The pipeline runs automatically on every push and pull request. To cut a release, use `make release` and push the resulting tag.

## License

Apache License 2.0 — compatible with Mattermost and Mostlymatter.

## Disclaimer

This project is an independent community plugin and is **not affiliated with, endorsed by, or officially connected to Mattermost, Inc. or the Mostlymatter project**. "Mattermost" is a trademark of Mattermost, Inc.
