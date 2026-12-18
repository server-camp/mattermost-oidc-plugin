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

This covers **web and desktop** clients out of the box. For the **native mobile app** as well as some **third-party apps** (such as [MattCha](https://www.mattcha.app/)), an additional reverse-proxy shim ([`mobile-bridge/`](mobile-bridge/README.md)) is required — see [Native mobile app](#native-mobile-app) below.

## Login flows
Depending on what client you're connecting from, we have different ways (of different "complexity") to enable the SSO. For some of these, you'll additionally need the [mobile bridge](mobile-bridge/) mentioned above as an intercepting proxy.

### 1. Browser / web app login
This is the default path and easiest. Everything happens in the same browser tab. The button is injected into core's login page and from there on, everything's in under our control.

```
User on /login ──clicks plugin button──▶ /plugins/.../oauth2/connect
    └─▶ plugin: state + PKCE + nonce, sets MMOIDCSTATE cookie, 302 ──▶ IdP
    └─▶ user logs in at IdP
    └─▶ IdP ──▶ /plugins/.../oauth2/callback?code&state
    └─▶ plugin: checks state cookie + signature, exchanges code, verifies ID token
    └─▶ sets MMAUTHTOKEN cookie, 302 back into Mattermost ──▶ logged in
```

### 2. Official desktop app
The official Electron-based desktop app comes with two challenges: it can't navigate its main window to an external IdP, and it can't read cookies from the system browser. So the session must be *delivered* to the app, not stored in a browser. The plugin's injected button handles this via the webapp helper (`desktop_login.js`).

```
App ──clicks plugin button──▶ connect?desktop_challenge=SHA256(verifier)
    └─▶ plugin answers JSON {authorize_url} (no 302, no cookie)
    └─▶ app opens authorize_url in the SYSTEM browser
    └─▶ user logs in at IdP ──▶ callback (no session created!)
    └─▶ plugin stores a one-time 120 s code, shows a page redirecting to mattermost://<site>/login?desktop_code=…
    └─▶ app intercepts the deep link, POSTs {code, verifier} ──▶ /oauth2/callback
    └─▶ plugin: code consumed once, verifier must hash to the challenge → session
```

Think of it as a claimed voucher: the browser proves nothing but possession of the code. Only the app, holding the matching verifier, can redeem it.

**Same-origin IdP variant ([#52](https://github.com/server-camp/mattermost-oidc-plugin/issues/52)):** if the IdP lives on the Mattermost domain, the app would open the authorize URL in-app (broken). The optional mobile-bridge (misleading name for this use case) intercepts this one response and swaps the authorize URL for a relative `/oauth/start?token=…` — a URL that Electron treats explicitly as "external" — which then 302s to the real IdP. Cross-origin IdPs are untouched.

### 3. Official mobile app
Require the bridge. 

The app hardcodes two things a plugin can't change: it reads the *client config* to decide whether to show an OpenID button, and it posts the login to core's `/oauth/openid/mobile_login`. The bridge works around both points.

```
Hop 1  app ──▶ /api/v4/config/client (with UA: "Mattermost Mobile/…")
       bridge: spoofs EnableSignUpWithOpenId=true (if plugin enabled) → button appears

Hop 2  app hands the URL to the OS "embedded" browser
       browser ──▶ /oauth/openid/mobile_login?redirect_to=mmauth://callback
       bridge sees the native callback scheme → 302 to connect?mobile_redirect=mmauth://callback
       → IdP → callback → plugin renders a page that auto-redirects to mmauth://callback?MMAUTHTOKEN=…&MMCSRF=…&srv=…
       → app intercepts the scheme → logged in
```

### 4. Third-part desktop-class apps
Require the bridge if the rely on either the original OIDC endpoints (like `/oauth/gitlab/login`) or the `mobile_login` routes. This is what the extra `MOBILE_UA_MATCH` config option is used for.

* **Apps using the mobile_login routes** (MattCha's "OAuth 2.0" button, Oxide): identical to flow 3 — native callback → deep link.
* **Apps using core's web routes** (/oauth/{openid,gitlab}/{login,signup}): if their UA matches, the bridge 302s them to plain connect → web flow → cookie session in the client's browser. This works for apps whose in-app browser shares the cookie jar with the app, but cannot work for anything that opens a separate system browser (that's what the `mobile_login`/desktop flows are for). A `redirect_to` that is neither an in-site http(s) page nor a native scheme (e.g. a foreign app callback like `myapp://done`) is rejected with a 400 rather than failing silently.

### In Summary
* Web = cookie in the same browser
* Desktop = one-time code handed over a deep link and redeemed with a verifier
* Mobile = token handed to the app's own URL scheme
* Third-party = whichever of the above their route reaches, with the bridge translating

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
| **Full Name Claim**                      | OIDC claim for the combined name  | `name`                                                |
| **Position Claim**                       | OIDC claim for position/job title | `position`                                            |
| **Email Verified Claim**                 | OIDC claim for email verification | _(empty, set to `email_verified` to enable)_          |
| **Require Email Verified**               | Reject login if claim is not true | `false`                                               |
| **Auto-Create Accounts**                 | Automatically create new accounts | `true`                                                |
| **Auto-Link Existing Accounts by Email** | Off, local accounts, or migration | `Local accounts only`                                 |
| **Migrate Accounts From**                | Login methods to migrate from     | `GitLab`                                              |
| **Update Usernames on Login**            | Rename to the username claim      | `false`                                               |
| **Default Team**                         | Team slug for new users           | `main`                                                |

First and last names are read from the **First Name Claim** and **Last Name Claim**. When one of them is missing, the **Full Name Claim** (default `name`, the OIDC standard claim) is used as a fallback: its first word becomes the first name, the remaining words the last name, the same way Mattermost's own GitLab SSO splits a combined name. A dedicated claim that carries the very combined name is not trusted either (some providers, such as Authentik, put the full name into `given_name`), so the split applies there too. This makes providers that only send a single name field (such as Dex or Authentik) work without configuration. Leave the setting empty to disable the fallback.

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

Note that Authentik doesn't have a `family_name` claim and its default mapping puts the full name into `given_name` (see [authentik#23231](https://github.com/goauthentik/authentik/issues/23231)). Mattermost optimistically skips parsing the family name if not present. With the default **Full Name Claim** of `name`, the first and last name are derived from the combined `name` claim: the first word becomes the first name, the remaining words the last name. The full name that Authentik sends as `given_name` is recognized as such and ignored. Note also that Authentik's default `email` mapping always sends `email_verified: false`, so **Require Email Verified** must stay off unless you customize the mapping.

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
