# mobile-bridge

A tiny reverse-proxy shim that lets the **native Mattermost mobile app** and
**third-party Mattermost-API clients** log in through the `mattermost-oidc`
plugin — on a server (e.g. Mostlymatter) where the built-in OpenID provider is
not enabled.

## ⚠️ Licensing note

This shim spoofs the `EnableSignUpWithOpenId` client-config flag that Mattermost
sets, if OpenID Connect ist configured, so the native app shows an OpenID
login button and routes login through the plugin. It does **not** modify
Mattermost or it's enterprise-included OIDC feature itself.

**Do not use this shim in front of a licensed server that already supports
native SSO.** On such a server, a request whose User-Agent matches
`MOBILE_UA_MATCH` would be redirected into the plugin instead of the real
built-in SSO flow — breaking the login that already works there. The bridge is
meant for servers where the native SSO providers are *unavailable* (Team
Edition / licence-gated).

## ⚠️ Button duplication

The shim decides "is this a mobile/third-party client?" purely by User-Agent
substring (`MOBILE_UA_MATCH`). **Never add a substring that the official
desktop app's User-Agent contains** (it looks like
`… mattermost-desktop/5.x.x Chrome/… Electron/…`) — otherwise the config
rewrite advertises the built-in provider *in addition to* the plugin's own
login button, and users see two SSO buttons. Web and desktop clients are meant
to keep using the plugin's own button.

## How it works

The native app's SSO is hardcoded to two things we can't change in a plugin:
it shows an OpenID button only when the **client config** says so, and it always
posts the flow to the core endpoint `/oauth/openid/mobile_login`. Third-party
clients have the same problem: they hardcode the legacy core SSO endpoints
(`/oauth/{openid,gitlab}/{login,signup,mobile_login}`), all of which return a
permanent 501 on a Team Edition server. The shim sits in front of Mattermost
and bridges exactly those points:

```
                 ┌─────────────── your ingress (nginx/Traefik/Caddy) ───────────────┐
mobile app  ───▶ │  /api/v4/config/client      ──▶ mobile-bridge ──▶ Mattermost     │
                 │      (matching UA only: inject EnableSignUpWithOpenId=true)      │
                 │  /oauth/{openid,gitlab}/{login,signup,mobile_login}               │
                 │                             ──▶ mobile-bridge (302 for matching   │
                 │                                 UA, passthrough otherwise)        │
                 │  everything else            ─────────────────────▶ Mattermost     │
                 └──────────────────────────────────────────────────────────────────┘

flow (all inside the app's in-app browser / ASWebAuthenticationSession):
  app → /oauth/openid/mobile_login?redirect_to=mmauth://callback&…
      → 302 /plugins/mattermost-oidc/oauth2/connect?mobile_redirect=mmauth://callback
      → 302 IdP authorize  → user authenticates
      → IdP → /plugins/mattermost-oidc/oauth2/callback?code&state   (plugin)
      → HTML meta-refresh → mmauth://callback?MMAUTHTOKEN=…&MMCSRF=…
      → app intercepts the scheme → logged in

flow (MattCha and other clients implementing "OAuth 2.0" SSO via the GitLab
provider path; also applies to invited signups and plain /login redirects):
  client → /oauth/gitlab/mobile_login?redirect_to=mmauth://callback
         → same plugin flow as above
```

A bridged request is **proxied to Mattermost untouched** instead of being
redirected when it carries one of core's own SSO query parameters
(`desktop_token`, `login_hint`, `t`, `id`) — a real "Log in with SSO" button
click or an invited signup — or when its User-Agent does not match
`MOBILE_UA_MATCH`. That way the real flows keep hitting core and get the
server's honest response (a 501 on Team Edition, working SSO on licensed
servers) instead of a redirect that could hang a desktop app forever.

A `redirect_to` whose callback scheme the plugin does not accept (anything
other than the native apps' `mmauth://callback` / `mmauthbeta://callback`) is
rejected with an explicit `400` error page instead of being silently handed to
the plugin (which would fall back to a cookie session the third-party app can
never read). Supporting custom schemes is a plugin-side change
(`allowedMobileSchemes` in `server/oauth2.go`), out of this shim's scope.

## Which clients benefit

| Client | User-Agent sent | Route used | Notes |
|---|---|---|---|
| **Native mobile app** (iOS/Android) | `Mattermost Mobile/2.42.0+1 (iOS; 17; iPhone)` | `/oauth/openid/mobile_login?redirect_to=mmauth://callback` | Shows the built-in OpenID button (config rewrite), logs in through the plugin's flow, receives the session via the `mmauth://` deep link. |
| **MattCha** (third-party iOS client) | `MattCha/1.4 iOS` | `/oauth/gitlab/mobile_login?redirect_to=mmauth://callback` | Implements "OAuth 2.0" SSO through the *GitLab* provider path (which Team Edition licence-gates) — the bridge makes that route reach the plugin's connect endpoint. |
| **Third-party desktop-class clients** | varies (set `MOBILE_UA_MATCH` accordingly) | `/oauth/openid/login` | Without a `redirect_to` scheme callback the plugin falls back to the normal cookie session, which such clients can read. |

Before this shim, all of the above dead-ended in the core 501 "SSO through
OAuth 2.0 not available on this server" page. Web and desktop browser login via
the plugin's own button is unaffected.

## Requirements

- The `mattermost-oidc` plugin built from this repo (with the mobile-redirect
  support) installed, configured, **enabled**, and working for web login.
- No IdP change: the mobile flow reuses the plugin's existing redirect URI
  `<SiteURL>/plugins/mattermost-oidc/oauth2/callback`.

## Build / run

```bash
# binary
go build -o mobile-bridge .
UPSTREAM=http://127.0.0.1:8065 LISTEN=:8066 OPENID_BUTTON_TEXT="OIDC" ./mobile-bridge

# or docker
docker build -t mobile-bridge .
docker run -p 8066:8066 -e UPSTREAM=http://mattermost:8065 -e OPENID_BUTTON_TEXT=OIDC mobile-bridge
```

### Environment variables

| Var                   | Default                                   | Purpose                                                                         |
|-----------------------|-------------------------------------------|---------------------------------------------------------------------------------|
| `LISTEN`              | `:8066`                                   | Listen address                                                                  |
| `UPSTREAM`            | `http://127.0.0.1:8065`                   | Internal Mattermost URL                                                         |
| `PLUGIN_CONNECT_PATH` | `/plugins/mattermost-oidc/oauth2/connect` | Plugin connect endpoint                                                         |
| `PLUGIN_CONFIG_PATH`  | `/plugins/mattermost-oidc/api/v1/config`  | Plugin public-config endpoint (for auto button text/color)                      |
| `MOBILE_UA_MATCH`     | `Mattermost Mobile/`                      | Comma-separated UA substrings that mark a native/third-party client (e.g. `Mattermost Mobile/,MattCha`). Never match the official desktop app's UA — see "Button duplication". |
| `OPENID_BUTTON_TEXT`  | *(empty → auto)*                          | Button label. Empty = pulled from the plugin config; set to force a fixed value |
| `OPENID_BUTTON_COLOR` | *(empty → auto)*                          | Button color. Empty = pulled from the plugin config                             |
| `DEBUG`               | *(empty)*                                 | Set to `1` to log observed User-Agents                                          |

When `OPENID_BUTTON_TEXT` / `OPENID_BUTTON_COLOR` are unset, the shim fetches them
from the plugin's public config (`PLUGIN_CONFIG_PATH`, cached ~60s) so the mobile
button matches what you configured in the System Console for web/desktop.

## Ingress wiring

Route the two paths to the shim; send everything else (REST, WebSocket, files,
`/plugins/...`) straight to Mattermost.

### nginx

```nginx
# intercepted routes → shim
location = /api/v4/config/client      { proxy_pass http://mobile-bridge:8066; }
location = /oauth/openid/login        { proxy_pass http://mobile-bridge:8066; }
location = /oauth/openid/signup       { proxy_pass http://mobile-bridge:8066; }
location = /oauth/openid/mobile_login { proxy_pass http://mobile-bridge:8066; }
location = /oauth/gitlab/login        { proxy_pass http://mobile-bridge:8066; }
location = /oauth/gitlab/signup       { proxy_pass http://mobile-bridge:8066; }
location = /oauth/gitlab/mobile_login { proxy_pass http://mobile-bridge:8066; }

# everything else → Mattermost (keep your existing config block, incl. websocket)
location / {
    proxy_pass http://mattermost:8065;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Host              $host;
}
location ~ /api/v[0-9]+/(users/)?websocket$ {
    proxy_pass http://mattermost:8065;
    proxy_http_version 1.1;
    proxy_set_header Upgrade    $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host       $host;
}
```

> The `location =` (exact-match) blocks take priority over `location /`, so
> only those requests hit the shim.

### Traefik (docker labels)

```yaml
labels:
  - traefik.enable=true
  # specific routes → shim (higher priority than the catch-all)
  - traefik.http.routers.mm-bridge.rule=Host(`chat.example.com`) && (Path(`/api/v4/config/client`) || Path(`/oauth/openid/login`) || Path(`/oauth/openid/signup`) || Path(`/oauth/openid/mobile_login`) || Path(`/oauth/gitlab/login`) || Path(`/oauth/gitlab/signup`) || Path(`/oauth/gitlab/mobile_login`))
  - traefik.http.routers.mm-bridge.priority=100
  - traefik.http.routers.mm-bridge.service=mm-bridge
  - traefik.http.services.mm-bridge.loadbalancer.server.port=8066
  # catch-all → Mattermost
  - traefik.http.routers.mm.rule=Host(`chat.example.com`)
  - traefik.http.routers.mm.priority=1
  - traefik.http.routers.mm.service=mm
  - traefik.http.services.mm.loadbalancer.server.port=8065
```

### Caddy

```caddy
chat.example.com {
    @bridge path /api/v4/config/client /oauth/openid/login /oauth/openid/signup /oauth/openid/mobile_login /oauth/gitlab/login /oauth/gitlab/signup /oauth/gitlab/mobile_login
    reverse_proxy @bridge mobile-bridge:8066
    reverse_proxy mattermost:8065
}
```

## Test plan

1. **Shim unit checks** (no app needed):
   ```bash
   # mobile UA → OpenId enabled
   curl -s -A "Mattermost Mobile/2.42.0+1 (iOS; 17; iPhone)" https://chat.example.com/api/v4/config/client | grep -o '"EnableSignUpWithOpenId":"[^"]*"'
   # web UA → unchanged (false)
   curl -s -A "Mozilla/5.0 Mattermost/5.7 Electron" https://chat.example.com/api/v4/config/client | grep -o '"EnableSignUpWithOpenId":"[^"]*"'
   # mobile_login → 302 into the plugin
   curl -s -D - -o /dev/null "https://chat.example.com/oauth/openid/mobile_login?redirect_to=mmauth%3A%2F%2Fcallback" | grep -i location
   # web UA on a bridged route → passes through to core (501 on Team Edition)
   curl -s -o /dev/null -w '%{http_code}\n' -A "Mozilla/5.0 Mattermost/5.7 Electron" https://chat.example.com/oauth/openid/login
   # real desktop-app SSO click → passes through, never bridges
   curl -s -o /dev/null -w '%{http_code}\n' -A "Mattermost Mobile/2.42.0+1 (iOS; 17; iPhone)" "https://chat.example.com/oauth/openid/login?desktop_token=x"
   ```
2. **On a device**: open the app, add the server → an **OIDC** button should
   appear. Tap it → IdP login → you should be returned to the app, logged in.

## Troubleshooting

- **No button in the app** → the config rewrite isn't matching. The shim only
  advertises the button when the plugin's public config reports `enable=true`, so
  first confirm OIDC is **enabled** and working for web login. Then run the shim
  with `DEBUG=1` and watch the logged `User-Agent`; adjust `MOBILE_UA_MATCH`.
  Confirm the ingress actually routes `/api/v4/config/client` to the shim.
- **Button appears, login fails after IdP** → check the plugin server logs.
  The app needs a non-empty `MMCSRF`; the plugin sets one. Verify the deep link
  scheme matches your app build (prod `mmauth://`, beta `mmauthbeta://`) — the
  plugin allows both.
- **Two buttons on web/desktop** → the rewrite is leaking to non-mobile clients;
  tighten `MOBILE_UA_MATCH`. Never match the official desktop app's User-Agent
  (see "Button duplication") — use the plugin's built-in desktop flow instead.
- **Third-party app gets a 400 "callback … cannot complete login here"** → the
  app uses a custom redirect scheme the plugin doesn't accept. The plugin only
  supports the native apps' `mmauth://callback` / `mmauthbeta://callback`
  schemes; extending that list is a plugin-side change. Without this check the
  failure would be silent (cookie fallback), so the error page is an honest
  dead end until the plugin supports the scheme.
