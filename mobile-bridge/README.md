# mobile-bridge

A tiny reverse-proxy shim that lets the **native Mattermost mobile app**, any **third-part desktop app** (if relying on the "native" SSO endpoints) and, with the "same-origin shunt" below, the official desktop app against a **same-origin IdP** log in through the `mattermost-oidc` plugin on a server (e.g. Mostlymatter) where the built-in OpenID provider is not enabled.

## ⚠️ Licensing note

This shim spoofs the `EnableSignUpWithOpenId` client-config flag that Mattermost
sets, if OpenID Connect ist configured, so the native app shows an OpenID
login button and routes login through the plugin. It does **not** modify
Mattermost or it's enterprise-included OIDC feature itself.

On a server where native SSO is already licensed and working, do **not** route
these paths to the shim: it would take over the app's working SSO flow. The
`mobile_login` hop cannot be gated by User-Agent (the OS browser issues that
request, not the app), so the bridge would unconditionally claim it.

## How it works

Native clients' SSO is hardcoded to things we can't change as a plugin:
they show an OpenID button only when the **client config** says so, and they always hit the original core SSO endpoints — on a Team Edition server this yields a permanent 501.
Thus, we proxy `/oauth/openid/mobile_login` (the official app), plus `/oauth/openid/login` and `/oauth/gitlab/{login,signup,mobile_login}` (core's web flows, also used as the "OAuth 2.0" SSO route by several third-party clients such as MattCha).
This shim sits in front of Mattermost and bridges exactly those points.
The config rewrite and the web `login`/`signup` routes are gated by the `User-Agent` header (see below), while the `mobile_login` hop is not. There, the native callback scheme in `redirect_to` (`mmauth://callback`) is what marks the app flow.

### Endpoints
* **`/api/v4/config/client`:** fetch client config from Mattermost, inject `EnableSignUpWithOpenId=true` (for matching UAs) and return "spoofed" config as JSON
* **`/oauth/{openid,gitlab}/mobile_login`**:
  * With native callback scheme (`mmauth://callback`, `mmauthbeta://callback`): redirect into the plugin's connect endpoint, carrying the callback as `mobile_redirect` — the plugin then drives the OIDC flow and hands the session token back to the app via the deep link.
  * Else: rejected with `400`. Without a native callback the completed login could not be handed back to the client, so fail honestly instead of silently hanging the app.
  * Not gated by `User-Agent`: the app hands this URL to an OS auth session / Custom Tab / external browser, so the request arrives with the browser's UA — the native callback scheme in `redirect_to` is the reliable app marker here.
* **`/oauth/{openid,gitlab}/{login,signup}`**: core's web flows, gated by the `User-Agent` match
  * Matching client: redirect into the plugin's plain connect endpoint (plugin web session in the same browser). A native callback scheme in `redirect_to` is still carried as `mobile_redirect`, so app-style clients keep their deep-link flow.
  * Non-matching client: proxied to Mattermost untouched. A foreign (non-http(s)) `redirect_to` is rejected with `400` instead of silently falling back to a cookie session the client can never read.
* **`/plugins/mattermost-oidc/oauth2/connect`**: _Used for same-origin IdP, see below._
* **`/oauth/start`**: _Used for same-origin IdP, see below._

You will have to configure your ingress / reverse proxy to route all these paths to the bridge, and everything else to the Mattermost instance itself directly.

Matching clients that carry core's own SSO parameters (`desktop_token`, `login_hint`, `t`, `id`, i.e. a real "Log in with SSO" button click or an invited signup)
are proxied to Mattermost directly instead (not least because the bridge doesn't support invite flows currently),
and core gives such clicks its own honest response rather than a redirect that could hang a desktop app. Non-matching clients are always proxied through untouched, so they keep using the plugin's own login button.

## Same-origin IdP (served under subpath)

This is sort of the second "use case" of this bridge besides enabling SSO for mobile- and third-party app clients: support IdPs served under a subpath.

If your OIDC provider lives **on the Mattermost origin** (e.g. `https://mm.example.org/auth/...` via Keycloak on another subpath), you will need this mobile bridge shim to additionally intercept the initial connect request, see [#52](https://github.com/server-camp/mattermost-oidc-plugin/issues/52) for details.

To opt in, additionally route these two paths to the bridge (they are marked *optional* in the [Ingress wiring](#ingress-wiring) examples below):

- `GET /plugins/mattermost-oidc/oauth2/connect` — only a `desktop_challenge` response **whose authorize URL is on the Mattermost origin** is rewritten. Web and mobile connect requests, and desktop logins against a cross-origin IdP, pass through untouched.
- `GET /oauth/start` — unrolls the token, i.e. redirects to the plugin's _true_ connect endpoint (unknown / expired token → 410).

The shim determines the Mattermost origin from the inbound request's forwarding headers (`X-Forwarded-Proto`, `X-Forwarded-Host` / `Host`) or the public client config (`SiteURL`). If `SiteURL` lookup fails, it keeps the previous always-shunt behavior. Cross-origin desktop logins pass through untouched.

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

| Var                   | Default                                   | Purpose                                                                           |
|-----------------------|-------------------------------------------|-----------------------------------------------------------------------------------|
| `LISTEN`              | `:8066`                                   | Listen address                                                                    |
| `UPSTREAM`            | `http://127.0.0.1:8065`                   | Internal Mattermost URL (may include a path prefix)                               |
| `PLUGIN_CONNECT_PATH` | `/plugins/mattermost-oidc/oauth2/connect` | Plugin connect endpoint                                                           |
| `PLUGIN_CONFIG_PATH`  | `/plugins/mattermost-oidc/api/v1/config`  | Plugin public-config endpoint (for auto button text/color)                        |
| `MOBILE_UA_MATCH`     | `Mattermost Mobile/`                      | UA substring that marks the native app (comma-separated)                                            |
| `OPENID_BUTTON_TEXT`  | *(empty → auto)*                          | Button label. Empty = pulled from the plugin config; set to force a fixed value   |
| `OPENID_BUTTON_COLOR` | *(empty → auto)*                          | Button color. Empty = pulled from the plugin config                               |
| `DESKTOP_SIGNING_KEY` | *(empty → random)*                        | Optional HMAC key for `/oauth/start` tokens. Set to retain tokens across restarts |
| `DEBUG`               | *(empty)*                                 | Set to `1` for verbose logs (UA matching and desktop-shunt decisions)             |

When `OPENID_BUTTON_TEXT` / `OPENID_BUTTON_COLOR` are unset, the shim fetches them from the plugin's public config (`PLUGIN_CONFIG_PATH`, cached ~60s) so the mobile button matches what you configured in the System Console for web/desktop.

## Ingress wiring

Route the config path and the six legacy SSO paths to the shim and send everything else (REST, WebSocket, files, `/plugins/...`) straight to Mattermost.

In case your IdP / OIDC provider runs under the same origin (at a subpath) as the Mattermost instance itself (see above), you will also need the additional routes marked as _optional_ in the examples below (see [#52](https://github.com/server-camp/mattermost-oidc-plugin/issues/52) for details).

### nginx

```nginx
# six intercepted SSO routes → shim (the last legacy route exists per provider)
location = /api/v4/config/client {
    proxy_pass http://mobile-bridge:8066;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Host              $http_host;
}
location ~ ^/oauth/(openid|gitlab)/(login|signup|mobile_login)$ { proxy_pass http://mobile-bridge:8066; }

# optional: only needed when the IdP is on the Mattermost origin (e.g. served under a subpath)
location = /plugins/mattermost-oidc/oauth2/connect {
    proxy_pass http://mobile-bridge:8066;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Host              $http_host;
}
location = /oauth/start { proxy_pass http://mobile-bridge:8066; }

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

> The exact-match `location =` blocks take priority over `location /`, so only those requests hit the shim.

### Traefik (docker labels)

```yaml
services:
  mobile-bridge:
    # ... existing service definition ...
    labels:
      - traefik.enable=true
      # specific routes → shim (higher priority than the catch-all)
    # the last two paths are optional and only needed when the IdP is on the Mattermost origin (subpath)
    - traefik.http.routers.mm-bridge.rule=Host(`chat.example.com`) && (Path(`/api/v4/config/client`) || PathReg(`^/oauth/(openid|gitlab)/(login|signup|mobile_login)$`) || Path(`/plugins/mattermost-oidc/oauth2/connect`) || Path(`/oauth/start`))
      - traefik.http.routers.mm-bridge.priority=100
      - traefik.http.routers.mm-bridge.service=mm-bridge
      - traefik.http.services.mm-bridge.loadbalancer.server.port=8066

  mattermost:
    # ... existing service definition ...
    labels:
      - traefik.enable=true
      # catch-all → Mattermost
      - traefik.http.routers.mm.rule=Host(`chat.example.com`)
      - traefik.http.routers.mm.priority=1
      - traefik.http.routers.mm.service=mm
      - traefik.http.services.mm.loadbalancer.server.port=8065
```

### Caddy

```caddy
chat.example.com {
    # the last two are optional and only needed when the IdP is on the Mattermost origin
    @bridge path /api/v4/config/client /oauth/openid/login /oauth/openid/signup /oauth/openid/mobile_login /oauth/gitlab/login /oauth/gitlab/signup /oauth/gitlab/mobile_login /plugins/mattermost-oidc/oauth2/connect /oauth/start
    reverse_proxy @bridge mobile-bridge:8066
    reverse_proxy mattermost:8065
}
```

## Troubleshooting

- **No button in the app** → the config rewrite isn't matching. The shim only
  advertises the button when the plugin's public config reports `enable=true`, so
  first confirm OIDC is **enabled** and working for web login. Then run the shim
  with `DEBUG=1` and watch the logged `User-Agent`; adjust `MOBILE_UA_MATCH`
  (comma-separated, e.g. `Mattermost Mobile/,MattCha`).
  Confirm the ingress actually routes `/api/v4/config/client` to the shim.
- **Button appears, login fails after IdP** → check the plugin server logs.
  The app needs a non-empty `MMCSRF`; the plugin sets one. Verify the deep link
  scheme matches your app build (prod `mmauth://`, beta `mmauthbeta://`) — the
  plugin allows both.
- **Two buttons on web/desktop** → the rewrite is leaking to non-mobile clients;
  tighten `MOBILE_UA_MATCH`.
