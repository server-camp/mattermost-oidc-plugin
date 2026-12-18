// Command mobile-bridge is a tiny front-of-Mattermost shim that makes the native
// mobile app — and, optionally, the desktop app with a same-origin IdP — perform
// OIDC login via the mattermost-oidc plugin.
//
// It intercepts only the routes listed below (the client-config route, the
// six legacy SSO routes, and the two desktop-shunt routes); everything else
// must be routed straight to Mattermost by your ingress (nginx / Traefik /
// Caddy). See README.md.
//
//  1. GET /api/v4/config/client
//     For requests coming from a matching client (User-Agent contains any
//     MOBILE_UA_MATCH substring — comma-separated; the native app by default)
//     — and only when the plugin reports OIDC is enabled —
//     it rewrites the JSON config to advertise the built-in OpenID provider so
//     the client renders its native "Open ID" login button. All other clients (web,
//     desktop) get the upstream response untouched, so they keep using the
//     plugin's own login button.
//
//  2. GET /oauth/{openid,gitlab}/{login,signup,mobile_login}
//     Native apps and third-party clients hardcode these legacy core SSO
//     endpoints, which on a Team Edition server return a permanent 501. The
//     mobile_login routes are the native-app flow: any request whose
//     redirect_to is the app's custom-scheme callback is redirected into the
//     plugin's connect endpoint, carrying it as mobile_redirect — the plugin
//     then drives the OIDC flow and hands the session back to the app via the
//     deep link. These routes are deliberately NOT gated by User-Agent
//     matching: the app hands the mobile_login URL to an OS auth session /
//     Custom Tab / external browser, so the request arrives with the
//     browser's UA; the native callback scheme is the reliable app marker.
//     The login/signup routes are core's web flows and ARE gated by the
//     MOBILE_UA_MATCH match: a matching client is forwarded to the plain
//     connect endpoint (plugin web session), carrying redirect_to only when
//     it is a native callback scheme. Requests that carry core's own SSO
//     query parameters (desktop_token, login_hint, t, id — a real "Log in
//     with SSO" button click or an invited signup) are proxied to Mattermost
//     instead: the bridge does not implement invite flows, and core gives
//     such clicks its own honest response rather than a bridge redirect that
//     could hang a desktop app.
//     Non-matching clients on the web routes are proxied through untouched.
//
//  3. GET /plugins/mattermost-oidc/oauth2/connect (desktop_challenge only)
//
//  4. GET /oauth/start
//     Same-origin IdP workaround for the desktop app (#52): an authorize URL
//     sharing the Mattermost origin would be opened in-app by Electron, not in
//     the system browser. Only such a same-origin authorize URL is rewritten to
//     a relative /oauth/start?token=… URL (an Electron-external path) carrying an
//     HMAC-signed, short-lived token for the original URL, which is 302'd on the
//     next hop. Cross-origin authorize URLs pass through untouched, so those
//     desktop logins keep their direct flow. Both routes only see traffic if the
//     operator routes them to the shim.
//
// IMPORTANT: this deliberately spoofs the EnableSignUpWithOpenId flag that the
// Enterprise license normally gates. That is a licensing decision the operator
// owns; this tool does not modify Mattermost itself.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// clientConfigPath is the Mattermost client-config route this shim proxies.
	clientConfigPath = "/api/v4/config/client"

	// desktopStartPath must stay under Electron's nonTeamUrlPaths allowlist
	// ("oauth", …), since that is what makes the desktop app open the URL in the system browser (see issue #52).
	desktopStartPath   = "/oauth/start"
	desktopRedirectTTL = 10 * time.Minute // mirrors the plugin's state expiry
)

type config struct {
	listen            string
	upstream          string
	pluginConnectPath string
	pluginConfigPath  string
	mobileUAMatch     string
	openIDButtonText  string
	openIDButtonColor string
	desktopSigningKey []byte
	debug             bool
}

// pluginPublicConfig mirrors the plugin's GET /api/v1/config response.
type pluginPublicConfig struct {
	Enable      bool   `json:"enable"`
	ButtonText  string `json:"button_text"`
	ButtonColor string `json:"button_color"`
}

// buttonCache caches the plugin's public config (enable flag + button text/color) so it is not refetched on every config request.
type buttonCache struct {
	mu        sync.Mutex
	ttl       time.Duration
	fetchedAt time.Time
	val       pluginPublicConfig
	ok        bool
}

// desktopTokenPayload is the signed payload carried in /oauth/start?token=…
type desktopTokenPayload struct {
	Target    string `json:"u"`
	ExpiresAt int64  `json:"exp"`
}

// requestPathKey carries the public (inbound) route path from Rewrite to ModifyResponse.
// SetURL may prepend UPSTREAM's path prefix to the outbound URL, so response handlers must not compare against resp.Request.URL.Path.
type requestPathKey struct{}

// clientOriginKey carries the client-facing origin of the inbound request from Rewrite to ModifyResponse (SetURL overwrites Host on the outbound request).
type clientOriginKey struct{}

func loadConfig() config {
	var signingKey []byte
	if k := os.Getenv("DESKTOP_SIGNING_KEY"); k != "" {
		signingKey = []byte(k)
	}

	return config{
		listen:            envOr("LISTEN", ":8066"),
		upstream:          strings.TrimRight(envOr("UPSTREAM", "http://127.0.0.1:8065"), "/"),
		pluginConnectPath: envOr("PLUGIN_CONNECT_PATH", "/plugins/mattermost-oidc/oauth2/connect"),
		pluginConfigPath:  envOr("PLUGIN_CONFIG_PATH", "/plugins/mattermost-oidc/api/v1/config"),
		mobileUAMatch:     envOr("MOBILE_UA_MATCH", "Mattermost Mobile/"),
		// Button text/color default to empty: when empty they are pulled from the
		// plugin's public config. Set the env vars only to force a fixed value.
		openIDButtonText:  os.Getenv("OPENID_BUTTON_TEXT"),
		openIDButtonColor: os.Getenv("OPENID_BUTTON_COLOR"),
		desktopSigningKey: signingKey,
		debug:             os.Getenv("DEBUG") != "",
	}
}

func (c *buttonCache) get(cfg config, client *http.Client) (pluginPublicConfig, bool) {
	// Fast path: return a fresh cached value without doing any I/O under the lock.
	c.mu.Lock()
	if c.ok && time.Since(c.fetchedAt) < c.ttl {
		val := c.val
		c.mu.Unlock()
		return val, true
	}
	c.mu.Unlock()

	// Refresh OUTSIDE the lock so a slow/hung upstream never blocks other config
	// requests (the shim proxies /api/v4/config/client for all clients). Concurrent
	// callers during an expiry window may each refresh once — harmless and cheap.
	pc, err := fetchPluginConfig(cfg, client)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		if cfg.debug {
			log.Printf("plugin config fetch failed: %v", err)
		}
		return c.val, c.ok // fall back to last good value, if any
	}
	c.val, c.ok, c.fetchedAt = pc, true, time.Now()
	return pc, true
}

func fetchPluginConfig(cfg config, client *http.Client) (pluginPublicConfig, error) {
	var pc pluginPublicConfig
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.upstream+cfg.pluginConfigPath, nil)
	if err != nil {
		return pc, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return pc, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return pc, fmt.Errorf("plugin config status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return pc, err
	}
	if err := json.Unmarshal(body, &pc); err != nil {
		return pc, err
	}
	return pc, nil
}

// fetchSiteURL asks Mattermost for its public client config and returns SiteURL.
// It is the authoritative public origin the webapp uses, so the shim can tell a same-origin IdP authorize URL from a cross-origin one.
// Best effort: when the lookup fails, the caller falls back to "always-shunt" behavior.
func fetchSiteURL(cfg config, client *http.Client) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.upstream+clientConfigPath, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("client config status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return "", err
	}
	siteURL, _ := m["SiteURL"].(string)
	if siteURL == "" {
		return "", fmt.Errorf("client config has no SiteURL")
	}
	return siteURL, nil
}

// signDesktopToken encodes target and an expiry timestamp into an HMAC-signed token ("" for non-http(s) targets).
func signDesktopToken(key []byte, target string, expiresAt time.Time) string {
	if len(key) == 0 || !isValidHTTPTarget(target) {
		return ""
	}
	payload, err := json.Marshal(desktopTokenPayload{
		Target:    target,
		ExpiresAt: expiresAt.UnixMilli(),
	})
	if err != nil {
		return ""
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	sig := base64.RawURLEncoding.EncodeToString(hmacSHA256(key, encoded))
	return encoded + "." + sig
}

// verifyDesktopToken validates the token's HMAC signature, expiry, and target URL scheme.
func verifyDesktopToken(key []byte, token string, now time.Time) (string, bool) {
	if len(key) == 0 || token == "" {
		return "", false
	}
	encoded, sigStr, ok := strings.Cut(token, ".")
	if !ok || encoded == "" || sigStr == "" {
		return "", false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil || len(sig) != sha256.Size {
		return "", false
	}
	if !hmac.Equal(sig, hmacSHA256(key, encoded)) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", false
	}
	var p desktopTokenPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", false
	}
	if now.After(time.UnixMilli(p.ExpiresAt)) || !isValidHTTPTarget(p.Target) {
		return "", false
	}
	return p.Target, true
}

// newHandler builds the shim's HTTP handler: a reverse proxy for the client-config
// and plugin-connect routes (rewriting selected responses via ModifyResponse),
// the mobile_login redirect, and the desktop /oauth/start shunt. Only these
// routes should reach the shim; the ingress sends everything else straight to
// Mattermost.
func newHandler(cfg config, client *http.Client, cache *buttonCache) http.Handler {
	target, err := url.Parse(cfg.upstream)
	if err != nil {
		log.Fatalf("invalid UPSTREAM %q: %v", cfg.upstream, err)
	}

	// generate random signing key if none is given via config
	if len(cfg.desktopSigningKey) == 0 {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			log.Fatalf("failed to generate desktop signing key: %v", err)
		}
		cfg.desktopSigningKey = key
	}

	// Reverse proxy for /api/v4/config/client and the plugin connect endpoint.
	// Using httputil.ReverseProxy gives us correct hop-by-hop header handling
	// and streaming for free; we only intervene in Rewrite (routing + forwarding headers) and ModifyResponse (native app, desktop connect).
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)  // route to upstream (also sets the Host header)
			pr.SetXForwarded() // add X-Forwarded-For/-Host/-Proto (Rewrite omits these)
			// Keep the public route path and client-facing origin, because SetURL overwrites Host and may prepend UPSTREAM's path prefix.
			ctx := context.WithValue(pr.Out.Context(), requestPathKey{}, pr.In.URL.Path)
			ctx = context.WithValue(ctx, clientOriginKey{}, getRequestOrigin(pr.In))
			pr.Out = pr.Out.WithContext(ctx)
			if matchesMobileUA(pr.Out.Header.Get("User-Agent"), cfg.mobileUAMatch) || isDesktopConnect(pr.In.URL.Path, pr.In.URL.Query(), cfg) {
				pr.Out.Header.Set("Accept-Encoding", "identity")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if err := rewriteDesktopConnect(cfg, client, resp); err != nil {
				return err
			}
			return rewriteClientConfig(cfg, client, cache, resp)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			log.Printf("upstream error: %v", err)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})
	mux.Handle(clientConfigPath, proxy)
	mux.Handle(cfg.pluginConnectPath, proxy)
	for _, path := range mobileSSORoutes {
		mux.HandleFunc(path, handleMobileSSORoute(cfg, proxy))
	}
	for _, path := range webSSORoutes {
		mux.HandleFunc(path, handleWebSSORoute(cfg, proxy))
	}
	mux.HandleFunc(desktopStartPath, func(w http.ResponseWriter, r *http.Request) {
		handleDesktopStart(cfg, w, r)
	})
	return mux
}

func main() {
	cfg := loadConfig()
	client := &http.Client{Timeout: 30 * time.Second}
	cache := &buttonCache{ttl: 60 * time.Second}

	log.Printf("mobile-bridge listening on %s, upstream=%s, ua-match=%q", cfg.listen, cfg.upstream, cfg.mobileUAMatch)
	if err := http.ListenAndServe(cfg.listen, newHandler(cfg, client, cache)); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

// rewriteClientConfig, for the native mobile app only, flips on the OpenID login
// button in the /api/v4/config/client JSON — but only when the plugin's public
// config reports OIDC is enabled, so the app never shows a button that dead-ends
// at "OIDC authentication is not enabled".
func rewriteClientConfig(cfg config, client *http.Client, cache *buttonCache, resp *http.Response) error {
	// The proxy also serves the connect route; don't touch its responses here.
	if getRequestPath(resp.Request) != clientConfigPath {
		return nil
	}
	resp.Header.Add("Vary", "User-Agent")
	ua := resp.Request.Header.Get("User-Agent")
	isMobile := matchesMobileUA(ua, cfg.mobileUAMatch)
	if cfg.debug {
		log.Printf("config/client ua=%q mobile=%v status=%d", ua, isMobile, resp.StatusCode)
	}
	if !isMobile || resp.StatusCode != http.StatusOK {
		return nil
	}

	// The plugin's public config is the single source of truth for whether the
	// mobile button should appear and what it looks like. If it is unreachable or
	// reports disabled, leave the config untouched — no button.
	pc, ok := cache.get(cfg, client)
	if !ok || !pc.Enable {
		if cfg.debug {
			log.Printf("config/client: plugin unreachable or disabled (ok=%v enable=%v), not advertising OpenID", ok, pc.Enable)
		}
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()

	// Deserialize into map[string]any rather than map[string]string: Mattermost's
	// client config is flat string values today, but decoding into `any` means a
	// future nested field won't fail the whole unmarshal and silently drop the
	// button injection.
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		// Not a JSON object we understand — pass the original body through untouched.
		if cfg.debug {
			log.Printf("config/client: body was not a JSON object, passing through")
		}
		resetBody(resp, body)
		return nil
	}

	m["EnableSignUpWithOpenId"] = "true"

	// Button text/color: explicit env vars win; otherwise pull them from the
	// plugin's own public config so the mobile button matches web.
	text, color := cfg.openIDButtonText, cfg.openIDButtonColor
	if text == "" {
		text = pc.ButtonText
	}
	if color == "" {
		color = pc.ButtonColor
	}
	if text != "" {
		m["OpenIdButtonText"] = text
	}
	if color != "" {
		m["OpenIdButtonColor"] = color
	}

	nb, err := json.Marshal(m)
	if err != nil {
		resetBody(resp, body)
		return nil
	}
	resetBody(resp, nb)
	return nil
}

// resetBody replaces a response body with the given bytes and fixes up the
// framing headers. The body is always identity-encoded here (forced for mobile
// in the Director), so any stale Content-Encoding is dropped.
func resetBody(resp *http.Response, body []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-Encoding")
}

// getRequestPath returns the public path of a proxied request.
func getRequestPath(r *http.Request) string {
	if r == nil {
		return ""
	}
	if p, ok := r.Context().Value(requestPathKey{}).(string); ok {
		return p
	}
	return r.URL.Path
}

// getClientOrigin returns the client-facing origin captured from the inbound request.
func getClientOrigin(r *http.Request) string {
	if r == nil {
		return ""
	}
	if o, ok := r.Context().Value(clientOriginKey{}).(string); ok {
		return o
	}
	return ""
}

// isDesktopConnect reports whether path and query belong to the plugin connect call made by the webapp's desktop flow (identified by its desktop_challenge parameter).
func isDesktopConnect(path string, query url.Values, cfg config) bool {
	return cfg.pluginConnectPath != "" && path == cfg.pluginConnectPath && query.Get("desktop_challenge") != ""
}

// rewriteDesktopConnect implements the shunt for the desktop connect response:
// when the plugin's JSON carries an absolute http(s) authorize_url **on the Mattermost origin**,
// sign it into a short-lived token and hand back the relative /oauth/start URL plus an authorize_url_external flag
// (the webapp's contract field for "this same-origin URL is a system-browser hop, not the broken in-app case").
// A cross-origin authorize URL is left untouched so those desktop logins keep working directly.
// Every other response — non-200, non-JSON, missing/relative authorize_url, or a request without desktop_challenge — passes through untouched.
func rewriteDesktopConnect(cfg config, client *http.Client, resp *http.Response) error {
	if !isDesktopConnect(getRequestPath(resp.Request), resp.Request.URL.Query(), cfg) || resp.StatusCode != http.StatusOK {
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()

	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		if cfg.debug {
			log.Printf("desktop connect: body was not a JSON object, passing through")
		}
		resetBody(resp, body)
		return nil
	}

	authorizeURL, _ := m["authorize_url"].(string)

	// Only shunt same-origin IdP authorize URLs. Prefer the inbound request's client-facing origin (e.g. X-Forwarded-Proto + X-Forwarded-Host / Host)
	// so TLS-terminating proxies or mismatched SiteURLs still match what the Desktop app sees. Fall back to Mattermost's public SiteURL (or always-shunt if unavailable).
	clientOrigin := getClientOrigin(resp.Request)
	if clientOrigin != "" && isSameOrigin(authorizeURL, clientOrigin) {
		if cfg.debug {
			log.Printf("desktop connect: authorize_url %q matches client origin %q, shunting", authorizeURL, clientOrigin)
		}
	} else {
		siteURL, siteErr := fetchSiteURL(cfg, client)
		if siteErr == nil && !isSameOrigin(authorizeURL, siteURL) {
			if cfg.debug {
				log.Printf("desktop connect: authorize_url %q is not on Mattermost origin %q (or client origin %q), passing through", authorizeURL, siteURL, clientOrigin)
			}
			resetBody(resp, body)
			return nil
		}
		if siteErr != nil && cfg.debug {
			log.Printf("desktop connect: client-config SiteURL unavailable (%v), shunting", siteErr)
		}
	}

	token := signDesktopToken(cfg.desktopSigningKey, authorizeURL, time.Now().Add(desktopRedirectTTL)) // "" unless absolute http(s)
	if token == "" {
		if cfg.debug {
			log.Printf("desktop connect: authorize_url rejected (invalid URL), passing through")
		}
		resetBody(resp, body)
		return nil
	}
	if cfg.debug {
		log.Printf("desktop connect: authorize_url shunted to %s?token=…", desktopStartPath)
	}

	// TODO(#52): desktopStartPath is root-relative, so for Mattermost served under a SiteURL subpath, include that prefix here
	// (or resolve against the login page in the webapp) so the /oauth/start route is reachable
	m["authorize_url"] = desktopStartPath + "?token=" + token
	m["authorize_url_external"] = true

	nb, err := json.Marshal(m)
	if err != nil {
		resetBody(resp, body)
		return nil
	}
	resetBody(resp, nb)
	return nil
}

// handleDesktopStart unrolls /oauth/start?token=… back to the real authorize URL.
func handleDesktopStart(cfg config, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	target, ok := verifyDesktopToken(cfg.desktopSigningKey, r.URL.Query().Get("token"), time.Now())
	if !ok {
		if cfg.debug {
			log.Printf("desktop start: invalid or expired token")
		}
		http.Error(w, "unknown or expired desktop login", http.StatusGone)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

// mobileSSORoutes and webSSORoutes are the legacy core SSO endpoints this
// shim bridges into the plugin, split by flow. Core registers
// /oauth/{service}/{login,signup,mobile_login} per provider (login = web
// flow, signup = invited signup flow, mobile_login = the native app's
// hardcoded flow); all of them are licence-gated on a Team Edition server.
// The GitLab provider path doubles as the "OAuth 2.0" SSO route for several
// third-party clients (e.g. MattCha).
var mobileSSORoutes = []string{
	"/oauth/openid/mobile_login",
	"/oauth/gitlab/mobile_login",
}

var webSSORoutes = []string{
	"/oauth/openid/login",
	"/oauth/openid/signup",
	"/oauth/gitlab/login",
	"/oauth/gitlab/signup",
}

// upstreamSSOParams are query parameters a real core "Log in with SSO" click or
// an invited signup carries (desktop_token = official desktop app flow,
// login_hint = pre-filled account, t = signup invite token, id = provider
// account id). A request with any of them is proxied to Mattermost untouched —
// even from a matching client — so it receives the server's honest response
// instead of a bridge redirect that could hang a desktop app.
//
// TODO: `t` and `id` are generic names, so a harmless cache-buster or
// tracking param on a login route also trips passthrough and turns a login
// the bridge could have served into core's 501. Scoping `t`/`id` to the
// signup routes (where invites actually carry them) and `desktop_token`/
// `login_hint` to the login routes would avoid such false positives.
var upstreamSSOParams = []string{"desktop_token", "login_hint", "t", "id"}

// isAllowedMobileScheme mirrors the plugin's own oauth2.isAllowedMobileScheme:
// only the native apps' exact callback URLs (optionally with a query appended)
// can complete a deep-link login.
func isAllowedMobileScheme(redirect string) bool {
	for _, s := range []string{"mmauth://callback", "mmauthbeta://callback"} {
		if redirect == s || strings.HasPrefix(redirect, s+"?") {
			return true
		}
	}
	return false
}

// hasCoreSSOParams reports whether the request query carries core's own SSO
// parameters (desktop_token & co — a real "Log in with SSO" click or an
// invite follow). Such a request must reach core, not a bridge redirect that
// could hang a desktop app at "Redirecting to browser ...".
func hasCoreSSOParams(r *http.Request) bool {
	return hasAnyParam(r.URL.Query(), upstreamSSOParams)
}

// requiresWebPassthrough reports whether a login/signup request must be
// forwarded to Mattermost untouched: a non-matching client (its legacy SSO
// route gets core's honest answer) or any client whose URL carries core's own
// SSO parameters (see hasCoreSSOParams).
func requiresWebPassthrough(cfg config, r *http.Request) bool {
	return !matchesMobileUA(r.Header.Get("User-Agent"), cfg.mobileUAMatch) || hasCoreSSOParams(r)
}

// bridgeConnectTarget builds the plugin connect URL to redirect into,
// appending mobile_redirect=<redirect> when redirect is non-empty.
func bridgeConnectTarget(cfg config, redirect string) string {
	if redirect == "" {
		return cfg.pluginConnectPath
	}
	return cfg.pluginConnectPath + "?mobile_redirect=" + url.QueryEscape(redirect)
}

// handleMobileSSORoute turns a legacy core mobile_login request into a
// redirect to the plugin connect endpoint, carrying the app's custom-scheme
// callback (redirect_to) as mobile_redirect. The callback is required: without
// one the completed login could not be handed back to the client (there is no
// deep link, and the cookie session would sit in the browser the client does
// not own), so the request is rejected with a 400 instead of hanging the app
// forever. Foreign callback schemes are rejected for the same reason.
// Everything else passes through to Mattermost via the given proxy.
//
// Note that User-Agent matching does NOT apply to these routes, unlike the
// config and login/signup routes: the app does not issue the mobile_login
// request itself but hands the URL to an OS auth session / Custom Tab /
// external browser (openAuthSessionAsync in the mobile app), so the request
// arrives with the *browser's* User-Agent (e.g. "Mozilla/5.0 … Firefox/…").
// The native callback scheme in redirect_to is the only reliable marker of
// the app flow — a browser never sends app schemes to core's login routes —
// and it is exactly what the plugin re-validates on the connect endpoint.
func handleMobileSSORoute(cfg config, proxy http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if hasCoreSSOParams(r) {
			proxy.ServeHTTP(w, r)
			return
		}
		redirectTo := r.URL.Query().Get("redirect_to")
		if redirectTo == "" {
			if cfg.debug {
				log.Printf("%s: missing redirect_to, rejecting", r.URL.Path)
			}
			http.Error(w,
				"redirect_to is required: this endpoint serves native app logins, whose callback (e.g. mmauth://callback) receives the login result",
				http.StatusBadRequest)
			return
		}
		if !isAllowedMobileScheme(redirectTo) {
			// The plugin only accepts the native apps' callback schemes; with a
			// custom scheme it would silently fall back to a cookie session the
			// third-party app can never read. Fail honestly instead.
			if cfg.debug {
				log.Printf("%s: unsupported callback scheme %q, rejecting", r.URL.Path, redirectTo)
			}
			http.Error(w, fmt.Sprintf(
				"this server's SSO setup supports the native Mattermost app callback schemes (%s) only; your client's callback %q cannot complete login here",
				strings.Join([]string{"mmauth://callback", "mmauthbeta://callback"}, ", "), redirectTo,
			), http.StatusBadRequest)
			return
		}
		if cfg.debug {
			log.Printf("%s: redirect_to=%q", r.URL.Path, redirectTo)
		}
		http.Redirect(w, r, bridgeConnectTarget(cfg, redirectTo), http.StatusFound)
	}
}

// handleWebSSORoute turns a legacy core login/signup request from a matching
// client into a redirect to the plugin connect endpoint. These are core's web
// flows: a redirect_to here is core's in-site landing page (relative path or
// http(s) URL), not an app callback, so it is NOT forwarded and the client
// goes through the plugin's normal web flow (it is logged in in the same
// browser and returns to the site). Only a native callback scheme — which some
// third-party app-style clients pass on the login route — is carried as
// mobile_redirect, so those keep their deep-link flow. Any other scheme
// (e.g. a foreign app callback such as myapp://done) cannot complete a web
// login, so — like on the mobile_login routes — the request is rejected with
// an honest 400 instead of silently falling back to a cookie session the
// client can never read. Everything else passes through to Mattermost.
func handleWebSSORoute(cfg config, proxy http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if requiresWebPassthrough(cfg, r) {
			proxy.ServeHTTP(w, r)
			return
		}
		redirectTo := r.URL.Query().Get("redirect_to")
		mobileRedirect := ""
		if redirectTo != "" && isAllowedMobileScheme(redirectTo) {
			mobileRedirect = redirectTo
		} else if redirectTo != "" && !isWebRedirectTarget(redirectTo) {
			if cfg.debug {
				log.Printf("%s: unsupported callback scheme %q, rejecting", r.URL.Path, redirectTo)
			}
			http.Error(w, fmt.Sprintf(
				"redirect_to %q cannot complete login here: it is neither an in-site http(s) landing page nor one of this server's supported app callback schemes (%s)",
				redirectTo, strings.Join([]string{"mmauth://callback", "mmauthbeta://callback"}, ", "),
			), http.StatusBadRequest)
			return
		}
		if cfg.debug {
			log.Printf("%s: redirect_to=%q -> mobile_redirect=%v", r.URL.Path, redirectTo, mobileRedirect != "")
		}
		http.Redirect(w, r, bridgeConnectTarget(cfg, mobileRedirect), http.StatusFound)
	}
}

// isWebRedirectTarget reports whether redirect_to plausibly names an in-site
// web landing page: a relative path or an absolute http(s) URL — the only
// shapes core's web flows receive from a browser. Any other (non-empty) scheme
// is an app callback that a web login can never complete.
func isWebRedirectTarget(redirect string) bool {
	u, err := url.Parse(redirect)
	if err != nil {
		return false
	}
	return u.Scheme == "" || u.Scheme == "http" || u.Scheme == "https"
}
