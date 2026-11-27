// Command mobile-bridge is a tiny front-of-Mattermost shim that makes native
// apps and third-party Mattermost-API clients perform OIDC login via the
// mattermost-oidc plugin — even where the built-in SSO providers are
// licence-gated (e.g. Mattermost Team Edition).
//
// It intercepts a small, fixed set of routes; everything else must be routed
// straight to Mattermost by your ingress (nginx / Traefik / Caddy). See README.md.
//
//  1. GET /api/v4/config/client
//     For requests coming from a matching client (User-Agent contains any
//     MOBILE_UA_MATCH substring — the native app by default) — and only when
//     the plugin reports OIDC is enabled — it rewrites the JSON config to
//     advertise the built-in OpenID provider so the client renders its native
//     "Open ID" login button. All other clients (web, desktop) get the
//     upstream response untouched, so they keep using the plugin's own login
//     button.
//
//  2. GET /oauth/{openid,gitlab}/{login,signup,mobile_login}
//     Native apps and third-party clients hardcode these legacy core SSO
//     endpoints, which on a Team Edition server return a permanent 501. A
//     matching client is redirected into the plugin's connect endpoint,
//     carrying the app's custom-scheme callback (redirect_to) as
//     mobile_redirect; the plugin then drives the OIDC flow and hands the
//     session back to the app via the deep link (or sets a cookie session when
//     no redirect_to is present — the system-browser desktop flow). Requests
//     that carry core's own SSO query parameters (desktop_token, login_hint,
//     t, id — a real "Log in with SSO" button click or an invited signup) are
//     proxied to Mattermost instead, so they get the server's honest response
//     rather than a bridge redirect that could hang a desktop app.
//     Non-matching clients are always proxied through untouched.
//
// IMPORTANT: this deliberately spoofs the EnableSignUpWithOpenId flag that the
// Enterprise license normally gates. That is a licensing decision the operator
// owns; this tool does not modify Mattermost itself. Do not use this shim in
// front of a licensed server that already supports native SSO — a matching
// User-Agent there would break the real flow (see README.md).
package main

import (
	"bytes"
	"context"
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

type config struct {
	listen            string
	upstream          string
	pluginConnectPath string
	pluginConfigPath  string
	mobileUAMatch     string
	openIDButtonText  string
	openIDButtonColor string
	debug             bool
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func loadConfig() config {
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
		debug:             os.Getenv("DEBUG") != "",
	}
}

// pluginPublicConfig mirrors the plugin's GET /api/v1/config response.
type pluginPublicConfig struct {
	Enable      bool   `json:"enable"`
	ButtonText  string `json:"button_text"`
	ButtonColor string `json:"button_color"`
}

// buttonCache caches the plugin's public config (enable flag + button text/color)
// so it is not refetched on every config request. Concurrency-safe; refreshes
// after ttl, and keeps the last good value if a refresh fails.
type buttonCache struct {
	mu        sync.Mutex
	ttl       time.Duration
	fetchedAt time.Time
	val       pluginPublicConfig
	ok        bool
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
	// Short, dedicated timeout: this is a best-effort enrichment, never let it
	// stall a config response (the shared client timeout is much longer).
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

// matchesMobileUA reports whether the User-Agent identifies the native app.
func matchesMobileUA(ua, match string) bool {
	if match == "" {
		return false
	}
	// comma-separated substrings: any hit marks a native/mobile client
	for m := range strings.SplitSeq(match, ",") {
		if m != "" && strings.Contains(ua, m) {
			return true
		}
	}
	return false
}

// newHandler builds the shim's HTTP handler: a reverse proxy for the client-config
// route (rewriting the body for mobile via ModifyResponse), the mobile_login
// redirect, and a health check. Only these routes should reach the shim; the
// ingress sends everything else straight to Mattermost.
func newHandler(cfg config, client *http.Client, cache *buttonCache) http.Handler {
	target, err := url.Parse(cfg.upstream)
	if err != nil {
		log.Fatalf("invalid UPSTREAM %q: %v", cfg.upstream, err)
	}

	// Reverse proxy for /api/v4/config/client. Using httputil.ReverseProxy gives us
	// correct hop-by-hop header handling and streaming for free; we only intervene
	// in Rewrite (routing + forwarding headers) and ModifyResponse (native app).
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)  // route to upstream (also sets the Host header)
			pr.SetXForwarded() // add X-Forwarded-For/-Host/-Proto (Rewrite omits these)
			// Only the mobile response is buffered and rewritten, so force an
			// uncompressed body for it. Web/desktop stream through with whatever
			// encoding upstream negotiated.
			if matchesMobileUA(pr.Out.Header.Get("User-Agent"), cfg.mobileUAMatch) {
				pr.Out.Header.Set("Accept-Encoding", "identity")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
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
	mux.Handle("/api/v4/config/client", proxy)
	// Native apps and third-party clients hardcode the legacy core SSO
	// endpoints (all licence-gated on Team Edition — permanently 501); divert
	// matching clients into the plugin's connect endpoint. redirect_to is
	// optional: without a scheme callback the plugin falls back to the normal
	// cookie session (covers system-browser desktop flows). See
	// handleBridgeRoute for the pass-through rules.
	for _, path := range bridgedRoutes {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			handleBridgeRoute(cfg, proxy, w, r)
		})
	}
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

// bridgedRoutes are the legacy core SSO endpoints this shim bridges into the
// plugin. Core registers /oauth/{service}/{login,signup,mobile_login} per
// provider (login = web/desktop flow, signup = invited signup,
// mobile_login = the native app's hardcoded flow); all of them are
// licence-gated on a Team Edition server. The GitLab provider path doubles as
// the "OAuth 2.0" SSO route for several third-party clients (e.g. MattCha).
var bridgedRoutes = []string{
	"/oauth/openid/login",
	"/oauth/openid/signup",
	"/oauth/openid/mobile_login",
	"/oauth/gitlab/login",
	"/oauth/gitlab/signup",
	"/oauth/gitlab/mobile_login",
}

// upstreamSSOParams are query parameters a real core "Log in with SSO" click or
// an invited signup carries (desktop_token = official desktop app flow,
// login_hint = pre-filled account, t = signup invite token, id = provider
// account id). A request with any of them is proxied to Mattermost untouched —
// even from a matching client — so it receives the server's honest response
// instead of a bridge redirect that could hang a desktop app forever.
var upstreamSSOParams = []string{"desktop_token", "login_hint", "t", "id"}

// hasAnyParam reports whether the query carries any of the given parameters
// with a non-empty value.
func hasAnyParam(q url.Values, names []string) bool {
	for _, n := range names {
		if q.Get(n) != "" {
			return true
		}
	}
	return false
}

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

// handleBridgeRoute turns a legacy core SSO request from a matching client
// into a redirect to the plugin connect endpoint, preserving the app's
// custom-scheme callback as mobile_redirect. Everything else passes through to
// Mattermost via the given proxy: non-matching clients, and requests carrying
// core's own SSO parameters (desktop_token & co — a real "Log in with SSO"
// click must get the server's honest answer, not a bridge redirect that hangs
// a desktop app at "Redirecting to browser ...").
func handleBridgeRoute(cfg config, proxy http.Handler, w http.ResponseWriter, r *http.Request) {
	if matchesMobileUA(r.Header.Get("User-Agent"), cfg.mobileUAMatch) && !hasAnyParam(r.URL.Query(), upstreamSSOParams) {
		redirectTo := r.URL.Query().Get("redirect_to")
		if redirectTo != "" && !isAllowedMobileScheme(redirectTo) {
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
		// without redirect_to the plugin falls back to the normal cookie session
		loc := cfg.pluginConnectPath
		if redirectTo != "" {
			loc += "?mobile_redirect=" + url.QueryEscape(redirectTo)
		}
		if cfg.debug {
			log.Printf("%s: redirect_to=%q -> %s", r.URL.Path, redirectTo, loc)
		}
		http.Redirect(w, r, loc, http.StatusFound)
		return
	}
	proxy.ServeHTTP(w, r)
}
