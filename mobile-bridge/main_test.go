package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	mobileUA = "Mattermost Mobile/2.42.0+1 (iOS; 17; iPhone)"
	webUA    = "Mozilla/5.0 Mattermost/5.7 Electron"
	cfgPath  = "/plugins/mattermost-oidc/api/v1/config"
)

func TestMatchesMobileUA(t *testing.T) {
	cases := []struct {
		ua, match string
		want      bool
	}{
		{mobileUA, "Mattermost Mobile/", true},
		{webUA, "Mattermost Mobile/", false},
		{mobileUA, "", false}, // empty match never matches
		{"", "Mattermost Mobile/", false},
		{"MattCha/1.4 iOS", "Mattermost Mobile/,MattCha", true},
		{mobileUA, "Mattermost Mobile/,MattCha", true},
		{webUA, "Mattermost Mobile/,MattCha", false},
		{"Mozilla/5.0", "MattCha,Mattermost Mobile/", false}, // non-anchored substring must match anywhere in the list
		{"MattCha/1.4", "MattCha, Mattermost Mobile/", true}, // whitespace around a comma is ignored
		{mobileUA, "Mattermost Mobile/ , Mattermost-Oxide/", true},
		{"Mattermost-Oxide/0.1.0 (android)", "Mattermost Mobile/ , Mattermost-Oxide/", true},
		{webUA, "MattCha/ , Mattermost Mobile/", false},
	}
	for _, c := range cases {
		if got := matchesMobileUA(c.ua, c.match); got != c.want {
			t.Errorf("matchesMobileUA(%q, %q) = %v, want %v", c.ua, c.match, got, c.want)
		}
	}
}

func TestHandleMobileSSORoute(t *testing.T) {
	cfg := config{
		pluginConnectPath: "/plugins/mattermost-oidc/oauth2/connect",
		mobileUAMatch:     "Mattermost Mobile/",
	}
	proxy := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotImplemented)
	})
	handler := handleMobileSSORoute(cfg, proxy)

	t.Run("redirects with mobile_redirect", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/mobile_login?redirect_to=mmauth%3A%2F%2Fcallback", nil)
		req.Header.Set("User-Agent", mobileUA)
		rec := httptest.NewRecorder()
		handler(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
		loc := rec.Header().Get("Location")
		want := "/plugins/mattermost-oidc/oauth2/connect?mobile_redirect=mmauth%3A%2F%2Fcallback"
		if loc != want {
			t.Errorf("Location = %q, want %q", loc, want)
		}
	})

	t.Run("gitlab mobile_login redirects the same way", func(t *testing.T) {
		thirdParty := handleMobileSSORoute(config{
			pluginConnectPath: cfg.pluginConnectPath,
			mobileUAMatch:     "Mattermost Mobile/,MattCha",
		}, proxy)
		req := httptest.NewRequest(http.MethodGet, "/oauth/gitlab/mobile_login?redirect_to=mmauth%3A%2F%2Fcallback", nil)
		req.Header.Set("User-Agent", "MattCha/1.4 iOS")
		rec := httptest.NewRecorder()
		thirdParty(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
		if loc := rec.Header().Get("Location"); loc != cfg.pluginConnectPath+"?mobile_redirect=mmauth%3A%2F%2Fcallback" {
			t.Errorf("Location = %q, want the connect URL", loc)
		}
	})

	t.Run("bridges regardless of User-Agent (browser-issued request)", func(t *testing.T) {
		// The app hands the mobile_login URL to an OS auth session / Custom
		// Tab / external browser, so the request arrives with the browser's
		// UA (e.g. Firefox on Android). The native callback in redirect_to
		// marks the app flow — the UA must not gate it.
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/mobile_login?redirect_to=mmauth%3A%2F%2Fcallback", nil)
		req.Header.Set("User-Agent", webUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
		if loc := rec.Header().Get("Location"); loc != cfg.pluginConnectPath+"?mobile_redirect=mmauth%3A%2F%2Fcallback" {
			t.Errorf("Location = %q, want the connect URL", loc)
		}
	})

	t.Run("missing redirect_to is rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/mobile_login", nil)
		req.Header.Set("User-Agent", mobileUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
		if body := rec.Body.String(); !strings.Contains(body, "redirect_to is required") {
			t.Errorf("body = %q, want it to name the missing redirect_to", body)
		}
	})

	t.Run("non-matching UA without a native callback is still rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/mobile_login", nil)
		req.Header.Set("User-Agent", webUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
	})

	t.Run("core SSO params pass through even for matching clients", func(t *testing.T) {
		for _, q := range []string{"desktop_token=x", "login_hint=user@example.com", "t=invitetoken", "id=7"} {
			req := httptest.NewRequest(http.MethodGet, "/oauth/openid/mobile_login?"+q, nil)
			req.Header.Set("User-Agent", mobileUA)
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != http.StatusNotImplemented {
				t.Errorf("%s: status = %d, want %d (upstream passthrough)", q, rec.Code, http.StatusNotImplemented)
			}
		}
	})

	t.Run("unsupported callback scheme fails honestly", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/mobile_login?redirect_to=myapp%3A%2F%2Fdone", nil)
		req.Header.Set("User-Agent", mobileUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
		if body := rec.Body.String(); !strings.Contains(body, "myapp://done") {
			t.Errorf("body = %q, want it to name the rejected callback", body)
		}
	})

	t.Run("native scheme with query is accepted", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/mobile_login?redirect_to=mmauth%3A%2F%2Fcallback%3Fextra%3D1", nil)
		req.Header.Set("User-Agent", mobileUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
	})
}

func TestHandleWebSSORoute(t *testing.T) {
	cfg := config{
		pluginConnectPath: "/plugins/mattermost-oidc/oauth2/connect",
		mobileUAMatch:     "Mattermost Mobile/",
	}
	proxy := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotImplemented)
	})
	handler := handleWebSSORoute(cfg, proxy)

	t.Run("web redirect_to is not forwarded as a callback", func(t *testing.T) {
		// core's own web flow: redirect_to is an in-site landing page, so the
		// bridge must forward to the plain connect endpoint, without
		// mobile_redirect — and must not reject the request.
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/login?redirect_to=https%3A%2F%2Fchat.example.com%2Ffoobar", nil)
		req.Header.Set("User-Agent", mobileUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
		if loc := rec.Header().Get("Location"); loc != cfg.pluginConnectPath {
			t.Errorf("Location = %q, want the plain %q", loc, cfg.pluginConnectPath)
		}
	})

	t.Run("native callback scheme on login is honoured", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/gitlab/login?redirect_to=mmauth%3A%2F%2Fcallback", nil)
		req.Header.Set("User-Agent", mobileUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
		want := "/plugins/mattermost-oidc/oauth2/connect?mobile_redirect=mmauth%3A%2F%2Fcallback"
		if loc := rec.Header().Get("Location"); loc != want {
			t.Errorf("Location = %q, want %q", loc, want)
		}
	})

	t.Run("relative redirect_to is accepted as a web landing page", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/login?redirect_to=%2Ffoobar", nil)
		req.Header.Set("User-Agent", mobileUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
		if loc := rec.Header().Get("Location"); loc != cfg.pluginConnectPath {
			t.Errorf("Location = %q, want the plain %q", loc, cfg.pluginConnectPath)
		}
	})

	t.Run("foreign app callback scheme fails honestly", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/gitlab/login?redirect_to=myapp%3A%2F%2Fdone", nil)
		req.Header.Set("User-Agent", mobileUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
		if body := rec.Body.String(); !strings.Contains(body, "myapp://done") {
			t.Errorf("body = %q, want it to name the rejected callback", body)
		}
	})

	t.Run("non-matching client passes through", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/login", nil)
		req.Header.Set("User-Agent", webUA)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("status = %d, want %d (upstream passthrough)", rec.Code, http.StatusNotImplemented)
		}
	})
}

// newTestUpstream returns a server that answers both the client-config route and
// the plugin public-config route (both live behind the same upstream host).
func newTestUpstream(enable bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v4/config/client":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Version":"1","EnableSignUpWithOpenId":"false"}`)
		case cfgPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"enable":       enable,
				"button_text":  "SSO Login",
				"button_color": "#123456",
			})
		default:
			http.NotFound(w, r)
		}
	}))
}

// noRedirectClient returns a client that surfaces /oauth/start (302/410/405) as
// responses instead of following them.
func noRedirectClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// getClientConfig runs a request through the shim (with a plugin reporting the
// given enable state) and returns the decoded /api/v4/config/client JSON object.
func getClientConfig(t *testing.T, cfg config, ua string, enable bool) map[string]string {
	t.Helper()
	upstream := newTestUpstream(enable)
	defer upstream.Close()
	cfg.upstream = upstream.URL

	shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: 5 * time.Second}, &buttonCache{ttl: time.Minute}))
	defer shim.Close()

	req, _ := http.NewRequest(http.MethodGet, shim.URL+"/api/v4/config/client", nil)
	req.Header.Set("User-Agent", ua)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	var m map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return m
}

func baseConfig() config {
	return config{
		pluginConnectPath: "/plugins/mattermost-oidc/oauth2/connect",
		pluginConfigPath:  cfgPath,
		mobileUAMatch:     "Mattermost Mobile/",
	}
}

func TestRewriteClientConfig(t *testing.T) {
	t.Run("mobile + plugin enabled → button advertised", func(t *testing.T) {
		cfg := baseConfig()
		m := getClientConfig(t, cfg, mobileUA, true)
		if m["EnableSignUpWithOpenId"] != "true" {
			t.Errorf("EnableSignUpWithOpenId = %q, want true", m["EnableSignUpWithOpenId"])
		}
		if m["OpenIdButtonText"] != "SSO Login" {
			t.Errorf("OpenIdButtonText = %q, want %q", m["OpenIdButtonText"], "SSO Login")
		}
		if m["OpenIdButtonColor"] != "#123456" {
			t.Errorf("OpenIdButtonColor = %q, want %q", m["OpenIdButtonColor"], "#123456")
		}
	})

	t.Run("mobile + plugin disabled → untouched", func(t *testing.T) {
		cfg := baseConfig()
		m := getClientConfig(t, cfg, mobileUA, false)
		if m["EnableSignUpWithOpenId"] != "false" {
			t.Errorf("EnableSignUpWithOpenId = %q, want false (plugin disabled)", m["EnableSignUpWithOpenId"])
		}
		if _, ok := m["OpenIdButtonText"]; ok {
			t.Errorf("OpenIdButtonText should not be set when plugin disabled")
		}
	})

	t.Run("non-mobile → untouched even when enabled", func(t *testing.T) {
		cfg := baseConfig()
		m := getClientConfig(t, cfg, webUA, true)
		if m["EnableSignUpWithOpenId"] != "false" {
			t.Errorf("EnableSignUpWithOpenId = %q, want false (web client)", m["EnableSignUpWithOpenId"])
		}
	})

	t.Run("env vars override plugin button values", func(t *testing.T) {
		cfg := baseConfig()
		cfg.openIDButtonText = "Forced Text"
		cfg.openIDButtonColor = "#ABCDEF"
		m := getClientConfig(t, cfg, mobileUA, true)
		if m["OpenIdButtonText"] != "Forced Text" {
			t.Errorf("OpenIdButtonText = %q, want %q", m["OpenIdButtonText"], "Forced Text")
		}
		if m["OpenIdButtonColor"] != "#ABCDEF" {
			t.Errorf("OpenIdButtonColor = %q, want %q", m["OpenIdButtonColor"], "#ABCDEF")
		}
	})
}

func TestClientConfigVary(t *testing.T) {
	for _, tc := range []struct {
		name string
		ua   string
	}{
		{"rewritten (mobile)", mobileUA},
		{"untouched (web)", webUA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := newTestUpstream(true)
			defer upstream.Close()
			cfg := baseConfig()
			cfg.upstream = upstream.URL
			shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: 5 * time.Second}, &buttonCache{ttl: time.Minute}))
			defer shim.Close()

			req, _ := http.NewRequest(http.MethodGet, shim.URL+"/api/v4/config/client", nil)
			req.Header.Set("User-Agent", tc.ua)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			defer resp.Body.Close()
			if vary := resp.Header.Values("Vary"); !slices.Contains(vary, "User-Agent") {
				t.Errorf("Vary = %v, want it to include User-Agent", vary)
			}
		})
	}

	t.Run("connect response carries no Vary", func(t *testing.T) {
		upstream := newTestUpstream(true)
		defer upstream.Close()
		cfg := baseConfig()
		cfg.upstream = upstream.URL
		shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: 5 * time.Second}, &buttonCache{ttl: time.Minute}))
		defer shim.Close()

		resp, err := http.Get(shim.URL + cfg.pluginConnectPath)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer resp.Body.Close()
		if vary := resp.Header.Values("Vary"); slices.Contains(vary, "User-Agent") {
			t.Errorf("Vary = %v, want no User-Agent on the connect route", vary)
		}
	})
}

func TestHealthz(t *testing.T) {
	cfg := baseConfig()
	cfg.upstream = "http://127.0.0.1:0"
	shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: time.Second}, &buttonCache{ttl: time.Minute}))
	defer shim.Close()

	resp, err := http.Get(shim.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if strings.TrimSpace(string(body)) != "ok" {
		t.Errorf("healthz body = %q, want ok", body)
	}
}

// connectThroughShim runs a GET against the shim's connect route and returns
// the response status and its decoded JSON object (nil if the body is not JSON).
// siteURL is served from the client-config route; pass "" to simulate an
// upstream without one (the shim then keeps the legacy always-shunt behavior).
func connectThroughShim(t *testing.T, cfg config, upstreamBody string, upstreamStatus int, query, siteURL string) (int, map[string]any) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case clientConfigPath:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"SiteURL": siteURL})
			return
		case cfg.pluginConnectPath:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(upstreamStatus)
			_, _ = io.WriteString(w, upstreamBody)
			return
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	cfg.upstream = upstream.URL

	shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: 5 * time.Second}, &buttonCache{ttl: time.Minute}))
	defer shim.Close()

	resp, err := noRedirectClient().Get(shim.URL + cfg.pluginConnectPath + query)
	if err != nil {
		t.Fatalf("connect request failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read connect response: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(body, &m) // non-JSON bodies surface as a nil map
	return resp.StatusCode, m
}

func TestDesktopConnectRewrite(t *testing.T) {
	const mattermostOrigin = "https://mattermost.localhost"
	idp := mattermostOrigin + "/authorize?client_id=x&state=s"

	// newConnectUpstream serves the client-config SiteURL and the connect JSON.
	newConnectUpstream := func(t *testing.T, siteURL, authorizeURL string) *httptest.Server {
		t.Helper()
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case clientConfigPath:
				_ = json.NewEncoder(w).Encode(map[string]string{"SiteURL": siteURL})
			case "/plugins/mattermost-oidc/oauth2/connect":
				_, _ = io.WriteString(w, `{"authorize_url":"`+authorizeURL+`"}`)
			default:
				http.NotFound(w, r)
			}
		}))
	}

	t.Run("same-origin authorize_url shunted through /oauth/start", func(t *testing.T) {
		cfg := baseConfig()
		upstream := newConnectUpstream(t, mattermostOrigin, idp)
		defer upstream.Close()
		cfg.upstream = upstream.URL

		shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: 5 * time.Second}, &buttonCache{ttl: time.Minute}))
		defer shim.Close()

		resp, err := noRedirectClient().Get(shim.URL + cfg.pluginConnectPath + "?desktop_challenge=abc")
		if err != nil {
			t.Fatalf("connect request failed: %v", err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatalf("decode connect response: %v", err)
		}
		startURL, _ := m["authorize_url"].(string)
		if !strings.HasPrefix(startURL, desktopStartPath+"?token=") {
			t.Fatalf("authorize_url = %q, want %s?token=…", startURL, desktopStartPath)
		}
		if m["authorize_url_external"] != true {
			t.Errorf("authorize_url_external = %v, want true", m["authorize_url_external"])
		}

		// The next hop unrolls the token back to the original authorize URL.
		start, err := noRedirectClient().Get(shim.URL + startURL)
		if err != nil {
			t.Fatalf("start request failed: %v", err)
		}
		defer start.Body.Close()
		if start.StatusCode != http.StatusFound {
			t.Errorf("start status = %d, want %d", start.StatusCode, http.StatusFound)
		}
		if loc := start.Header.Get("Location"); loc != idp {
			t.Errorf("start Location = %q, want %q", loc, idp)
		}
		if start.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("start Cache-Control = %q, want no-store", start.Header.Get("Cache-Control"))
		}

		// Tampering with the signed token yields 410.
		tampered, err := noRedirectClient().Get(shim.URL + startURL + "x")
		if err != nil {
			t.Fatalf("tampered request failed: %v", err)
		}
		defer tampered.Body.Close()
		if tampered.StatusCode != http.StatusGone {
			t.Errorf("tampered status = %d, want %d", tampered.StatusCode, http.StatusGone)
		}
	})

	t.Run("cross-origin authorize_url passes through untouched", func(t *testing.T) {
		cfg := baseConfig()
		crossOrigin := "https://idp.example/authorize?client_id=x&state=s"
		upstream := newConnectUpstream(t, mattermostOrigin, crossOrigin)
		defer upstream.Close()
		cfg.upstream = upstream.URL

		shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: 5 * time.Second}, &buttonCache{ttl: time.Minute}))
		defer shim.Close()

		resp, err := noRedirectClient().Get(shim.URL + cfg.pluginConnectPath + "?desktop_challenge=abc")
		if err != nil {
			t.Fatalf("connect request failed: %v", err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatalf("decode connect response: %v", err)
		}
		if m["authorize_url"] != crossOrigin {
			t.Errorf("authorize_url = %v, want untouched %q", m["authorize_url"], crossOrigin)
		}
		if _, ok := m["authorize_url_external"]; ok {
			t.Errorf("authorize_url_external should not be set for a cross-origin URL")
		}
	})

	t.Run("client forwarding headers match same-origin even when SiteURL scheme differs", func(t *testing.T) {
		cfg := baseConfig()
		upstream := newConnectUpstream(t, "http://mattermost.localhost", idp)
		defer upstream.Close()
		cfg.upstream = upstream.URL

		shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: 5 * time.Second}, &buttonCache{ttl: time.Minute}))
		defer shim.Close()

		req, err := http.NewRequest(http.MethodGet, shim.URL+cfg.pluginConnectPath+"?desktop_challenge=abc", nil)
		if err != nil {
			t.Fatalf("new request failed: %v", err)
		}
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", "mattermost.localhost")

		resp, err := noRedirectClient().Do(req)
		if err != nil {
			t.Fatalf("connect request failed: %v", err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatalf("decode connect response: %v", err)
		}
		startURL, _ := m["authorize_url"].(string)
		if !strings.HasPrefix(startURL, desktopStartPath+"?token=") {
			t.Fatalf("authorize_url = %q, want %s?token=…", startURL, desktopStartPath)
		}
		if m["authorize_url_external"] != true {
			t.Errorf("authorize_url_external = %v, want true", m["authorize_url_external"])
		}
	})

	t.Run("missing SiteURL keeps legacy always-shunt behavior", func(t *testing.T) {
		cfg := baseConfig()
		upstream := newConnectUpstream(t, "", idp)
		defer upstream.Close()
		cfg.upstream = upstream.URL

		shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: 5 * time.Second}, &buttonCache{ttl: time.Minute}))
		defer shim.Close()

		resp, err := noRedirectClient().Get(shim.URL + cfg.pluginConnectPath + "?desktop_challenge=abc")
		if err != nil {
			t.Fatalf("connect request failed: %v", err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatalf("decode connect response: %v", err)
		}
		startURL, _ := m["authorize_url"].(string)
		if !strings.HasPrefix(startURL, desktopStartPath+"?token=") {
			t.Fatalf("authorize_url = %q, want %s?token=…", startURL, desktopStartPath)
		}
	})

	t.Run("connect without desktop_challenge streams through (web/mobile)", func(t *testing.T) {
		cfg := baseConfig()
		_, m := connectThroughShim(t, cfg, `{"authorize_url":"`+idp+`"}`, http.StatusOK, "", "")
		if m["authorize_url"] != idp {
			t.Errorf("authorize_url = %v, want untouched %q", m["authorize_url"], idp)
		}
		if _, ok := m["authorize_url_external"]; ok {
			t.Errorf("authorize_url_external should not be set without desktop_challenge")
		}
	})

	t.Run("non-200 connect response untouched", func(t *testing.T) {
		cfg := baseConfig()
		_, m := connectThroughShim(t, cfg, `{"authorize_url":"`+idp+`"}`, http.StatusBadGateway, "?desktop_challenge=abc", "")
		if m["authorize_url"] != idp {
			t.Errorf("authorize_url = %v, want untouched %q", m["authorize_url"], idp)
		}
	})

	t.Run("non-JSON connect body untouched", func(t *testing.T) {
		cfg := baseConfig()
		status, m := connectThroughShim(t, cfg, "not json", http.StatusOK, "?desktop_challenge=abc", "")
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200 (passthrough)", status)
		}
		if m != nil {
			t.Errorf("unexpected JSON %v, want nil (passthrough)", m)
		}
	})

	t.Run("connect body without authorize_url untouched", func(t *testing.T) {
		cfg := baseConfig()
		_, m := connectThroughShim(t, cfg, `{"other":1}`, http.StatusOK, "?desktop_challenge=abc", "")
		if m["other"] != float64(1) {
			t.Errorf("other = %v, want 1 (passthrough)", m["other"])
		}
		if _, ok := m["authorize_url_external"]; ok {
			t.Errorf("authorize_url_external should not be set without authorize_url")
		}
	})

	t.Run("relative authorize_url untouched", func(t *testing.T) {
		cfg := baseConfig()
		_, m := connectThroughShim(t, cfg, `{"authorize_url":"/oauth/start?x=1"}`, http.StatusOK, "?desktop_challenge=abc", "")
		if m["authorize_url"] != "/oauth/start?x=1" {
			t.Errorf("authorize_url = %v, want untouched", m["authorize_url"])
		}
	})
}

func TestPrefixedUpstream(t *testing.T) {
	const (
		prefix           = "/mm"
		mattermostOrigin = "https://mattermost.localhost"
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case prefix + clientConfigPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"SiteURL": mattermostOrigin})
		case prefix + cfgPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"enable":       true,
				"button_text":  "SSO Login",
				"button_color": "#123456",
			})
		case prefix + "/plugins/mattermost-oidc/oauth2/connect":
			_, _ = io.WriteString(w, `{"authorize_url":"`+mattermostOrigin+`/authorize?x=1"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	cfg := baseConfig()
	cfg.upstream = upstream.URL + prefix

	shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: 5 * time.Second}, &buttonCache{ttl: time.Minute}))
	defer shim.Close()

	// The client-config rewrite must still match the public route, not the prefixed upstream path.
	req, _ := http.NewRequest(http.MethodGet, shim.URL+clientConfigPath, nil)
	req.Header.Set("User-Agent", mobileUA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("client-config request failed: %v", err)
	}
	defer resp.Body.Close()
	var configMap map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&configMap); err != nil {
		t.Fatalf("decode client config: %v", err)
	}
	if configMap["EnableSignUpWithOpenId"] != "true" {
		t.Errorf("EnableSignUpWithOpenId = %q, want true", configMap["EnableSignUpWithOpenId"])
	}

	// The desktop shunt must also match the public connect path.
	connectResp, err := noRedirectClient().Get(shim.URL + cfg.pluginConnectPath + "?desktop_challenge=abc")
	if err != nil {
		t.Fatalf("connect request failed: %v", err)
	}
	defer connectResp.Body.Close()
	var m map[string]any
	if err := json.NewDecoder(connectResp.Body).Decode(&m); err != nil {
		t.Fatalf("decode connect response: %v", err)
	}
	startURL, _ := m["authorize_url"].(string)
	if !strings.HasPrefix(startURL, desktopStartPath+"?token=") {
		t.Errorf("authorize_url = %q, want %s?token=…", startURL, desktopStartPath)
	}
}

func TestHandleDesktopStart(t *testing.T) {
	target := "https://idp.example/authorize?client_id=x"
	key := []byte("0123456789abcdef0123456789abcdef")
	cfg := config{desktopSigningKey: key}

	t.Run("valid signed token → 302 to target", func(t *testing.T) {
		token := signDesktopToken(key, target, time.Now().Add(time.Minute))

		req := httptest.NewRequest(http.MethodGet, desktopStartPath+"?token="+token, nil)
		rec := httptest.NewRecorder()
		handleDesktopStart(cfg, rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
		if loc := rec.Header().Get("Location"); loc != target {
			t.Errorf("Location = %q, want %q", loc, target)
		}
	})

	t.Run("shared signing key works across handler instances", func(t *testing.T) {
		token := signDesktopToken(key, target, time.Now().Add(time.Minute))
		otherCfg := baseConfig()
		otherCfg.upstream = "http://127.0.0.1:1"
		otherCfg.desktopSigningKey = key
		otherShim := httptest.NewServer(newHandler(otherCfg, &http.Client{Timeout: time.Second}, &buttonCache{ttl: time.Minute}))
		defer otherShim.Close()

		resp, err := noRedirectClient().Get(otherShim.URL + desktopStartPath + "?token=" + token)
		if err != nil {
			t.Fatalf("start request failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != target {
			t.Errorf("status=%d loc=%q, want 302 to %q", resp.StatusCode, resp.Header.Get("Location"), target)
		}
	})

	t.Run("invalid or tampered token → 410", func(t *testing.T) {
		valid := signDesktopToken(key, target, time.Now().Add(time.Minute))
		wrongKey := signDesktopToken([]byte("different-signing-key-32-bytes!!"), target, time.Now().Add(time.Minute))
		for _, tok := range []string{"", "deadbeef", valid + "x", "x" + valid, wrongKey} {
			req := httptest.NewRequest(http.MethodGet, desktopStartPath+"?token="+tok, nil)
			rec := httptest.NewRecorder()
			handleDesktopStart(cfg, rec, req)
			if rec.Code != http.StatusGone {
				t.Errorf("token %q status = %d, want %d", tok, rec.Code, http.StatusGone)
			}
		}
	})

	t.Run("expired token → 410", func(t *testing.T) {
		token := signDesktopToken(key, target, time.Now().Add(-time.Second))

		req := httptest.NewRequest(http.MethodGet, desktopStartPath+"?token="+token, nil)
		rec := httptest.NewRecorder()
		handleDesktopStart(cfg, rec, req)
		if rec.Code != http.StatusGone {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusGone)
		}
	})

	t.Run("non-GET → 405", func(t *testing.T) {
		token := signDesktopToken(key, target, time.Now().Add(time.Minute))

		req := httptest.NewRequest(http.MethodPost, desktopStartPath+"?token="+token, nil)
		rec := httptest.NewRecorder()
		handleDesktopStart(cfg, rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
		}
	})

	t.Run("signDesktopToken rejects non-http(s) targets", func(t *testing.T) {
		for _, bad := range []string{"javascript:alert(1)", "/oauth/start?x=1", "://missing", ""} {
			if tok := signDesktopToken(key, bad, time.Now().Add(time.Minute)); tok != "" {
				t.Errorf("signDesktopToken(%q) = token, want rejected", bad)
			}
		}
	})
}

// newProxyTestUpstream answers the legacy SSO routes with core's Team-Edition
// 501, so tests can prove pass-through vs. bridging.
func newProxyTestUpstream() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/oauth/") {
			http.Error(w, "SSO through OAuth 2.0 not available on this server", http.StatusNotImplemented)
			return
		}
		http.NotFound(w, r)
	}))
}

func TestBridgedRoutes(t *testing.T) {
	upstream := newProxyTestUpstream()
	defer upstream.Close()
	cfg := baseConfig()
	cfg.upstream = upstream.URL
	shim := httptest.NewServer(newHandler(cfg, &http.Client{Timeout: time.Second}, &buttonCache{ttl: time.Minute}))
	defer shim.Close()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	get := func(path, ua string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, shim.URL+path, nil)
		req.Header.Set("User-Agent", ua)
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatalf("%s: request failed: %v", path, err)
		}
		return resp
	}

	t.Run("all six routes bridge matching clients", func(t *testing.T) {
		for _, path := range append(append([]string{}, mobileSSORoutes...), webSSORoutes...) {
			resp := get(path+"?redirect_to=mmauth%3A%2F%2Fcallback", mobileUA)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusFound {
				t.Errorf("%s: status = %d, want %d", path, resp.StatusCode, http.StatusFound)
			}
			if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, cfg.pluginConnectPath) {
				t.Errorf("%s: Location = %q, want prefix %q", path, loc, cfg.pluginConnectPath)
			}
		}
	})

	t.Run("non-matching clients pass through to upstream on the web routes", func(t *testing.T) {
		for _, path := range webSSORoutes {
			resp := get(path, webUA)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNotImplemented {
				t.Errorf("%s: status = %d, want %d (upstream passthrough)", path, resp.StatusCode, http.StatusNotImplemented)
			}
		}
	})

	t.Run("mobile_login bridges regardless of User-Agent", func(t *testing.T) {
		// the app hands the mobile_login URL to an OS auth session / Custom
		// Tab / external browser, so the request carries the browser's UA —
		// the native callback in redirect_to marks the app flow, not the UA.
		for _, path := range mobileSSORoutes {
			resp := get(path+"?redirect_to=mmauth%3A%2F%2Fcallback", webUA)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusFound {
				t.Errorf("%s: status = %d, want %d", path, resp.StatusCode, http.StatusFound)
			}
			if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, cfg.pluginConnectPath) {
				t.Errorf("%s: Location = %q, want prefix %q", path, loc, cfg.pluginConnectPath)
			}
		}
	})

	t.Run("mobile_login without a native callback is rejected honestly", func(t *testing.T) {
		for _, path := range mobileSSORoutes {
			resp := get(path, webUA)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: status = %d, want %d", path, resp.StatusCode, http.StatusBadRequest)
			}
		}
	})

	t.Run("core SSO params pass through even for matching clients", func(t *testing.T) {
		for _, q := range []string{"desktop_token=x", "login_hint=user@example.com", "t=invitetoken", "id=7"} {
			resp := get("/oauth/openid/login?"+q, mobileUA)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNotImplemented {
				t.Errorf("%s: status = %d, want %d (upstream passthrough)", q, resp.StatusCode, http.StatusNotImplemented)
			}
		}
	})

	t.Run("unsupported callback scheme fails honestly", func(t *testing.T) {
		for _, path := range []string{"/oauth/openid/mobile_login", "/oauth/gitlab/login"} {
			resp := get(path+"?redirect_to=myapp%3A%2F%2Fdone", mobileUA)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: status = %d, want %d", path, resp.StatusCode, http.StatusBadRequest)
			}
		}
	})

	t.Run("SSO passthrough bodies are never rewritten", func(t *testing.T) {
		// The passthrough proxy must not run the client-config rewrite: a
		// proxied SSO response that happens to be JSON must reach the client
		// byte-for-byte, or the bridge would lie to the real SSO flow.
		const rawConfig = `{"EnableSignUpWithOpenId":"false"}`
		rewritable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, rawConfig)
		}))
		defer rewritable.Close()
		cfg2 := cfg
		cfg2.upstream = rewritable.URL
		shim2 := httptest.NewServer(newHandler(cfg2, &http.Client{Timeout: time.Second}, &buttonCache{ttl: time.Minute}))
		defer shim2.Close()

		req, _ := http.NewRequest(http.MethodGet, shim2.URL+"/oauth/openid/mobile_login?desktop_token=x", nil)
		req.Header.Set("User-Agent", mobileUA)
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want %d (upstream's plain response)", resp.StatusCode, http.StatusOK)
		}
		if strings.TrimSpace(string(body)) != rawConfig {
			t.Errorf("body = %q, want untouched %q", body, rawConfig)
		}
	})
}
