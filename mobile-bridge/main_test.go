package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
	}
	for _, c := range cases {
		if got := matchesMobileUA(c.ua, c.match); got != c.want {
			t.Errorf("matchesMobileUA(%q, %q) = %v, want %v", c.ua, c.match, got, c.want)
		}
	}
}

func TestHandleMobileLogin(t *testing.T) {
	cfg := config{pluginConnectPath: "/plugins/mattermost-oidc/oauth2/connect"}

	t.Run("redirects with mobile_redirect", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/mobile_login?redirect_to=mmauth%3A%2F%2Fcallback", nil)
		rec := httptest.NewRecorder()
		handleMobileLogin(cfg, rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
		loc := rec.Header().Get("Location")
		want := "/plugins/mattermost-oidc/oauth2/connect?mobile_redirect=mmauth%3A%2F%2Fcallback"
		if loc != want {
			t.Errorf("Location = %q, want %q", loc, want)
		}
	})

	t.Run("missing redirect_to is 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/openid/mobile_login", nil)
		rec := httptest.NewRecorder()
		handleMobileLogin(cfg, rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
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

// noRedirectClient returns a client that surfaces desktopRedirects (302/410/405) as
// responses instead of following them.
func noRedirectClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// freshRedirects swaps in an empty token registry for the test's duration.
func freshRedirects(t *testing.T) {
	t.Helper()
	old := desktopRedirects
	desktopRedirects = newDesktopRedirects()
	t.Cleanup(func() { desktopRedirects = old })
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
		freshRedirects(t)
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

		// Strict single-use: replaying the same shunt URL is a 410.
		replay, err := noRedirectClient().Get(shim.URL + startURL)
		if err != nil {
			t.Fatalf("replay request failed: %v", err)
		}
		defer replay.Body.Close()
		if replay.StatusCode != http.StatusGone {
			t.Errorf("replay status = %d, want %d", replay.StatusCode, http.StatusGone)
		}
	})

	t.Run("cross-origin authorize_url passes through untouched", func(t *testing.T) {
		freshRedirects(t)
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
		if n := len(desktopRedirects.entries); n != 0 {
			t.Errorf("registry has %d entries, want none for a cross-origin URL", n)
		}
	})

	t.Run("client forwarding headers match same-origin even when SiteURL scheme differs", func(t *testing.T) {
		freshRedirects(t)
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
		freshRedirects(t)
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

	t.Run("known token → 302 to target", func(t *testing.T) {
		freshRedirects(t)
		token := desktopRedirects.add(target)

		req := httptest.NewRequest(http.MethodGet, desktopStartPath+"?token="+token, nil)
		rec := httptest.NewRecorder()
		handleDesktopStart(config{}, rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
		}
		if loc := rec.Header().Get("Location"); loc != target {
			t.Errorf("Location = %q, want %q", loc, target)
		}

		// Strict single-use: the same token does not resolve twice.
		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodGet, desktopStartPath+"?token="+token, nil)
		handleDesktopStart(config{}, rec2, req2)
		if rec2.Code != http.StatusGone {
			t.Errorf("replayed token status = %d, want %d", rec2.Code, http.StatusGone)
		}
	})

	t.Run("unknown token → 410", func(t *testing.T) {
		freshRedirects(t)
		req := httptest.NewRequest(http.MethodGet, desktopStartPath+"?token=deadbeef", nil)
		rec := httptest.NewRecorder()
		handleDesktopStart(config{}, rec, req)
		if rec.Code != http.StatusGone {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusGone)
		}
	})

	t.Run("expired token → 410", func(t *testing.T) {
		freshRedirects(t)
		desktopRedirects.entries["stale"] = desktopRedirect{target: target, expiresAt: time.Now().Add(-time.Second)}

		req := httptest.NewRequest(http.MethodGet, desktopStartPath+"?token=stale", nil)
		rec := httptest.NewRecorder()
		handleDesktopStart(config{}, rec, req)
		if rec.Code != http.StatusGone {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusGone)
		}
		desktopRedirects.mu.Lock()
		_, stillThere := desktopRedirects.entries["stale"]
		desktopRedirects.mu.Unlock()
		if stillThere {
			t.Errorf("expired token was not consumed")
		}
	})

	t.Run("non-GET → 405", func(t *testing.T) {
		freshRedirects(t)
		token := desktopRedirects.add(target)

		req := httptest.NewRequest(http.MethodPost, desktopStartPath+"?token="+token, nil)
		rec := httptest.NewRecorder()
		handleDesktopStart(config{}, rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
		}
	})

	t.Run("add rejects non-http(s) targets", func(t *testing.T) {
		freshRedirects(t)
		for _, bad := range []string{"javascript:alert(1)", "/oauth/start?x=1", "://missing", ""} {
			if tok := desktopRedirects.add(bad); tok != "" {
				t.Errorf("add(%q) = token, want rejected", bad)
			}
		}
	})

	t.Run("full registry rejects new tokens instead of evicting", func(t *testing.T) {
		freshRedirects(t)
		for i := 0; i < desktopRedirectMax; i++ {
			if tok := desktopRedirects.add(fmt.Sprintf("https://idp.example/authorize?slot=%d", i)); tok == "" {
				t.Fatalf("add failed at slot %d, want success up to the cap", i)
			}
		}
		if tok := desktopRedirects.add(target); tok != "" {
			t.Errorf("add on a full registry returned a token, want rejected")
		}
	})

	t.Run("expired entries free slots again", func(t *testing.T) {
		freshRedirects(t)
		for i := 0; i < desktopRedirectMax; i++ {
			desktopRedirects.add(fmt.Sprintf("https://idp.example/authorize?slot=%d", i))
		}

		// Force-expire every entry, then make room through the insert-time purge.
		desktopRedirects.mu.Lock()
		for tok, e := range desktopRedirects.entries {
			e.expiresAt = time.Now().Add(-time.Second)
			desktopRedirects.entries[tok] = e
		}
		desktopRedirects.mu.Unlock()

		if tok := desktopRedirects.add(target); tok == "" {
			t.Errorf("add after expiry failed, want success")
		}
	})
}
