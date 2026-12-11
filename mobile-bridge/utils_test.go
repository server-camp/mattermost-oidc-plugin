package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"https://host/auth", "https://host/callback", true},
		{"https://host:443/auth", "https://host/callback", true},
		{"https://HOST/auth", "https://host/callback", true},
		{"https://host:8443/auth", "https://host/auth", false},
		{"http://host/auth", "https://host/auth", false},
		{"https://host/auth", "/relative", false},
		{"javascript:alert(1)", "https://host", false},
		{"https://[::1]:443/a", "https://[::1]/b", true},
		{"https://[::1]:8443/a", "https://[::1]/b", false},
	} {
		if got := isSameOrigin(c.a, c.b); got != c.want {
			t.Errorf("isSameOrigin(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestRequestOrigin(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(*http.Request)
		want  string
	}{
		{
			name:  "plain host",
			setup: func(r *http.Request) { r.Host = "mm.example" },
			want:  "http://mm.example",
		},
		{
			name: "forwarded proto and host with default port",
			setup: func(r *http.Request) {
				r.Host = "internal:8066"
				r.Header.Set("X-Forwarded-Proto", "https, http")
				r.Header.Set("X-Forwarded-Host", "MM.EXAMPLE:443, proxy")
			},
			want: "https://mm.example",
		},
		{
			name: "forwarded proto with non-default port",
			setup: func(r *http.Request) {
				r.Header.Set("X-Forwarded-Proto", "https")
				r.Header.Set("X-Forwarded-Host", "mm.example:8443")
			},
			want: "https://mm.example:8443",
		},
		{
			name: "direct TLS without forwarded proto",
			setup: func(r *http.Request) {
				r.Host = "mm.example"
				r.TLS = &tls.ConnectionState{}
			},
			want: "https://mm.example",
		},
		{
			name: "rejects non-http proto",
			setup: func(r *http.Request) {
				r.Host = "mm.example"
				r.Header.Set("X-Forwarded-Proto", "javascript")
			},
			want: "",
		},
		{
			name: "rejects path or userinfo in forwarded host",
			setup: func(r *http.Request) {
				r.Header.Set("X-Forwarded-Proto", "https")
				r.Header.Set("X-Forwarded-Host", "mm.example/evil")
			},
			want: "",
		},
		{
			name: "rejects userinfo in forwarded host",
			setup: func(r *http.Request) {
				r.Header.Set("X-Forwarded-Proto", "https")
				r.Header.Set("X-Forwarded-Host", "user@mm.example")
			},
			want: "",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://placeholder/connect", nil)
			req.Host = ""
			c.setup(req)
			if got := getRequestOrigin(req); got != c.want {
				t.Errorf("requestOrigin() = %q, want %q", got, c.want)
			}
		})
	}
}
