package main

import "testing"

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
