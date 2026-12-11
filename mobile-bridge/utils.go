package main

import (
	"net"
	"net/url"
	"os"
	"strings"
)

// envOr returns the environment variable key or def when it is empty.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// matchesMobileUA reports whether the User-Agent identifies the native app.
func matchesMobileUA(ua, match string) bool {
	return match != "" && strings.Contains(ua, match)
}

// getNormalizedOrigin returns the normalized origin of u (lower-case scheme/host, default ports removed), or "" when u is not an absolute http(s) URL.
func getNormalizedOrigin(u *url.URL) string {
	if u == nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if h, p, err := net.SplitHostPort(host); err == nil {
		if (scheme == "http" && p == "80") || (scheme == "https" && p == "443") {
			p = ""
		}
		if p == "" {
			if strings.Contains(h, ":") { // IPv6 literal
				h = "[" + h + "]"
			}
			return scheme + "://" + h
		}
		return scheme + "://" + net.JoinHostPort(strings.Trim(h, "[]"), p)
	}
	return scheme + "://" + host
}

// isSameOrigin reports whether a and b are absolute URLs on the same origin.
func isSameOrigin(a, b string) bool {
	au, err := url.Parse(a)
	if err != nil {
		return false
	}
	bu, err := url.Parse(b)
	if err != nil {
		return false
	}
	ao := getNormalizedOrigin(au)
	return ao != "" && ao == getNormalizedOrigin(bu)
}
