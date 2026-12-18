package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"net"
	"net/http"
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

// matchesMobileUA reports whether the User-Agent identifies a native or third-party client.
// match is a comma-separated list of substrings — whitespace around a comma is ignored, so "Mattermost Mobile/, MattCha" matches either.
func matchesMobileUA(ua, match string) bool {
	for m := range strings.SplitSeq(match, ",") {
		m = strings.TrimSpace(m)
		if m != "" && strings.Contains(ua, m) {
			return true
		}
	}
	return false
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

func firstHeaderVal(v string) string {
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// getRequestOrigin returns the client-facing origin ("scheme://host[:port]") of r from forwarding headers or the request itself, or "" if it cannot be determined.
func getRequestOrigin(r *http.Request) string {
	if r == nil {
		return ""
	}
	proto := strings.ToLower(firstHeaderVal(r.Header.Get("X-Forwarded-Proto")))
	if proto != "" {
		if proto != "http" && proto != "https" {
			return ""
		}
	} else if r.TLS != nil {
		proto = "https"
	} else {
		proto = "http"
	}

	host := firstHeaderVal(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	if host == "" {
		return ""
	}
	u, err := url.Parse(proto + "://" + host)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" {
		return ""
	}
	return getNormalizedOrigin(u)
}

func isValidHTTPTarget(target string) bool {
	u, err := url.Parse(target)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func hasAnyParam(q url.Values, names []string) bool {
	for _, n := range names {
		if q.Get(n) != "" {
			return true
		}
	}
	return false
}

func isWebRedirectTarget(redirect string) bool {
	u, err := url.Parse(redirect)
	if err != nil {
		return false
	}
	return u.Scheme == "" || u.Scheme == "http" || u.Scheme == "https"
}
