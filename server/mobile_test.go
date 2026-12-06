package main

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var mobileLinkRe = regexp.MustCompile(`mmauth://[^"<>\s]+`)

func TestMobileLogin(t *testing.T) {
	site := "https://mm.example/chat"
	e := newLoginEnv(t, site)
	connect := e.get("/oauth2/connect?mobile_redirect=" + url.QueryEscape("mmauth://callback"))
	require.Equal(t, http.StatusFound, connect.Code)

	rec := e.get(e.authorize(connect.Header().Get("Location")))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	link := html.UnescapeString(mobileLinkRe.FindString(rec.Body.String()))
	require.True(t, strings.HasPrefix(link, "mmauth://callback?"), rec.Body.String())

	u, err := url.Parse(link)
	require.NoError(t, err)
	q := u.Query()
	require.NotEmpty(t, q.Get("MMAUTHTOKEN"))
	require.NotEmpty(t, q.Get("MMCSRF"))
	require.Equal(t, site, q.Get("srv"))
}
