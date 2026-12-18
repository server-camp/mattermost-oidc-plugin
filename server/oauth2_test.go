package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestGetStringClaim(t *testing.T) {
	claims := map[string]interface{}{
		"sub":                "user-123",
		"email":              "test@example.com",
		"preferred_username": "testuser",
		"position":           "Software Engineer",
		"job_title":          "DevOps Lead",
		"numeric_value":      42,
		"nil_value":          nil,
	}

	tests := []struct {
		name     string
		key      string
		expected string
	}{
		{"existing string claim", "sub", "user-123"},
		{"existing email claim", "email", "test@example.com"},
		{"existing position claim", "position", "Software Engineer"},
		{"existing job_title claim", "job_title", "DevOps Lead"},
		{"non-existent claim", "missing", ""},
		{"numeric claim returns empty", "numeric_value", ""},
		{"nil claim returns empty", "nil_value", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getStringClaim(claims, tt.key)
			if result != tt.expected {
				t.Errorf("getStringClaim(%q) = %q, want %q", tt.key, result, tt.expected)
			}
		})
	}
}

// TestSplitFullName checks the combined-name splitting used as a fallback for the
// first/last name claims, which mirrors Mattermost's own GitLab provider (#54).
func TestSplitFullName(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		first string
		last  string
	}{
		{"two words", "John Doe", "John", "Doe"},
		{"single word leaves the last name empty", "Cher", "Cher", ""},
		{"multi-word last name", "Ludwig van Beethoven", "Ludwig", "van Beethoven"},
		{"extra whitespace collapses into single spaces", "  Jane   Doe  ", "Jane", "Doe"},
		{"empty string", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, last := splitFullName(tc.input)
			require.Equal(t, tc.first, first)
			require.Equal(t, tc.last, last)
		})
	}
}

func TestGetBoolClaim(t *testing.T) {
	claims := map[string]interface{}{
		"email_verified": true,
		"verified_str":   "true",
		"false_str":      "false",
		"numeric_value":  1,
	}

	tests := []struct {
		name     string
		key      string
		expected *bool
	}{
		{"bool true", "email_verified", model.NewPointer(true)},
		{"string true", "verified_str", model.NewPointer(true)},
		{"string false", "false_str", model.NewPointer(false)},
		{"missing claim", "missing", nil},
		{"empty key", "", nil},
		{"unexpected type", "numeric_value", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getBoolClaim(claims, tt.key)
			switch {
			case tt.expected == nil && got != nil:
				t.Errorf("getBoolClaim(%q) = %v, want nil", tt.key, *got)
			case tt.expected != nil && got == nil:
				t.Errorf("getBoolClaim(%q) = nil, want %v", tt.key, *tt.expected)
			case tt.expected != nil && got != nil && *got != *tt.expected:
				t.Errorf("getBoolClaim(%q) = %v, want %v", tt.key, *got, *tt.expected)
			}
		})
	}
}

func TestGenerateRandomKey(t *testing.T) {
	key1, err := generateRandomKey(16)
	if err != nil {
		t.Fatalf("generateRandomKey failed: %v", err)
	}

	if len(key1) != 32 { // 16 bytes = 32 hex characters
		t.Errorf("key length = %d, want 32", len(key1))
	}

	// Two keys should be different
	key2, err := generateRandomKey(16)
	if err != nil {
		t.Fatalf("generateRandomKey failed: %v", err)
	}

	if key1 == key2 {
		t.Error("Two generated keys should not be identical")
	}
}

func TestStateSignAndVerify(t *testing.T) {
	p := &Plugin{}
	p.encryptionKey = "test-encryption-key-1234567890abcdef"

	token := "test-state-token"
	signed := p.signState(token)

	// Should contain the token and a signature
	if signed == token {
		t.Error("Signed state should differ from raw token")
	}

	// Verification should succeed
	extracted, err := p.verifyAndExtractState(signed)
	if err != nil {
		t.Fatalf("verifyAndExtractState failed: %v", err)
	}
	if extracted != token {
		t.Errorf("extracted token = %q, want %q", extracted, token)
	}

	// Tampered state should fail
	_, err = p.verifyAndExtractState("tampered-token:invalidsignature")
	if err == nil {
		t.Error("Tampered state should fail verification")
	}

	// Malformed state should fail
	_, err = p.verifyAndExtractState("noseparator")
	if err == nil {
		t.Error("Malformed state should fail verification")
	}
}

func TestStateCookieMatches(t *testing.T) {
	const token = "abc123deadbeef"

	newReq := func(cookieVal *string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/oauth2/callback", nil)
		if cookieVal != nil {
			r.AddCookie(&http.Cookie{Name: oidcStateCookie, Value: *cookieVal})
		}
		return r
	}
	strp := func(s string) *string { return &s }

	tests := []struct {
		name   string
		cookie *string // nil = no cookie set
		want   bool
	}{
		{"matching cookie", strp(token), true},
		{"missing cookie", nil, false},
		{"empty cookie", strp(""), false},
		{"mismatched cookie", strp("wrong-token"), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := stateCookieMatches(newReq(tc.cookie), token); got != tc.want {
				t.Errorf("stateCookieMatches() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUpdateUserIfChanged(t *testing.T) {
	t.Run("no changes", func(t *testing.T) {
		p := &Plugin{}
		user := &model.User{
			Id:        "user-1",
			Email:     "user@example.com",
			FirstName: "John",
			LastName:  "Doe",
			Position:  "Software Engineer",
		}
		info := &OIDCUserInfo{
			Email:     "user@example.com",
			FirstName: "John",
			LastName:  "Doe",
			Position:  "Software Engineer",
		}

		updated, err := p.updateUserIfChanged(user, info)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if updated.Position != "Software Engineer" {
			t.Errorf("Position = %q, want 'Software Engineer'", updated.Position)
		}
	})

	t.Run("position changed", func(t *testing.T) {
		api := &plugintest.API{}
		p := &Plugin{}
		p.SetAPI(api)

		user := &model.User{
			Id:        "user-1",
			Email:     "user@example.com",
			FirstName: "John",
			LastName:  "Doe",
			Position:  "Junior Developer",
		}
		info := &OIDCUserInfo{
			Email:     "user@example.com",
			FirstName: "John",
			LastName:  "Doe",
			Position:  "Senior Developer",
		}

		api.On("UpdateUser", mock.MatchedBy(func(u *model.User) bool {
			return u.Id == "user-1" && u.Position == "Senior Developer"
		})).Return(func(u *model.User) *model.User {
			return u
		}, nil)

		updated, err := p.updateUserIfChanged(user, info)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if updated.Position != "Senior Developer" {
			t.Errorf("Position = %q, want 'Senior Developer'", updated.Position)
		}
		api.AssertExpectations(t)
	})

	t.Run("empty position claim does not overwrite existing position", func(t *testing.T) {
		p := &Plugin{}
		user := &model.User{
			Id:        "user-1",
			Email:     "user@example.com",
			FirstName: "John",
			LastName:  "Doe",
			Position:  "Product Manager",
		}
		info := &OIDCUserInfo{
			Email:     "user@example.com",
			FirstName: "John",
			LastName:  "Doe",
			Position:  "",
		}

		updated, err := p.updateUserIfChanged(user, info)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if updated.Position != "Product Manager" {
			t.Errorf("Position = %q, want 'Product Manager'", updated.Position)
		}
	})

	t.Run("all fields updated when changed", func(t *testing.T) {
		api := &plugintest.API{}
		p := &Plugin{}
		p.SetAPI(api)

		user := &model.User{
			Id:        "user-1",
			Email:     "old@example.com",
			FirstName: "OldFirst",
			LastName:  "OldLast",
			Position:  "OldPos",
		}
		info := &OIDCUserInfo{
			Email:     "new@example.com",
			FirstName: "NewFirst",
			LastName:  "NewLast",
			Position:  "NewPos",
		}

		api.On("UpdateUser", mock.MatchedBy(func(u *model.User) bool {
			return u.Email == "new@example.com" &&
				u.FirstName == "NewFirst" &&
				u.LastName == "NewLast" &&
				u.Position == "NewPos"
		})).Return(func(u *model.User) *model.User {
			return u
		}, nil)

		updated, err := p.updateUserIfChanged(user, info)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if updated.Email != "new@example.com" || updated.FirstName != "NewFirst" || updated.LastName != "NewLast" || updated.Position != "NewPos" {
			t.Errorf("user fields not updated correctly: %+v", updated)
		}
		api.AssertExpectations(t)
	})

	t.Run("api update error propagates", func(t *testing.T) {
		api := &plugintest.API{}
		p := &Plugin{}
		p.SetAPI(api)

		user := &model.User{
			Id:       "user-1",
			Email:    "user@example.com",
			Position: "OldPos",
		}
		info := &OIDCUserInfo{
			Position: "NewPos",
		}

		api.On("UpdateUser", mock.Anything).Return(nil, model.NewAppError("UpdateUser", "test.error", nil, "failed to update", http.StatusInternalServerError))

		_, err := p.updateUserIfChanged(user, info)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), "failed to update user") {
			t.Errorf("error = %q, want containing 'failed to update user'", err.Error())
		}
		api.AssertExpectations(t)
	})

	t.Run("email verified revoked by provider", func(t *testing.T) {
		api := &plugintest.API{}
		p := &Plugin{}
		p.SetAPI(api)

		user := &model.User{
			Id:            "user-1",
			Email:         "user@example.com",
			EmailVerified: true,
		}
		info := &OIDCUserInfo{
			Email:         "user@example.com",
			EmailVerified: model.NewPointer(false),
		}

		api.On("UpdateUser", mock.MatchedBy(func(u *model.User) bool {
			return u.Id == "user-1" && !u.EmailVerified
		})).Return(func(u *model.User) *model.User {
			return u
		}, nil)

		updated, err := p.updateUserIfChanged(user, info)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if updated.EmailVerified {
			t.Error("EmailVerified should be false after provider downgrade")
		}
		api.AssertExpectations(t)
	})

	t.Run("nil email verified claim leaves user untouched", func(t *testing.T) {
		p := &Plugin{}
		user := &model.User{
			Id:            "user-1",
			Email:         "user@example.com",
			EmailVerified: true,
		}
		info := &OIDCUserInfo{
			Email:         "user@example.com",
			EmailVerified: nil,
		}

		updated, err := p.updateUserIfChanged(user, info)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !updated.EmailVerified {
			t.Error("EmailVerified should remain true when claim is absent")
		}
	})
}

// TestLoginNameClaims logs in end-to-end with different claim sets to check that the full
// name claim is only a fallback: each half of the split fills in a name the dedicated
// first/last name claims did not provide (#54).
func TestLoginNameClaims(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]any
		first  string
		last   string
	}{
		{"combined name only", map[string]any{"name": "John Doe"}, "John", "Doe"},
		{"single-token combined name leaves the last name empty", map[string]any{"name": "Cher"}, "Cher", ""},
		{"multi-token combined name", map[string]any{"name": "Ludwig van Beethoven"}, "Ludwig", "van Beethoven"},
		{"combined name with extra whitespace", map[string]any{"name": "  Jane   Doe  "}, "Jane", "Doe"},
		{"dedicated claims win", map[string]any{"given_name": "John", "family_name": "Doe", "name": "Wrong Name"}, "John", "Doe"},
		{"split fills a missing last name", map[string]any{"given_name": "Jane", "name": "Jane Doe"}, "Jane", "Doe"},
		{"split fills a missing first name", map[string]any{"family_name": "Doe", "name": "John Doe"}, "John", "Doe"},
		{"full name in given_name splits too (Authentik)", map[string]any{"given_name": "authentik Default Admin", "name": "authentik Default Admin"}, "authentik", "Default Admin"},
		{"full name in family_name splits too", map[string]any{"family_name": "Jane Doe", "name": "Jane Doe"}, "Jane", "Doe"},
		{"full name in given_name padded like the combined name", map[string]any{"given_name": "  John Doe ", "name": "John Doe"}, "John", "Doe"},
		{"non-string combined name is ignored", map[string]any{"name": 42}, "", ""},
		{"no name claims leaves the profile untouched", nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newLoginEnv(t, testSite)
			e.mu.Lock()
			e.claims = tc.claims
			e.mu.Unlock()

			cfg := e.p.getConfiguration().Clone()
			cfg.FirstNameClaim, cfg.LastNameClaim, cfg.NameClaim = "given_name", "family_name", "name"
			e.p.setConfiguration(cfg)

			var updated *model.User
			e.api.On("UpdateUser", mock.Anything).Return(func(u *model.User) (*model.User, *model.AppError) {
				updated = u
				return u, nil
			})

			rec := e.webLogin()
			require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())

			if tc.first == "" && tc.last == "" {
				require.Nil(t, updated, "an unchanged profile must not be written back")
			} else {
				require.NotNil(t, updated)
				require.Equal(t, tc.first, updated.FirstName)
				require.Equal(t, tc.last, updated.LastName)
			}
		})
	}
}

// recordingAPI keeps info and warning messages so tests can check what was logged.
type recordingAPI struct {
	*plugintest.API
	infos, warns []string
}

func (a *recordingAPI) LogInfo(msg string, _ ...any) { a.infos = append(a.infos, msg) }
func (a *recordingAPI) LogWarn(msg string, _ ...any) { a.warns = append(a.warns, msg) }

func TestUpdateUsername(t *testing.T) {
	setup := func(t *testing.T, enabled bool) (*Plugin, *recordingAPI) {
		api := &recordingAPI{API: &plugintest.API{}}
		t.Cleanup(func() { api.AssertExpectations(t) })
		p := &Plugin{}
		p.SetAPI(api)
		p.setConfiguration(&Configuration{AutoUpdateUsername: enabled})
		return p, api
	}
	user := func() *model.User {
		return &model.User{Id: "user-1", Username: "joe_ab12cd", Email: "joe@example.com"}
	}
	claim := func(username string) *OIDCUserInfo {
		return &OIDCUserInfo{Email: "joe@example.com", Username: username, UsernameFromClaim: true}
	}
	saved := func(firstName, username string) any {
		return mock.MatchedBy(func(u *model.User) bool { return u.FirstName == firstName && u.Username == username })
	}
	echo := func(u *model.User) *model.User { return u }
	notFound := model.NewAppError("GetUserByUsername", "app.user.get_by_username.app_error", nil, "", http.StatusNotFound)
	otherJoe := &model.User{Id: "user-2", Username: "joe"}

	t.Run("renames to a free username", func(t *testing.T) {
		p, api := setup(t, true)
		api.On("GetUserByUsername", "joe").Return(nil, notFound)
		api.On("UpdateUser", saved("", "joe")).Return(echo, nil).Once()

		updated, err := p.updateUserIfChanged(user(), claim("joe"))
		require.NoError(t, err)
		require.Equal(t, "joe", updated.Username)
		require.Len(t, api.infos, 1)
		require.Empty(t, api.warns)
	})

	t.Run("keeps a username held by another account", func(t *testing.T) {
		p, api := setup(t, true)
		api.On("GetUserByUsername", "joe").Return(otherJoe, nil)

		updated, err := p.updateUserIfChanged(user(), claim("joe"))
		require.NoError(t, err)
		require.Equal(t, "joe_ab12cd", updated.Username)
		require.Len(t, api.warns, 1)
	})

	t.Run("keeps the username when the claim is reserved", func(t *testing.T) {
		p, api := setup(t, true)

		updated, err := p.updateUserIfChanged(user(), claim("system"))
		require.NoError(t, err)
		require.Equal(t, "joe_ab12cd", updated.Username)
		require.Len(t, api.warns, 1)
	})

	t.Run("keeps the username when the rename fails", func(t *testing.T) {
		p, api := setup(t, true)
		api.On("GetUserByUsername", "joe").Return(nil, notFound)
		api.On("UpdateUser", saved("", "joe")).Return(nil, model.NewAppError("UpdateUser", "app.user.save.username_exists.app_error", nil, "", http.StatusBadRequest))

		updated, err := p.updateUserIfChanged(user(), claim("joe"))
		require.NoError(t, err)
		require.Equal(t, "joe_ab12cd", updated.Username)
		require.Len(t, api.warns, 1)
	})

	t.Run("updates the profile when the username is taken", func(t *testing.T) {
		p, api := setup(t, true)
		info := claim("joe")
		info.FirstName = "Joe"
		api.On("UpdateUser", saved("Joe", "joe_ab12cd")).Return(echo, nil).Once()
		api.On("GetUserByUsername", "joe").Return(otherJoe, nil)

		updated, err := p.updateUserIfChanged(user(), info)
		require.NoError(t, err)
		require.Equal(t, "Joe", updated.FirstName)
		require.Equal(t, "joe_ab12cd", updated.Username)
	})

	t.Run("updates the profile and then the username", func(t *testing.T) {
		p, api := setup(t, true)
		info := claim("joe")
		info.FirstName = "Joe"
		api.On("UpdateUser", saved("Joe", "joe_ab12cd")).Return(echo, nil).Once()
		api.On("GetUserByUsername", "joe").Return(nil, notFound)
		api.On("UpdateUser", saved("Joe", "joe")).Return(echo, nil).Once()

		updated, err := p.updateUserIfChanged(user(), info)
		require.NoError(t, err)
		require.Equal(t, "Joe", updated.FirstName)
		require.Equal(t, "joe", updated.Username)
	})

	for _, tc := range []struct {
		name               string
		enabled, fromClaim bool
		username           string
	}{
		{"the setting is off", false, true, "joe"},
		{"the name came from the email address", true, false, "joe"},
		{"the name already matches", true, true, "joe_ab12cd"},
	} {
		t.Run("leaves the username alone when "+tc.name, func(t *testing.T) {
			p, api := setup(t, tc.enabled)
			info := claim(tc.username)
			info.UsernameFromClaim = tc.fromClaim

			updated, err := p.updateUserIfChanged(user(), info)
			require.NoError(t, err)
			require.Equal(t, "joe_ab12cd", updated.Username)
			require.Empty(t, api.warns)
		})
	}
}

func TestLoginUpdatesUsername(t *testing.T) {
	newEnv := func(t *testing.T, username string, claims map[string]any) *loginEnv {
		e := newLoginEnv(t, testSite)
		cfg := e.p.getConfiguration()
		cfg.AutoUpdateUsername = true
		e.p.setConfiguration(cfg)
		e.user.Username = username
		e.claims = claims
		return e
	}
	loggedIn := func(t *testing.T, e *loginEnv) {
		rec := e.webLogin()
		require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
		require.Equal(t, testSite+"/", rec.Header().Get("Location"))
		require.Equal(t, 1, e.sessionCount())
	}

	t.Run("renames to a free username", func(t *testing.T) {
		e := newEnv(t, "alice", map[string]any{"preferred_username": "Alice.Smith"})
		e.api.On("GetUserByUsername", "alice.smith").Return(nil, model.NewAppError("GetUserByUsername", "app.user.get_by_username.app_error", nil, "", http.StatusNotFound))
		e.api.On("UpdateUser", mock.MatchedBy(func(u *model.User) bool { return u.Username == "alice.smith" })).Return(func(u *model.User) *model.User { return u }, nil).Once()

		loggedIn(t, e)
		e.api.AssertExpectations(t)
	})

	t.Run("logs in under the current name when the new one is taken", func(t *testing.T) {
		e := newEnv(t, "alice_ab12cd", map[string]any{"preferred_username": "alice"})
		e.api.On("GetUserByUsername", "alice").Return(&model.User{Id: "user-other-alice", Username: "alice"}, nil)

		loggedIn(t, e)
		e.api.AssertNotCalled(t, "UpdateUser", mock.Anything)
	})

	t.Run("logs in under the current name if the username is taken after lookup", func(t *testing.T) {
		e := newEnv(t, "alice_ab12cd", map[string]any{"preferred_username": "alice"})
		e.api.On("GetUserByUsername", "alice").Return(nil, model.NewAppError("GetUserByUsername", "app.user.get_by_username.app_error", nil, "", http.StatusNotFound))
		e.api.On("UpdateUser", mock.MatchedBy(func(u *model.User) bool {
			return u.Id == testUserID && u.Username == "alice"
		})).Return(nil, model.NewAppError("UpdateUser", "app.user.save.username_exists.app_error", nil, "", http.StatusBadRequest)).Once()

		loggedIn(t, e)
		e.api.AssertExpectations(t)
	})

	t.Run("never applies the name derived from the email address", func(t *testing.T) {
		e := newEnv(t, "alice_ab12cd", nil)

		loggedIn(t, e)
		e.api.AssertNotCalled(t, "GetUserByUsername", mock.Anything)
		e.api.AssertNotCalled(t, "UpdateUser", mock.Anything)
	})

	t.Run("never applies a blank username claim", func(t *testing.T) {
		e := newEnv(t, "alice_ab12cd", map[string]any{"preferred_username": " \t "})

		loggedIn(t, e)
		e.api.AssertNotCalled(t, "GetUserByUsername", mock.Anything)
		e.api.AssertNotCalled(t, "UpdateUser", mock.Anything)
	})
}

func TestNonceMatches(t *testing.T) {
	tests := []struct {
		name     string
		expected string
		got      string
		want     bool
	}{
		{"equal", "abc123", "abc123", true},
		{"mismatch", "abc123", "other", false},
		{"empty got", "abc123", "", false},
		{"empty expected", "", "abc123", false},
		{"both empty", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nonceMatches(tt.expected, tt.got); got != tt.want {
				t.Errorf("nonceMatches(%q, %q) = %v, want %v", tt.expected, tt.got, got, tt.want)
			}
		})
	}
}

func TestSafeReturnTo(t *testing.T) {
	for _, tt := range []struct {
		name, in, want string
	}{
		{"root", "/", "/"},
		{"path", "/team/town-square", "/team/town-square"},
		{"path with query", "/team/town-square?x=1", "/team/town-square?x=1"},
		{"subpath", "/chat/team/town-square", "/chat/team/town-square"},
		{"empty", "", "/"},
		{"absolute url", "https://evil.example", "/"},
		{"protocol relative", "//evil.example", "/"},
		{"backslash", "/\\evil.example", "/"},
		{"scheme", "javascript:alert(1)", "/"},
		{"relative", "team/town-square", "/"},
		// Stripped by the URL parser, so these would collapse into "//evil.example".
		{"tab", "/\t/evil.example", "/"},
		{"line feed", "/\n/evil.example", "/"},
		{"carriage return", "/\r/evil.example", "/"},
		{"trailing tab", "/team\t", "/"},
		{"null byte", "/team\x00", "/"},
		{"delete", "/team\x7f", "/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, safeReturnTo(tt.in))
		})
	}
}

func TestOAuthStatePKCENonceRoundTrip(t *testing.T) {
	orig := OAuthState{
		Token:        "tok",
		CreateAt:     1,
		ReturnTo:     "/",
		CodeVerifier: oauth2.GenerateVerifier(),
		Nonce:        "deadbeef",
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got OAuthState
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.CodeVerifier != orig.CodeVerifier || got.Nonce != orig.Nonce {
		t.Errorf("round-trip = %+v, want verifier/nonce from %+v", got, orig)
	}
}

func TestSetSessionCookie(t *testing.T) {
	newPlugin := func(allowSubdomains bool) *Plugin {
		siteURL := "https://chat.example.com"
		api := &plugintest.API{}
		api.On("GetConfig").Return(&model.Config{ServiceSettings: model.ServiceSettings{
			SiteURL:                   &siteURL,
			AllowCookiesForSubdomains: &allowSubdomains,
		}})
		p := &Plugin{}
		p.SetAPI(api)
		return p
	}
	session := &model.Session{
		Token:     "new-token",
		UserId:    "user-1",
		ExpiresAt: model.GetMillis() + 720*60*60*1000,
		Props:     model.StringMap{"csrf": "csrf-1"},
	}
	// The browser may still hold a stale core cookie; the new one must replace it.
	req := httptest.NewRequest(http.MethodGet, "https://chat.example.com/plugins/mattermost-oidc/oauth2/callback", nil)

	t.Run("subdomain cookies: same Domain as core, host-only copies dropped", func(t *testing.T) {
		rec := httptest.NewRecorder()
		newPlugin(true).setSessionCookie(rec, req, session, "https://chat.example.com")

		set := map[string]*http.Cookie{}
		dropped := map[string]*http.Cookie{}
		for _, c := range rec.Result().Cookies() {
			if c.MaxAge < 0 {
				if c.Domain != "" {
					t.Errorf("%s: deletion must target the host-only cookie, got Domain=%q", c.Name, c.Domain)
				}
				if set[c.Name] != nil {
					t.Errorf("%s: deletion must precede setting the new cookie", c.Name)
				}
				dropped[c.Name] = c
				continue
			}
			set[c.Name] = c
		}
		want := map[string]string{
			model.SessionCookieToken: "new-token",
			model.SessionCookieUser:  "user-1",
			model.SessionCookieCsrf:  "csrf-1",
		}
		for name, value := range want {
			c := set[name]
			if c == nil {
				t.Fatalf("%s not set", name)
			}
			if c.Value != value {
				t.Errorf("%s = %q, want %q", name, c.Value, value)
			}
			if c.Domain != "chat.example.com" {
				t.Errorf("%s Domain = %q, want chat.example.com", name, c.Domain)
			}
			if c.Path != "/" {
				t.Errorf("%s Path = %q, want /", name, c.Path)
			}
			if c.MaxAge <= 0 {
				t.Errorf("%s MaxAge = %d, want a persistent cookie", name, c.MaxAge)
			}
			if !c.Secure {
				t.Errorf("%s should be Secure on https", name)
			}
			if dropped[name] == nil {
				t.Errorf("%s: host-only copy not dropped", name)
			}
		}
		if !set[model.SessionCookieToken].HttpOnly {
			t.Error("MMAUTHTOKEN must be HttpOnly")
		}
		if !dropped[model.SessionCookieToken].HttpOnly {
			t.Error("MMAUTHTOKEN deletion cookie must preserve HttpOnly")
		}
		if dropped[model.SessionCookieToken].SameSite != http.SameSiteLaxMode {
			t.Error("MMAUTHTOKEN deletion cookie must preserve SameSite")
		}
		if set[model.SessionCookieCsrf].HttpOnly {
			t.Error("MMCSRF must be readable by the webapp")
		}
	})

	t.Run("host-only cookies when subdomains are off", func(t *testing.T) {
		rec := httptest.NewRecorder()
		newPlugin(false).setSessionCookie(rec, req, session, "https://chat.example.com")

		cookies := rec.Result().Cookies()
		if len(cookies) != 3 {
			t.Fatalf("got %d cookies, want 3 (no deletions)", len(cookies))
		}
		for _, c := range cookies {
			if c.Domain != "" {
				t.Errorf("%s Domain = %q, want host-only", c.Name, c.Domain)
			}
			if c.Path != "/" {
				t.Errorf("%s Path = %q, want /", c.Name, c.Path)
			}
			if c.MaxAge <= 0 {
				t.Errorf("%s MaxAge = %d, want a persistent cookie", c.Name, c.MaxAge)
			}
		}
	})

	t.Run("subpath with subdomain cookies", func(t *testing.T) {
		rec := httptest.NewRecorder()
		newPlugin(true).setSessionCookie(rec, req, session, "https://chat.example.com/mattermost")

		set := map[string]*http.Cookie{}
		var dropped int
		for _, c := range rec.Result().Cookies() {
			if c.MaxAge < 0 {
				if c.Domain != "" {
					t.Errorf("%s: deletion must target host-only cookie, got Domain=%q", c.Name, c.Domain)
				}
				if c.Path == "/mattermost" {
					dropped++
				}
				continue
			}
			set[c.Name] = c
		}
		if dropped != 3 {
			t.Errorf("got %d deletions at /mattermost, want 3", dropped)
		}
		for _, name := range []string{model.SessionCookieToken, model.SessionCookieUser, model.SessionCookieCsrf} {
			c := set[name]
			if c == nil {
				t.Fatalf("%s not set", name)
			}
			if c.Path != "/mattermost" {
				t.Errorf("%s Path = %q, want /mattermost", name, c.Path)
			}
			if c.Domain != "chat.example.com" {
				t.Errorf("%s Domain = %q, want chat.example.com", name, c.Domain)
			}
		}
	})
}

func TestGetCookiePath(t *testing.T) {
	tests := []struct {
		siteURL string
		want    string
	}{
		{"", "/"},
		{"https://chat.example.com", "/"},
		{"https://chat.example.com/", "/"},
		{"https://chat.example.com/mattermost", "/mattermost"},
		{"https://chat.example.com/mattermost/", "/mattermost"},
		{"https://chat.example.com/sub/path", "/sub/path"},
		{"http://localhost:8065/mm", "/mm"},
	}
	for _, tc := range tests {
		got := getCookiePath(tc.siteURL)
		if got != tc.want {
			t.Errorf("getCookiePath(%q) = %q, want %q", tc.siteURL, got, tc.want)
		}
	}
}

// quietAPI drops log calls, which plugintest.API would reject as unexpected.
type quietAPI struct{ *plugintest.API }

func (quietAPI) LogDebug(string, ...any) {}
func (quietAPI) LogInfo(string, ...any)  {}
func (quietAPI) LogWarn(string, ...any)  {}
func (quietAPI) LogError(string, ...any) {}

// newDiscoveryTestPlugin returns a plugin whose issuer answers discovery only while up is true; onRequest may be nil.
func newDiscoveryTestPlugin(t *testing.T, up *atomic.Bool, hits *atomic.Int32, onRequest func()) (*Plugin, string) {
	var issuer string

	t.Helper()

	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if onRequest != nil {
			onRequest()
		}
		if !up.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/auth",
			"token_endpoint":         issuer + "/token",
			"jwks_uri":               issuer + "/certs",
		})
	}))
	t.Cleanup(idp.Close)
	issuer = idp.URL

	api := &plugintest.API{}
	api.On("GetConfig").Return(&model.Config{ServiceSettings: model.ServiceSettings{SiteURL: model.NewPointer("https://mm.example.com")}})
	api.On("KVSetWithExpiry", mock.Anything, mock.Anything, mock.Anything).Return(nil)

	p := &Plugin{encryptionKey: "test-key", discoveryClient: idp.Client()}
	p.SetAPI(quietAPI{api})
	p.setConfiguration(&Configuration{Enable: true, IssuerURL: issuer, ClientID: "mattermost", ClientSecret: "secret", Scopes: "openid"})
	return p, issuer
}

func TestConnectRetriesFailedDiscovery(t *testing.T) {
	var up atomic.Bool
	var hits atomic.Int32
	p, issuer := newDiscoveryTestPlugin(t, &up, &hits, nil)
	if err := p.initOIDCProvider(); err == nil {
		t.Fatal("discovery succeeded while the issuer was down")
	}

	up.Store(true)
	rec := httptest.NewRecorder()
	p.handleOAuth2Connect(rec, httptest.NewRequest(http.MethodGet, "/oauth2/connect", nil))

	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), issuer+"/auth?") {
		t.Fatalf("got %d to %q, want a redirect to the issuer", rec.Code, rec.Header().Get("Location"))
	}
}

func TestConnectRetriesDiscoveryAtMostOncePerInterval(t *testing.T) {
	var up atomic.Bool
	var hits atomic.Int32
	p, _ := newDiscoveryTestPlugin(t, &up, &hits, nil)
	_ = p.initOIDCProvider()

	for range 3 {
		rec := httptest.NewRecorder()
		p.handleOAuth2Connect(rec, httptest.NewRequest(http.MethodGet, "/oauth2/connect", nil))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("got %d while the issuer is down, want 500", rec.Code)
		}
	}
	if got := hits.Load(); got != 2 {
		t.Errorf("issuer hit %d times, want 2: one failed discovery and one retry", got)
	}
}

func TestConnectDoesNotRetryInvalidConfiguration(t *testing.T) {
	var up atomic.Bool
	var hits atomic.Int32
	p, _ := newDiscoveryTestPlugin(t, &up, &hits, nil)
	up.Store(true)
	config := p.getConfiguration()
	config.ClientSecret = ""
	p.setConfiguration(config)

	rec := httptest.NewRecorder()
	p.handleOAuth2Connect(rec, httptest.NewRequest(http.MethodGet, "/oauth2/connect", nil))

	if rec.Code != http.StatusInternalServerError || hits.Load() != 0 {
		t.Fatalf("got %d after %d discovery calls, want 500 and none", rec.Code, hits.Load())
	}
}

func TestDiscoveryDiscardedWhenConfigurationChanges(t *testing.T) {
	var up atomic.Bool
	var hits atomic.Int32
	var p *Plugin
	p, _ = newDiscoveryTestPlugin(t, &up, &hits, func() {
		config := p.getConfiguration()
		config.ClientID = "rotated"
		p.setConfiguration(config)
	})
	up.Store(true)

	if err := p.initOIDCProvider(); err == nil || p.getOAuthConfig() != nil {
		t.Fatalf("got err=%v, provider set=%t; want the stale discovery discarded", err, p.getOAuthConfig() != nil)
	}
}

func TestOnConfigurationChangeDiscardsOldProviderOnInvalidConfig(t *testing.T) {
	var up atomic.Bool
	var hits atomic.Int32
	p, issuer := newDiscoveryTestPlugin(t, &up, &hits, nil)
	up.Store(true)

	// Successfully initialize provider with valid config.
	if err := p.initOIDCProvider(); err != nil {
		t.Fatalf("failed to initialize provider: %v", err)
	}
	if p.getOAuthConfig() == nil {
		t.Fatal("expected oauthConfig to be set")
	}

	// Mock LoadPluginConfiguration to return an invalid config (missing ClientSecret).
	invalidCfg := &Configuration{
		Enable:       true,
		IssuerURL:    issuer,
		ClientID:     "mattermost",
		ClientSecret: "", // invalid
		Scopes:       "openid",
	}
	rawAPI := p.API.(quietAPI).API
	rawAPI.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		dest := args.Get(0).(*Configuration)
		*dest = *invalidCfg
	}).Return(nil)

	if err := p.OnConfigurationChange(); err != nil {
		t.Fatalf("OnConfigurationChange returned unexpected error: %v", err)
	}

	// Provider state must be completely cleared.
	if p.getOAuthConfig() != nil || p.getOIDCProvider() != nil || p.getOIDCVerifier() != nil {
		t.Fatal("expected provider state to be discarded after invalid configuration change")
	}

	// Login attempt must fail fast with 500, not redirect to the old provider.
	rec := httptest.NewRecorder()
	p.handleOAuth2Connect(rec, httptest.NewRequest(http.MethodGet, "/oauth2/connect", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", rec.Code)
	}
}

func TestOnConfigurationChangeDiscardsOldProviderOnFailedDiscovery(t *testing.T) {
	var up atomic.Bool
	var hits atomic.Int32
	p, _ := newDiscoveryTestPlugin(t, &up, &hits, nil)
	up.Store(true)

	// Successfully initialize provider with initial config.
	if err := p.initOIDCProvider(); err != nil {
		t.Fatalf("failed to initialize provider: %v", err)
	}
	if p.getOAuthConfig() == nil {
		t.Fatal("expected oauthConfig to be set")
	}

	// Create a new IdP that is currently down.
	var newHits atomic.Int32
	var newUp atomic.Bool
	var newIssuer string
	newIdp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		newHits.Add(1)
		if !newUp.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 newIssuer,
			"authorization_endpoint": newIssuer + "/auth",
			"token_endpoint":         newIssuer + "/token",
			"jwks_uri":               newIssuer + "/certs",
		})
	}))
	t.Cleanup(newIdp.Close)
	newIssuer = newIdp.URL

	// Point discovery client to handle the new TLS server.
	p.discoveryClient = newIdp.Client()

	newCfg := &Configuration{
		Enable:       true,
		IssuerURL:    newIssuer,
		ClientID:     "mattermost",
		ClientSecret: "secret",
		Scopes:       "openid",
	}
	rawAPI := p.API.(quietAPI).API
	rawAPI.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		dest := args.Get(0).(*Configuration)
		*dest = *newCfg
	}).Return(nil)

	// Discovery should fail because newIdp is down.
	if err := p.OnConfigurationChange(); err != nil {
		t.Fatalf("OnConfigurationChange returned unexpected error: %v", err)
	}

	// Old provider must be discarded!
	if p.getOAuthConfig() != nil {
		t.Fatal("expected old oauthConfig to be discarded when new discovery fails")
	}

	// Now bring newIdp up and test that login retry discovers the NEW issuer, not the old one.
	newUp.Store(true)
	rec := httptest.NewRecorder()
	p.handleOAuth2Connect(rec, httptest.NewRequest(http.MethodGet, "/oauth2/connect", nil))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), newIssuer+"/auth?") {
		t.Fatalf("got %d to %q, want redirect to new issuer %s", rec.Code, rec.Header().Get("Location"), newIssuer)
	}
}

func TestOnConfigurationChangeDiscardsOldProviderOnDisable(t *testing.T) {
	var up atomic.Bool
	var hits atomic.Int32
	p, issuer := newDiscoveryTestPlugin(t, &up, &hits, nil)
	up.Store(true)

	if err := p.initOIDCProvider(); err != nil {
		t.Fatalf("failed to initialize provider: %v", err)
	}
	if p.getOAuthConfig() == nil {
		t.Fatal("expected oauthConfig to be set")
	}

	disabledCfg := &Configuration{
		Enable:       false,
		IssuerURL:    issuer,
		ClientID:     "mattermost",
		ClientSecret: "secret",
		Scopes:       "openid",
	}
	rawAPI := p.API.(quietAPI).API
	rawAPI.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		dest := args.Get(0).(*Configuration)
		*dest = *disabledCfg
	}).Return(nil)

	if err := p.OnConfigurationChange(); err != nil {
		t.Fatalf("OnConfigurationChange returned unexpected error: %v", err)
	}

	if p.getOAuthConfig() != nil {
		t.Fatal("expected oauthConfig to be nil after disabling plugin")
	}

	rec := httptest.NewRecorder()
	p.handleOAuth2Connect(rec, httptest.NewRequest(http.MethodGet, "/oauth2/connect", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got status %d, want 400 Bad Request", rec.Code)
	}
}

func TestOnDeactivateDiscardsProvider(t *testing.T) {
	var up atomic.Bool
	var hits atomic.Int32
	p, _ := newDiscoveryTestPlugin(t, &up, &hits, nil)
	up.Store(true)

	if err := p.initOIDCProvider(); err != nil {
		t.Fatalf("failed to initialize provider: %v", err)
	}
	if p.getOAuthConfig() == nil {
		t.Fatal("expected oauthConfig to be set")
	}

	if err := p.OnDeactivate(); err != nil {
		t.Fatalf("OnDeactivate returned unexpected error: %v", err)
	}

	if p.getOAuthConfig() != nil || p.getOIDCProvider() != nil || p.getOIDCVerifier() != nil {
		t.Fatal("expected provider state to be nil after deactivation")
	}
}

func TestPublicConfigEnableRequiresValidConfig(t *testing.T) {
	p := &Plugin{}

	// Case 1: Disabled
	p.setConfiguration(&Configuration{
		Enable: false,
	})
	rec := httptest.NewRecorder()
	p.handleGetPublicConfig(rec, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
	var resp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if resp["enable"] != false {
		t.Fatalf("expected enable=false when disabled, got %v", resp["enable"])
	}

	// Case 2: Enabled but invalid (missing ClientSecret, IssuerURL not https)
	p.setConfiguration(&Configuration{
		Enable:    true,
		IssuerURL: "http://not-https.com",
		ClientID:  "client",
	})
	rec = httptest.NewRecorder()
	p.handleGetPublicConfig(rec, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if resp["enable"] != false {
		t.Fatalf("expected enable=false when config is invalid, got %v", resp["enable"])
	}

	// Case 3: Enabled and valid
	p.setConfiguration(&Configuration{
		Enable:       true,
		IssuerURL:    "https://idp.example.com",
		ClientID:     "client",
		ClientSecret: "secret",
		Scopes:       "openid",
		ButtonText:   "SSO Login",
		ButtonColor:  "#123456",
	})
	rec = httptest.NewRecorder()
	p.handleGetPublicConfig(rec, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if resp["enable"] != true {
		t.Fatalf("expected enable=true when config is valid, got %v", resp["enable"])
	}
	if resp["button_text"] != "SSO Login" || resp["button_color"] != "#123456" {
		t.Fatalf("unexpected button attributes in public config: %v", resp)
	}
}

func TestOnActivateAndConfigChangeDoNotRedundantlyInitProvider(t *testing.T) {
	var up atomic.Bool
	var hits atomic.Int32
	p, issuer := newDiscoveryTestPlugin(t, &up, &hits, nil)
	up.Store(true)

	validCfg := Configuration{
		Enable:       true,
		IssuerURL:    issuer,
		ClientID:     "mattermost",
		ClientSecret: "secret",
		Scopes:       "openid",
	}

	rawAPI := p.API.(quietAPI).API
	rawAPI.On("KVGet", kvEncryptionKey).Return([]byte("test-key"), nil)
	rawAPI.On("GetPluginConfig").Return(map[string]any{"autolinkmode": AutoLinkModeOff})
	rawAPI.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		dest := args.Get(0).(*Configuration)
		*dest = validCfg
	}).Return(nil)

	// Step 1: Mattermost calls OnConfigurationChange before OnActivate on startup.
	if err := p.OnConfigurationChange(); err != nil {
		t.Fatalf("first OnConfigurationChange failed: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("discovery hits after first OnConfigurationChange = %d, want 1", got)
	}

	// Step 2: Mattermost calls OnActivate. Since provider is already initialized, hits should remain 1.
	if err := p.OnActivate(); err != nil {
		t.Fatalf("OnActivate failed: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("discovery hits after OnActivate = %d, want 1 (should not re-initialize)", got)
	}

	// Step 3: Mattermost broadcasts config change (e.g. saving server settings / PluginStates).
	// Configuration is unchanged, so hits should remain 1.
	if err := p.OnConfigurationChange(); err != nil {
		t.Fatalf("second OnConfigurationChange failed: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("discovery hits after unchanged OnConfigurationChange = %d, want 1 (should not re-initialize)", got)
	}

	// Step 4: If configuration actually changes (e.g. rotated client ID), discovery should run again.
	validCfg.ClientID = "mattermost-rotated"
	if err := p.OnConfigurationChange(); err != nil {
		t.Fatalf("third OnConfigurationChange failed: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("discovery hits after changed OnConfigurationChange = %d, want 2", got)
	}
}

func TestClientSecretEnvironmentLifecycle(t *testing.T) {
	t.Setenv(clientSecretEnvVar, "environment-secret")
	var up atomic.Bool
	var hits atomic.Int32
	p, issuer := newDiscoveryTestPlugin(t, &up, &hits, nil)
	up.Store(true)
	cfg := Configuration{Enable: true, IssuerURL: issuer, ClientID: "mattermost"}
	api := p.API.(quietAPI).API
	api.On("KVGet", kvEncryptionKey).Return([]byte("test-key"), nil)
	api.On("GetPluginConfig").Return(map[string]any{"autolinkmode": AutoLinkModeOff})
	api.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		*args.Get(0).(*Configuration) = cfg
	}).Return(nil)
	if err := p.OnConfigurationChange(); err != nil {
		t.Fatal(err)
	}
	if err := p.OnActivate(); err != nil {
		t.Fatal(err)
	}
	if got := p.getOAuthConfig(); got == nil || got.ClientSecret != "environment-secret" {
		t.Fatal("OAuth2 configuration did not use the environment secret")
	}
	if p.getConfiguration().ClientSecret != "" || cfg.ClientSecret != "" {
		t.Fatal("environment secret leaked into plugin settings")
	}
	rec := httptest.NewRecorder()
	p.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
	if strings.Contains(rec.Body.String(), "environment-secret") {
		t.Fatal("public configuration exposed the secret")
	}
	// Removing the environment variable (without a stored secret) invalidates the configuration on the next reload and fails closed.
	t.Setenv(clientSecretEnvVar, "")
	cfg.ButtonText = "Log in with SSO"
	if err := p.OnConfigurationChange(); err != nil {
		t.Fatal(err)
	}
	if p.getOAuthConfig() != nil {
		t.Fatal("missing environment secret retained the old OAuth2 configuration")
	}
	if hits.Load() != 1 {
		t.Fatalf("invalid settings triggered discovery: got %d calls, want 1", hits.Load())
	}
	// With the variable gone, the stored setting is used again.
	cfg.ClientSecret = "stored-secret"
	if err := p.OnConfigurationChange(); err != nil {
		t.Fatal(err)
	}
	if got := p.getOAuthConfig(); got == nil || got.ClientSecret != "stored-secret" {
		t.Fatal("OAuth2 configuration did not fall back to the stored secret")
	}
}

// TestGetOrCreateUserAutoLink covers the guard added for #48: auto-linking by email may only convert local email/password accounts.
// An account that is already linked to another login method must never be re-linked, while an account linked to this very subject must still be able to log in even when its KV mapping is gone.
func TestGetOrCreateUserAutoLink(t *testing.T) {
	const (
		subject = "idp-subject-1"
		userID  = "user-alice"
		email   = "alice@example.com"
	)
	kvKey := KVOIDCUserPrefix + subject
	info := &OIDCUserInfo{Subject: subject, Email: email, Username: "alice"}

	// newEnv returns a plugin where the subject has no KV mapping yet (first login with this subject) and GetUserByEmail finds an account as described by stored.
	newEnv := func(stored *model.User) (*Plugin, *plugintest.API) {
		api := &plugintest.API{}
		p := &Plugin{}
		p.SetAPI(quietAPI{api})
		p.setConfiguration(&Configuration{Enable: true, AutoLinkMode: AutoLinkModeLocal})
		api.On("KVGet", kvKey).Return(nil, nil)
		api.On("GetUserByEmail", email).Return(func(string) *model.User {
			u := *stored
			return &u
		}, nil)
		return p, api
	}

	linkCall := func() interface{} {
		return mock.MatchedBy(func(auth *model.UserAuth) bool {
			return auth != nil && auth.AuthService == AuthService &&
				auth.AuthData != nil && *auth.AuthData == subject
		})
	}

	t.Run("links legacy local account (empty auth service)", func(t *testing.T) {
		stored := &model.User{Id: userID, Email: email, Username: "alice"}
		p, api := newEnv(stored)
		api.On("UpdateUserAuth", userID, linkCall()).Return(&model.UserAuth{AuthService: AuthService, AuthData: model.NewPointer(subject)}, nil)
		api.On("KVSet", kvKey, []byte(userID)).Return(nil)

		user, err := p.getOrCreateUser(info, p.getConfiguration())
		require.NoError(t, err)
		require.Equal(t, userID, user.Id)
		api.AssertExpectations(t)
	})

	t.Run("links email/password account (auth service 'email')", func(t *testing.T) {
		// Core stores AuthService "email" on local password accounts; these are the migration target, so they must stay linkable.
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: model.UserAuthServiceEmail}
		p, api := newEnv(stored)
		api.On("UpdateUserAuth", userID, linkCall()).Return(&model.UserAuth{AuthService: AuthService, AuthData: model.NewPointer(subject)}, nil)
		api.On("KVSet", kvKey, []byte(userID)).Return(nil)

		user, err := p.getOrCreateUser(info, p.getConfiguration())
		require.NoError(t, err)
		require.Equal(t, userID, user.Id)
		api.AssertExpectations(t)
	})

	t.Run("re-linked password account survives the profile sync (#61)", func(t *testing.T) {
		id := model.NewId()
		stored := &model.User{
			Id: id, CreateAt: 1, UpdateAt: 1,
			Email: email, Username: "alice",
			AuthService: model.UserAuthServiceEmail,
			Password:    "0f29b8fd5ef3705b61444f610aef388e1314c8dcc37aa414b2f452f52d7813df",
		}
		p, api := newEnv(stored)
		api.On("UpdateUserAuth", id, linkCall()).Return(&model.UserAuth{AuthService: AuthService, AuthData: model.NewPointer(subject)}, nil)
		api.On("KVSet", kvKey, []byte(id)).Return(nil)
		api.On("UpdateUser", mock.Anything).Return(func(u *model.User) (*model.User, *model.AppError) {
			// mirror core, which validates the user before persisting it
			if err := u.IsValid(); err != nil {
				return nil, err
			}
			return u, nil
		})

		syncInfo := &OIDCUserInfo{Subject: subject, Email: email, Username: "alice", FirstName: "Alice"}
		user, err := p.getOrCreateUser(syncInfo, p.getConfiguration())
		require.NoError(t, err)
		require.Equal(t, id, user.Id)
		require.Equal(t, "Alice", user.FirstName)
		require.Empty(t, user.Password)
		api.AssertExpectations(t)
	})

	t.Run("refuses account linked to another auth service", func(t *testing.T) {
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: "ldap", AuthData: model.NewPointer("uid=alice,dc=example,dc=com")}
		p, api := newEnv(stored)

		user, err := p.getOrCreateUser(info, p.getConfiguration())
		require.Error(t, err)
		require.Nil(t, user)
		require.Contains(t, err.Error(), "already linked to another login")
		api.AssertNotCalled(t, "UpdateUserAuth", mock.Anything, mock.Anything)
		api.AssertNotCalled(t, "KVSet", mock.Anything, mock.Anything)
	})

	t.Run("refuses account linked to a different OIDC subject", func(t *testing.T) {
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: AuthService, AuthData: model.NewPointer("other-subject")}
		p, api := newEnv(stored)

		user, err := p.getOrCreateUser(info, p.getConfiguration())
		require.Error(t, err)
		require.Nil(t, user)
		require.Contains(t, err.Error(), "already linked to another login")
		api.AssertNotCalled(t, "UpdateUserAuth", mock.Anything, mock.Anything)
		api.AssertNotCalled(t, "KVSet", mock.Anything, mock.Anything)
	})

	t.Run("repairs mapping for account already linked to this subject", func(t *testing.T) {
		// The link succeeded back then but the KVSet failed; the same subject must not be locked out of its own account.
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: AuthService, AuthData: model.NewPointer(subject)}
		p, api := newEnv(stored)
		api.On("KVSet", kvKey, []byte(userID)).Return(nil)

		user, err := p.getOrCreateUser(info, p.getConfiguration())
		require.NoError(t, err)
		require.Equal(t, userID, user.Id)
		api.AssertNotCalled(t, "UpdateUserAuth", mock.Anything, mock.Anything)
		api.AssertExpectations(t)
	})

	t.Run("refuses new subject when auto-linking is disabled", func(t *testing.T) {
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: AuthService, AuthData: model.NewPointer("other-subject")}
		p, api := newEnv(stored)
		p.setConfiguration(&Configuration{Enable: true, AutoLinkByEmail: false})

		user, err := p.getOrCreateUser(info, p.getConfiguration())
		require.Error(t, err)
		require.Nil(t, user)
		require.Contains(t, err.Error(), "auto-linking is disabled")
		api.AssertNotCalled(t, "UpdateUserAuth", mock.Anything, mock.Anything)
		api.AssertNotCalled(t, "KVSet", mock.Anything, mock.Anything)
	})
}

// TestGetOrCreateUserAutoLinkModes covers which existing accounts a first login with an unknown subject may take over in each auto-link mode (#48, #51).
func TestGetOrCreateUserAutoLinkModes(t *testing.T) {
	const (
		subject = "idp-subject-1"
		userID  = "user-alice"
		email   = "alice@example.com"
	)
	kvKey := KVOIDCUserPrefix + subject
	info := &OIDCUserInfo{Subject: subject, Email: email, Username: "alice"}

	newEnv := func(config Configuration, stored *model.User) (*Plugin, *plugintest.API) {
		api := &plugintest.API{}
		p := &Plugin{}
		p.SetAPI(quietAPI{api})
		p.setConfiguration(&config)
		api.On("KVGet", kvKey).Return(nil, nil)
		api.On("GetUserByEmail", email).Return(func(string) *model.User {
			u := *stored
			return &u
		}, nil)
		return p, api
	}
	expectLink := func(api *plugintest.API) {
		api.On("UpdateUserAuth", userID, mock.MatchedBy(func(auth *model.UserAuth) bool {
			return auth != nil && auth.AuthService == AuthService && auth.AuthData != nil && *auth.AuthData == subject
		})).Return(&model.UserAuth{AuthService: AuthService, AuthData: model.NewPointer(subject)}, nil)
		api.On("KVSet", kvKey, []byte(userID)).Return(nil)
	}
	migrate := func(from string) Configuration {
		return Configuration{Enable: true, AutoLinkMode: AutoLinkModeMigrate, AutoLinkMigrateFrom: from}
	}

	t.Run("migrates selected login method", func(t *testing.T) {
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: "gitlab", AuthData: model.NewPointer("42")}
		p, api := newEnv(migrate("gitlab"), stored)
		expectLink(api)

		user, err := p.getOrCreateUser(info, p.getConfiguration())
		require.NoError(t, err)
		require.Equal(t, userID, user.Id)
		require.Equal(t, AuthService, user.AuthService)
		api.AssertExpectations(t)
		api.AssertNotCalled(t, "KVDelete", mock.Anything)
	})

	t.Run("still links local accounts while migrating", func(t *testing.T) {
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: model.UserAuthServiceEmail}
		p, api := newEnv(migrate("gitlab"), stored)
		expectLink(api)

		_, err := p.getOrCreateUser(info, p.getConfiguration())
		require.NoError(t, err)
		api.AssertExpectations(t)
	})

	refused := []struct {
		name   string
		config Configuration
		stored *model.User
	}{
		{"login method not selected", migrate("saml"), &model.User{AuthService: "gitlab", AuthData: model.NewPointer("42")}},
		{"other OIDC subject without explicit opt-in", migrate("gitlab,saml,ldap,openid,google,office365,magic_link"), &model.User{AuthService: AuthService, AuthData: model.NewPointer("other-subject")}},
		{"local mode refuses gitlab", Configuration{Enable: true, AutoLinkMode: AutoLinkModeLocal, AutoLinkMigrateFrom: "gitlab"}, &model.User{AuthService: "gitlab", AuthData: model.NewPointer("42")}},
	}
	for _, tt := range refused {
		t.Run("refuses: "+tt.name, func(t *testing.T) {
			stored := *tt.stored
			stored.Id, stored.Email, stored.Username = userID, email, "alice"
			p, api := newEnv(tt.config, &stored)

			user, err := p.getOrCreateUser(info, p.getConfiguration())
			require.Error(t, err)
			require.Nil(t, user)
			require.Contains(t, err.Error(), "already linked to another login")
			api.AssertNotCalled(t, "UpdateUserAuth", mock.Anything, mock.Anything)
			api.AssertNotCalled(t, "KVSet", mock.Anything, mock.Anything)
		})
	}

	t.Run("identity provider switch re-links and drops the old subject", func(t *testing.T) {
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: AuthService, AuthData: model.NewPointer("old-subject")}
		p, api := newEnv(migrate("oidc"), stored)
		expectLink(api)
		api.On("KVDelete", KVOIDCUserPrefix+"old-subject").Return(nil)

		_, err := p.getOrCreateUser(info, p.getConfiguration())
		require.NoError(t, err)
		api.AssertExpectations(t)
	})

	t.Run("off refuses local accounts", func(t *testing.T) {
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: model.UserAuthServiceEmail}
		p, api := newEnv(Configuration{Enable: true, AutoLinkMode: AutoLinkModeOff}, stored)

		_, err := p.getOrCreateUser(info, p.getConfiguration())
		require.ErrorContains(t, err, "auto-linking is disabled")
		api.AssertNotCalled(t, "UpdateUserAuth", mock.Anything, mock.Anything)
	})

	t.Run("refuses bot accounts", func(t *testing.T) {
		stored := &model.User{Id: userID, Email: email, Username: "alice", IsBot: true}
		p, api := newEnv(migrate("gitlab"), stored)

		_, err := p.getOrCreateUser(info, p.getConfiguration())
		require.ErrorContains(t, err, "already linked to another login")
		api.AssertNotCalled(t, "UpdateUserAuth", mock.Anything, mock.Anything)
	})

	t.Run("repairs mapping of this subject even when auto-linking is off", func(t *testing.T) {
		// REVIEW F-2: the subject is authoritative, so a lost KV mapping must not lock the user out.
		stored := &model.User{Id: userID, Email: email, Username: "alice", AuthService: AuthService, AuthData: model.NewPointer(subject)}
		p, api := newEnv(Configuration{Enable: true, AutoLinkMode: AutoLinkModeOff}, stored)
		api.On("KVSet", kvKey, []byte(userID)).Return(nil)

		user, err := p.getOrCreateUser(info, p.getConfiguration())
		require.NoError(t, err)
		require.Equal(t, userID, user.Id)
		api.AssertNotCalled(t, "UpdateUserAuth", mock.Anything, mock.Anything)
		api.AssertExpectations(t)
	})
}

// TestGetOrCreateUserStaleMapping covers a KV mapping whose account no longer belongs to the subject: it must not grant access any more.
func TestGetOrCreateUserStaleMapping(t *testing.T) {
	const (
		subject = "old-subject"
		userID  = "user-alice"
		email   = "alice@example.com"
	)
	kvKey := KVOIDCUserPrefix + subject
	info := &OIDCUserInfo{Subject: subject, Email: email, Username: "alice"}

	for name, moved := range map[string]*model.User{
		"re-linked to another subject":     {Id: userID, Email: email, AuthService: AuthService, AuthData: model.NewPointer("new-subject")},
		"moved to another login method":    {Id: userID, Email: email, AuthService: "ldap", AuthData: model.NewPointer("uid=alice")},
		"moved back to email and password": {Id: userID, Email: email, AuthService: model.UserAuthServiceEmail},
	} {
		t.Run(name, func(t *testing.T) {
			api := &plugintest.API{}
			p := &Plugin{}
			p.SetAPI(quietAPI{api})
			p.setConfiguration(&Configuration{Enable: true, AutoLinkMode: AutoLinkModeOff})
			api.On("KVGet", kvKey).Return([]byte(userID), nil)
			api.On("GetUser", userID).Return(moved, nil)
			api.On("KVDelete", kvKey).Return(nil)
			api.On("GetUserByEmail", email).Return(moved, nil)

			user, err := p.getOrCreateUser(info, p.getConfiguration())
			require.ErrorContains(t, err, "auto-linking is disabled")
			require.Nil(t, user)
			api.AssertExpectations(t)
			api.AssertNotCalled(t, "UpdateUserAuth", mock.Anything, mock.Anything)
		})
	}
}
