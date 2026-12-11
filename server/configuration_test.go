package main

import (
	"os"
	"testing"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/stretchr/testify/require"
)

func TestConfigurationIsValid(t *testing.T) {
	tests := []struct {
		name    string
		config  Configuration
		wantErr bool
	}{
		{
			name: "disabled plugin is always valid",
			config: Configuration{
				Enable: false,
			},
			wantErr: false,
		},
		{
			name: "valid full configuration",
			config: Configuration{
				Enable:       true,
				IssuerURL:    "https://idp.example.com/.well-known/openid-configuration",
				ClientID:     "my-client",
				ClientSecret: "my-secret",
				Scopes:       "openid profile email",
			},
			wantErr: false,
		},
		{
			name: "missing discovery endpoint",
			config: Configuration{
				Enable:       true,
				ClientID:     "my-client",
				ClientSecret: "my-secret",
				Scopes:       "openid profile email",
			},
			wantErr: true,
		},
		{
			name: "missing client ID",
			config: Configuration{
				Enable:       true,
				IssuerURL:    "https://idp.example.com/.well-known/openid-configuration",
				ClientSecret: "my-secret",
				Scopes:       "openid profile email",
			},
			wantErr: true,
		},
		{
			name: "missing client secret",
			config: Configuration{
				Enable:    true,
				IssuerURL: "https://idp.example.com/.well-known/openid-configuration",
				ClientID:  "my-client",
				Scopes:    "openid profile email",
			},
			wantErr: true,
		},
		{
			name: "missing openid scope",
			config: Configuration{
				Enable:       true,
				IssuerURL:    "https://idp.example.com/.well-known/openid-configuration",
				ClientID:     "my-client",
				ClientSecret: "my-secret",
				Scopes:       "profile email",
			},
			wantErr: true,
		},
		{
			name: "http discovery endpoint is rejected",
			config: Configuration{
				Enable:       true,
				IssuerURL:    "http://idp.example.com/.well-known/openid-configuration",
				ClientID:     "my-client",
				ClientSecret: "my-secret",
				Scopes:       "openid profile email",
			},
			wantErr: true,
		},
		{
			name: "only openid scope is sufficient",
			config: Configuration{
				Enable:       true,
				IssuerURL:    "https://idp.example.com/.well-known/openid-configuration",
				ClientID:     "my-client",
				ClientSecret: "my-secret",
				Scopes:       "openid",
			},
			wantErr: false,
		},
		{
			name: "require email verified without claim is invalid",
			config: Configuration{
				Enable:               true,
				IssuerURL:            "https://idp.example.com/.well-known/openid-configuration",
				ClientID:             "my-client",
				ClientSecret:         "my-secret",
				Scopes:               "openid profile email",
				RequireEmailVerified: true,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.IsValid()
			if (err != nil) != tt.wantErr {
				t.Errorf("IsValid() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestGetScopes(t *testing.T) {
	tests := []struct {
		name     string
		scopes   string
		expected []string
	}{
		{
			name:     "empty scopes returns defaults",
			scopes:   "",
			expected: []string{"openid", "profile", "email"},
		},
		{
			name:     "custom scopes are parsed",
			scopes:   "openid profile email groups",
			expected: []string{"openid", "profile", "email", "groups"},
		},
		{
			name:     "extra whitespace is handled",
			scopes:   "  openid   profile  ",
			expected: []string{"openid", "profile"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := Configuration{Scopes: tt.scopes}
			result := config.GetScopes()

			if len(result) != len(tt.expected) {
				t.Errorf("GetScopes() returned %d scopes, want %d", len(result), len(tt.expected))
				return
			}
			for i, s := range result {
				if s != tt.expected[i] {
					t.Errorf("GetScopes()[%d] = %q, want %q", i, s, tt.expected[i])
				}
			}
		})
	}
}

func TestSanitizeUsername(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "simple username",
			input:    "john.doe",
			expected: "john.doe",
		},
		{
			name:     "uppercase is lowered",
			input:    "John.Doe",
			expected: "john.doe",
		},
		{
			name:     "special characters replaced",
			input:    "john@doe!#",
			expected: "john_doe__",
		},
		{
			name:     "starts with number gets prefix",
			input:    "123user",
			expected: "u123user",
		},
		{
			name:     "short username gets padded",
			input:    "ab",
			expected: "ab_",
		},
		{
			name:     "very long username gets truncated",
			input:    "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01234567890",
			expected: "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
		},
		{
			name:     "spaces are replaced",
			input:    "john doe",
			expected: "john_doe",
		},
		{
			name:     "hyphens and underscores preserved",
			input:    "john-doe_123",
			expected: "john-doe_123",
		},
		{
			name:     "unicode characters replaced",
			input:    "müller",
			expected: "m_ller",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := sanitizeUsername(tt.input)
			if result != tt.expected {
				t.Errorf("sanitizeUsername(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestConfigurationClone(t *testing.T) {
	original := &Configuration{
		Enable:        true,
		IssuerURL:     "https://example.com",
		ClientID:      "test-id",
		ClientSecret:  "test-secret",
		PositionClaim: "position",
	}

	clone := original.Clone()

	// Modify clone
	clone.ClientID = "modified"
	clone.PositionClaim = "job_title"

	// Original should be unchanged
	if original.ClientID != "test-id" {
		t.Error("Clone modified the original configuration ClientID")
	}
	if original.PositionClaim != "position" {
		t.Error("Clone modified the original configuration PositionClaim")
	}
}

func TestClientSecretEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name, stored, envValue string
		envSet                 bool
		want                   string
		wantErr                bool
	}{
		{name: "stored secret", stored: "stored", want: "stored"},
		{name: "environment only", envSet: true, envValue: "from-env", want: "from-env"},
		{name: "environment overrides stored", stored: "stored", envSet: true, envValue: "from-env", want: "from-env"},
		{name: "empty environment falls back to stored", stored: "stored", envSet: true, want: "stored"},
		{name: "missing secret", wantErr: true},
		{name: "preserve secret whitespace", envSet: true, envValue: " secret\n", want: " secret\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.envSet {
				t.Setenv(clientSecretEnvVar, tc.envValue)
			} else {
				t.Setenv(clientSecretEnvVar, "")
				if err := os.Unsetenv(clientSecretEnvVar); err != nil {
					t.Fatal(err)
				}
			}
			cfg := Configuration{Enable: true, IssuerURL: "https://idp.example.com", ClientID: "client", ClientSecret: tc.stored}
			got, err := cfg.getClientSecret()
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("getClientSecret() = %q, %v, want %q, error %v", got, err, tc.want, tc.wantErr)
			}
			if err := cfg.IsValid(); (err != nil) != tc.wantErr {
				t.Fatalf("IsValid() = %v, want error %v", err, tc.wantErr)
			}
			if cfg.ClientSecret != tc.stored {
				t.Fatal("environment resolution changed the stored secret")
			}
		})
	}
	t.Setenv(clientSecretEnvVar, "")
	cfg := Configuration{IssuerURL: "https://idp.example.com", ClientID: "client"}
	if err := cfg.IsValid(); err != nil {
		t.Fatalf("disabled plugin rejected missing secret: %v", err)
	}
}

func TestGetAutoLinkMode(t *testing.T) {
	tests := []struct {
		name   string
		config Configuration
		want   string
	}{
		{"fresh install", Configuration{}, AutoLinkModeOff},
		{"legacy enabled maps to local, not migrate", Configuration{AutoLinkByEmail: true}, AutoLinkModeLocal},
		{"legacy disabled", Configuration{AutoLinkByEmail: false}, AutoLinkModeOff},
		{"mode wins over legacy", Configuration{AutoLinkMode: AutoLinkModeOff, AutoLinkByEmail: true}, AutoLinkModeOff},
		{"local", Configuration{AutoLinkMode: AutoLinkModeLocal}, AutoLinkModeLocal},
		{"migrate", Configuration{AutoLinkMode: AutoLinkModeMigrate}, AutoLinkModeMigrate},
		{"case and space tolerant", Configuration{AutoLinkMode: " Migrate "}, AutoLinkModeMigrate},
		{"unknown fails closed", Configuration{AutoLinkMode: "always", AutoLinkByEmail: true}, AutoLinkModeOff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.config.GetAutoLinkMode())
		})
	}
}

func TestGetAutoLinkMigrateFrom(t *testing.T) {
	tests := []struct {
		value string
		want  []string
	}{
		{"", nil},
		{"gitlab", []string{"gitlab"}},
		{" SAML , gitlab,,gitlab ", []string{"gitlab", "saml"}},
		{"oidc,ldap,unknown", []string{"ldap", "oidc"}},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			c := Configuration{AutoLinkMigrateFrom: tt.value}
			require.Equal(t, tt.want, c.GetAutoLinkMigrateFrom())
		})
	}
}

func TestCanAutoLink(t *testing.T) {
	services := []string{"", model.UserAuthServiceEmail, "gitlab", "saml", "ldap", "openid", AuthService}
	tests := []struct {
		name    string
		config  Configuration
		allowed []string
	}{
		{"off", Configuration{AutoLinkMode: AutoLinkModeOff, AutoLinkMigrateFrom: "gitlab"}, nil},
		{"local", Configuration{AutoLinkMode: AutoLinkModeLocal, AutoLinkMigrateFrom: "gitlab"}, []string{"", model.UserAuthServiceEmail}},
		{"legacy", Configuration{AutoLinkByEmail: true}, []string{"", model.UserAuthServiceEmail}},
		{"migrate without sources", Configuration{AutoLinkMode: AutoLinkModeMigrate}, []string{"", model.UserAuthServiceEmail}},
		{"migrate from gitlab", Configuration{AutoLinkMode: AutoLinkModeMigrate, AutoLinkMigrateFrom: "gitlab"}, []string{"", model.UserAuthServiceEmail, "gitlab"}},
		{"migrate from saml and ldap", Configuration{AutoLinkMode: AutoLinkModeMigrate, AutoLinkMigrateFrom: "saml,ldap"}, []string{"", model.UserAuthServiceEmail, "saml", "ldap"}},
		{"migrate from oidc (identity provider switch)", Configuration{AutoLinkMode: AutoLinkModeMigrate, AutoLinkMigrateFrom: "oidc"}, []string{"", model.UserAuthServiceEmail, AuthService}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, service := range services {
				want := false
				for _, a := range tt.allowed {
					want = want || a == service
				}
				require.Equal(t, want, tt.config.CanAutoLink(&model.User{AuthService: service}), "auth service %q", service)
			}
		})
	}

	t.Run("never bots or remote accounts", func(t *testing.T) {
		c := Configuration{AutoLinkMode: AutoLinkModeMigrate, AutoLinkMigrateFrom: "gitlab"}
		require.False(t, c.CanAutoLink(&model.User{IsBot: true}))
		require.False(t, c.CanAutoLink(&model.User{RemoteId: model.NewPointer("remote-1")}))
		require.False(t, c.CanAutoLink(&model.User{AuthService: "gitlab", RemoteId: model.NewPointer("remote-1")}))
	})
}

func TestAutoLinkWarnings(t *testing.T) {
	require.Empty(t, (&Configuration{}).autoLinkWarnings())
	require.Empty(t, (&Configuration{AutoLinkMode: AutoLinkModeLocal, AutoLinkMigrateFrom: "gitlab"}).autoLinkWarnings())

	warnings := (&Configuration{AutoLinkMode: "always"}).autoLinkWarnings()
	require.Len(t, warnings, 1)
	require.Contains(t, warnings[0], "unknown auto-link mode")

	warnings = (&Configuration{AutoLinkMode: AutoLinkModeMigrate}).autoLinkWarnings()
	require.Len(t, warnings, 1)
	require.Contains(t, warnings[0], "no login method is selected")

	warnings = (&Configuration{AutoLinkMode: AutoLinkModeMigrate, AutoLinkMigrateFrom: "gitlab,bogus"}).autoLinkWarnings()
	require.Len(t, warnings, 2)
	require.Contains(t, warnings[0], `"bogus"`)
	require.Contains(t, warnings[1], "migration is active for gitlab")

	warnings = (&Configuration{AutoLinkMode: AutoLinkModeMigrate, AutoLinkMigrateFrom: "oidc"}).autoLinkWarnings()
	require.Len(t, warnings, 2)
	require.Contains(t, warnings[1], "includes OIDC accounts")
}
