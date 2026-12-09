package main

import (
	"testing"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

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
				require.Equal(t, want, tt.config.canAutoLink(&model.User{AuthService: service}), "auth service %q", service)
			}
		})
	}

	t.Run("never bots or remote accounts", func(t *testing.T) {
		c := Configuration{AutoLinkMode: AutoLinkModeMigrate, AutoLinkMigrateFrom: "gitlab"}
		require.False(t, c.canAutoLink(&model.User{IsBot: true}))
		require.False(t, c.canAutoLink(&model.User{RemoteId: model.NewPointer("remote-1")}))
		require.False(t, c.canAutoLink(&model.User{AuthService: "gitlab", RemoteId: model.NewPointer("remote-1")}))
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

func TestMigrateLegacyAutoLinkConfig(t *testing.T) {
	tests := []struct {
		name    string
		stored  map[string]any
		want    map[string]any // nil: nothing is saved
		saveErr bool
	}{
		{
			name:   "legacy enabled becomes local, legacy key is kept for downgrades",
			stored: map[string]any{"enable": true, "autolinkbyemail": true},
			want:   map[string]any{"enable": true, "autolinkbyemail": true, "autolinkmode": AutoLinkModeLocal},
		},
		{
			name:   "legacy disabled becomes off",
			stored: map[string]any{"autolinkbyemail": false},
			want:   map[string]any{"autolinkbyemail": false, "autolinkmode": AutoLinkModeOff},
		},
		{
			name:   "legacy string value from a hand-edited config",
			stored: map[string]any{"autolinkbyemail": " TRUE "},
			want:   map[string]any{"autolinkbyemail": " TRUE ", "autolinkmode": AutoLinkModeLocal},
		},
		{
			name:   "declared casing without mode key",
			stored: map[string]any{"AutoLinkByEmail": true},
			want:   map[string]any{"AutoLinkByEmail": true, "autolinkmode": AutoLinkModeLocal},
		},
		{
			name:   "declared casing with empty mode key",
			stored: map[string]any{"AutoLinkByEmail": true, "AutoLinkMode": ""},
			want:   map[string]any{"AutoLinkByEmail": true, "AutoLinkMode": AutoLinkModeLocal},
		},
		{
			name:   "fresh install gets off",
			stored: map[string]any{"enable": false},
			want:   map[string]any{"enable": false, "autolinkmode": AutoLinkModeOff},
		},
		{
			name:   "already migrated",
			stored: map[string]any{"autolinkmode": AutoLinkModeMigrate, "autolinkbyemail": true},
		},
		{
			name:    "save failure is tolerated",
			stored:  map[string]any{"autolinkbyemail": true},
			want:    map[string]any{"autolinkbyemail": true, "autolinkmode": AutoLinkModeLocal},
			saveErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &plugintest.API{}
			p := &Plugin{}
			p.SetAPI(quietAPI{api})
			// The loaded configuration is deliberately empty (as after a failed load): only the stored settings count.
			p.setConfiguration(&Configuration{})
			api.On("GetPluginConfig").Return(tt.stored)
			if tt.want != nil {
				var err *model.AppError
				if tt.saveErr {
					err = model.NewAppError("SavePluginConfig", "test", nil, "", 500)
				}
				api.On("SavePluginConfig", tt.want).Return(err)
			}

			p.migrateLegacyAutoLinkConfig()

			api.AssertExpectations(t)
			if tt.want == nil {
				api.AssertNotCalled(t, "SavePluginConfig", mock.Anything)
			}
		})
	}
}

// TestGetOrCreateUserAutoLinkModes covers which existing accounts a first login
// with an unknown subject may take over in each auto-link mode (#48, #51).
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

// TestGetOrCreateUserStaleMapping covers a KV mapping whose account no longer
// belongs to the subject: it must not grant access any more.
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
