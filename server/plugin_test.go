package main

import (
	"testing"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/mock"
)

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
