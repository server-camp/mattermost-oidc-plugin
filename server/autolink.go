package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/mattermost/mattermost/server/public/model"
)

// Values of the AutoLinkMode setting, which decides whether a first login with an
// unknown subject may take over an existing account that has the same email address.
const (
	// AutoLinkModeOff never links an existing account by email.
	AutoLinkModeOff = "off"
	// AutoLinkModeLocal links local email/password accounts only.
	AutoLinkModeLocal = "local"
	// AutoLinkModeMigrate additionally links accounts that log in through one of the
	// login methods selected in AutoLinkMigrateFrom.
	AutoLinkModeMigrate = "migrate"
)

// autoLinkSources lists the login methods an account can be migrated from, in the
// order the System Console shows them. AuthService itself is included on purpose:
// selecting it allows re-linking accounts of this plugin to a new subject, which is
// only needed after switching the identity provider.
var autoLinkSources = []string{
	model.UserAuthServiceGitlab,
	model.ServiceOpenid,
	model.ServiceGoogle,
	model.ServiceOffice365,
	model.UserAuthServiceSaml,
	model.UserAuthServiceLdap,
	model.UserAuthServiceMagicLink,
	AuthService,
}

// GetAutoLinkMode returns the effective auto-link mode. A configuration saved before
// AutoLinkMode existed derives it from the replaced AutoLinkByEmail setting, which
// only ever linked local accounts. Unknown values fail closed.
func (c *Configuration) GetAutoLinkMode() string {
	switch mode := strings.ToLower(strings.TrimSpace(c.AutoLinkMode)); mode {
	case AutoLinkModeOff, AutoLinkModeLocal, AutoLinkModeMigrate:
		return mode
	case "":
		if c.AutoLinkByEmail {
			return AutoLinkModeLocal
		}
		return AutoLinkModeOff
	default:
		return AutoLinkModeOff
	}
}

// GetAutoLinkMigrateFrom returns the known login methods selected in
// AutoLinkMigrateFrom, deduplicated and in the order of autoLinkSources.
func (c *Configuration) GetAutoLinkMigrateFrom() []string {
	selected := map[string]bool{}
	for _, part := range strings.Split(c.AutoLinkMigrateFrom, ",") {
		selected[strings.ToLower(strings.TrimSpace(part))] = true
	}
	var sources []string
	for _, source := range autoLinkSources {
		if selected[source] {
			sources = append(sources, source)
		}
	}
	return sources
}

// canAutoLink reports whether an existing account may be linked to a new subject
// because its email address matches. Bot and shared-channel (remote) accounts are
// never linked: they have no login of their own to migrate.
func (c *Configuration) canAutoLink(user *model.User) bool {
	if user.IsBot || user.IsRemote() {
		return false
	}
	switch c.GetAutoLinkMode() {
	case AutoLinkModeLocal:
		return isLocalAuthService(user.AuthService)
	case AutoLinkModeMigrate:
		return isLocalAuthService(user.AuthService) || slices.Contains(c.GetAutoLinkMigrateFrom(), user.AuthService)
	default:
		return false
	}
}

// isLocalAuthService reports whether authService denotes a local email/password account.
func isLocalAuthService(authService string) bool {
	return authService == "" || authService == model.UserAuthServiceEmail
}

// autoLinkWarnings describes auto-link settings an administrator should know about:
// values the plugin ignores and an active migration that trusts the email claim.
func (c *Configuration) autoLinkWarnings() []string {
	var warnings []string
	if mode := strings.ToLower(strings.TrimSpace(c.AutoLinkMode)); mode != "" && mode != c.GetAutoLinkMode() {
		warnings = append(warnings, fmt.Sprintf("unknown auto-link mode %q, auto-linking is disabled", c.AutoLinkMode))
	}
	for _, part := range strings.Split(c.AutoLinkMigrateFrom, ",") {
		if part = strings.ToLower(strings.TrimSpace(part)); part != "" && !slices.Contains(autoLinkSources, part) {
			warnings = append(warnings, fmt.Sprintf("unknown login method %q in auto-link migration sources is ignored", part))
		}
	}
	if c.GetAutoLinkMode() != AutoLinkModeMigrate {
		return warnings
	}
	sources := c.GetAutoLinkMigrateFrom()
	if len(sources) == 0 {
		return append(warnings, "auto-link mode is set to migrate but no login method is selected, only local accounts are linked")
	}
	warnings = append(warnings, fmt.Sprintf("auto-link migration is active for %s: accounts with a matching email are moved to OIDC, switch back to local once the migration is done", strings.Join(sources, ", ")))
	if slices.Contains(sources, AuthService) {
		warnings = append(warnings, "auto-link migration includes OIDC accounts: an account already linked to one subject is re-linked to any other subject with the same email")
	}
	return warnings
}

// migrateLegacyAutoLinkConfig stores the AutoLinkMode that the AutoLinkByEmail
// setting of older versions maps to, so the System Console shows the mode in effect.
// The mode is derived from the stored settings rather than the loaded configuration,
// which is empty when loading failed. The legacy setting is kept, so a downgrade to a
// version without AutoLinkMode keeps its behavior. A failure only affects the System
// Console: GetAutoLinkMode derives the same mode from the legacy setting.
func (p *Plugin) migrateLegacyAutoLinkConfig() {
	stored := p.API.GetPluginConfig()
	if stored == nil {
		return
	}
	modeKey, hasMode := findConfigKey(stored, "AutoLinkMode")
	if mode, _ := stored[modeKey].(string); strings.TrimSpace(mode) != "" {
		return
	}
	if !hasMode {
		modeKey = "autolinkmode" // the casing the System Console uses for plugin settings
	}

	mode := AutoLinkModeOff
	if legacyKey, ok := findConfigKey(stored, "AutoLinkByEmail"); ok {
		switch v := stored[legacyKey].(type) {
		case bool:
			if v {
				mode = AutoLinkModeLocal
			}
		case string:
			if strings.EqualFold(strings.TrimSpace(v), "true") {
				mode = AutoLinkModeLocal
			}
		}
	}
	stored[modeKey] = mode
	if err := p.API.SavePluginConfig(stored); err != nil {
		p.API.LogWarn("Failed to store the auto-link mode", "error", err.Error())
		return
	}
	p.API.LogInfo("Stored the auto-link mode derived from the previous setting", "auto_link_mode", mode)
}

// findConfigKey looks up a plugin setting case-insensitively: the System Console
// stores keys in lower case, while configuration files may use the declared casing.
func findConfigKey(config map[string]any, key string) (string, bool) {
	for k := range config {
		if strings.EqualFold(k, key) {
			return k, true
		}
	}
	return key, false
}
