package main

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/mattermost/mattermost/server/public/model"
)

// clientSecretEnvVar is the fixed name of an environment variable of the Mattermost server process.
// When it is set to a non-empty value it overrides the ClientSecret setting, so the credential can be kept out of the plugin configuration entirely (e.g. injected from a Kubernetes Secret or a docker env file).
const clientSecretEnvVar = "MM_OIDC_CLIENT_SECRET"

// See https://github.com/server-camp/mattermost-oidc-plugin/issues/51
const (
	// AutoLinkModeOff never links an existing account by email.
	AutoLinkModeOff = "off"
	// AutoLinkModeLocal links local email/password accounts only.
	AutoLinkModeLocal = "local"
	// AutoLinkModeMigrate additionally links accounts that log in through one of the login methods selected in AutoLinkMigrateFrom.
	AutoLinkModeMigrate = "migrate"
)

// autoLinkSources lists the login methods an account can be migrated from.
// AuthService itself is included on purpose: selecting it allows re-linking accounts of this plugin to a new subject, which is only needed after switching the identity provider.
var autoLinkSources = []string{
	model.UserAuthServiceGitlab,
	model.ServiceOpenid,
	model.ServiceGoogle,
	model.ServiceOffice365,
	model.UserAuthServiceSaml,
	model.UserAuthServiceLdap,
	model.UserAuthServiceMagicLink,
	AuthService, // oidc
}

// Configuration holds the plugin's settings from the System Console.
type Configuration struct {
	Enable               bool   `json:"Enable"`
	IssuerURL            string `json:"IssuerURL"`
	ClientID             string `json:"ClientID"`
	ClientSecret         string `json:"ClientSecret"`
	Scopes               string `json:"Scopes"`
	ButtonText           string `json:"ButtonText"`
	ButtonColor          string `json:"ButtonColor"`
	UsernameClaim        string `json:"UsernameClaim"`
	EmailClaim           string `json:"EmailClaim"`
	FirstNameClaim       string `json:"FirstNameClaim"`
	LastNameClaim        string `json:"LastNameClaim"`
	NameClaim            string `json:"NameClaim"`
	PositionClaim        string `json:"PositionClaim"`
	EmailVerifiedClaim   string `json:"EmailVerifiedClaim"`
	RequireEmailVerified bool   `json:"RequireEmailVerified"`
	AutoCreateAccounts   bool   `json:"AutoCreateAccounts"`
	AutoLinkMode         string `json:"AutoLinkMode"`
	AutoLinkMigrateFrom  string `json:"AutoLinkMigrateFrom"`
	AutoUpdateUsername   bool   `json:"AutoUpdateUsername"`
	DefaultTeam          string `json:"DefaultTeam"`

	// AutoLinkByEmail is the boolean setting replaced by AutoLinkMode.
	// It is only read to derive AutoLinkMode for configurations saved by older versions.
	AutoLinkByEmail bool `json:"AutoLinkByEmail"`
}

// IsValid checks that all required configuration fields are present.
func (c *Configuration) IsValid() error {
	if !c.Enable {
		return nil
	}

	if c.IssuerURL == "" {
		return fmt.Errorf("issuer URL is required")
	}
	if !strings.HasPrefix(c.IssuerURL, "https://") {
		return fmt.Errorf("issuer URL must use HTTPS")
	}
	if c.ClientID == "" {
		return fmt.Errorf("client ID is required")
	}
	if _, err := c.getClientSecret(); err != nil {
		return err
	}

	scopes := c.GetScopes()
	hasOpenID := slices.Contains(scopes, "openid")
	if !hasOpenID {
		return fmt.Errorf("scopes must include 'openid'")
	}
	if c.RequireEmailVerified && strings.TrimSpace(c.EmailVerifiedClaim) == "" {
		return fmt.Errorf("email verified claim is required when require email verified is enabled")
	}

	return nil
}

// getClientSecret resolves the secret without copying it into the saved settings: the MM_OIDC_CLIENT_SECRET environment variable wins when non-empty, otherwise the ClientSecret setting is used.
func (c *Configuration) getClientSecret() (string, error) {
	if secret := os.Getenv(clientSecretEnvVar); secret != "" {
		return secret, nil
	}
	if c.ClientSecret == "" {
		return "", fmt.Errorf("client secret is required")
	}
	return c.ClientSecret, nil
}

// GetScopes parses the space-separated scopes string into a slice.
func (c *Configuration) GetScopes() []string {
	if strings.TrimSpace(c.Scopes) == "" {
		return []string{"openid", "profile", "email"}
	}
	parts := strings.Fields(c.Scopes)
	var scopes []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			scopes = append(scopes, p)
		}
	}
	return scopes
}

// Clone returns a shallow copy of the configuration.
func (c *Configuration) Clone() *Configuration {
	cc := *c
	return &cc
}

// GetAutoLinkMode returns the effective auto-link mode for backward-compatibility purposes.
// A configuration saved before AutoLinkMode existed derives it from the replaced AutoLinkByEmail setting.
func (c *Configuration) GetAutoLinkMode() string {
	switch mode := strings.ToLower(strings.TrimSpace(c.AutoLinkMode)); mode {
	case AutoLinkModeOff, AutoLinkModeLocal, AutoLinkModeMigrate:
		return mode
	case "": // plugin.json has no default
		if c.AutoLinkByEmail {
			return AutoLinkModeLocal
		}
		return AutoLinkModeOff
	default:
		return AutoLinkModeOff
	}
}

// GetAutoLinkMigrateFrom returns the known login methods selected in AutoLinkMigrateFrom.
func (c *Configuration) GetAutoLinkMigrateFrom() []string {
	selected := map[string]bool{}
	for part := range strings.SplitSeq(c.AutoLinkMigrateFrom, ",") {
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

// CanAutoLink reports whether an existing account may be linked to a new subject because its email address matches.
// Bot and shared-channel (remote) accounts are never linked: they have no login of their own to migrate.
func (c *Configuration) CanAutoLink(user *model.User) bool {
	if user.IsBot || user.IsRemote() {
		return false
	}
	switch c.GetAutoLinkMode() {
	case AutoLinkModeLocal:
		return c.isLocalAuthService(user.AuthService)
	case AutoLinkModeMigrate:
		return c.isLocalAuthService(user.AuthService) || slices.Contains(c.GetAutoLinkMigrateFrom(), user.AuthService)
	default:
		return false
	}
}

// isLocalAuthService reports whether authService denotes a local email / password account.
func (c *Configuration) isLocalAuthService(authService string) bool {
	return authService == "" || authService == model.UserAuthServiceEmail
}

// autoLinkWarnings describes auto-link settings an administrator should know about:
// values the plugin ignores and an active migration that trusts the email claim.
func (c *Configuration) autoLinkWarnings() []string {
	var warnings []string
	if mode := strings.ToLower(strings.TrimSpace(c.AutoLinkMode)); mode != "" && mode != c.GetAutoLinkMode() {
		warnings = append(warnings, fmt.Sprintf("unknown auto-link mode %q, auto-linking is disabled", c.AutoLinkMode))
	}

	for part := range strings.SplitSeq(c.AutoLinkMigrateFrom, ",") {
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

// findConfigKey looks up a plugin setting case-insensitively: the System Console stores keys in lower case, while configuration files may use the declared casing.
func findConfigKey(config map[string]any, key string) (string, bool) {
	for k := range config {
		if strings.EqualFold(k, key) {
			return k, true
		}
	}
	return key, false
}
