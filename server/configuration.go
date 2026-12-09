package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
)

// clientSecretEnvVar is the fixed name of an environment variable of the Mattermost
// server process. When it is set to a non-empty value it overrides the ClientSecret
// setting, so the credential can be kept out of the plugin configuration entirely
// (e.g. injected from a Kubernetes Secret or a docker env file).
const clientSecretEnvVar = "MM_OIDC_CLIENT_SECRET"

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
	PositionClaim        string `json:"PositionClaim"`
	EmailVerifiedClaim   string `json:"EmailVerifiedClaim"`
	RequireEmailVerified bool   `json:"RequireEmailVerified"`
	AutoCreateAccounts   bool   `json:"AutoCreateAccounts"`
	AutoLinkMode         string `json:"AutoLinkMode"`
	AutoLinkMigrateFrom  string `json:"AutoLinkMigrateFrom"`
	AutoUpdateUsername   bool   `json:"AutoUpdateUsername"`
	DefaultTeam          string `json:"DefaultTeam"`

	// AutoLinkByEmail is the boolean setting replaced by AutoLinkMode. It is only
	// read to derive AutoLinkMode for configurations saved by older versions.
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

// getClientSecret resolves the secret without copying it into the saved settings:
// the MM_OIDC_CLIENT_SECRET environment variable wins when non-empty, otherwise the
// ClientSecret setting is used.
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
