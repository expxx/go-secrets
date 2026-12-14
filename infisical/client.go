// Package infisical reads secrets, uses KMS keys and has certificates signed
// in Infisical, through one machine identity logged in with Universal Auth.
//
// Make a Client with Connect, or use the package-level functions after
// ConnectFromEnv, which keep one Client for the whole process.
package infisical

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	sdk "github.com/infisical/go-sdk"
)

// Settings are how to reach and log in to Infisical, and which projects to use.
type Settings struct {
	SiteURL      string
	ClientID     string
	ClientSecret string
	SECProjectID string // where secrets are read from
	KMSProjectID string // where KMS keys are looked up and made
	OrgSlug      string // optional: a sub-organization to log in to
}

// SettingsFromEnv reads INFISICAL_URL, INFISICAL_CLIENT_ID,
// INFISICAL_CLIENT_SECRET, INFISICAL_SEC_PROJECT_ID,
// INFISICAL_KMS_PROJECT_ID and, optionally, INFISICAL_SUBORG_ID. It reports
// every one that is missing.
func SettingsFromEnv() (Settings, error) {
	var missing []string
	need := func(key string) string {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			missing = append(missing, key)
		}
		return v
	}
	s := Settings{
		SiteURL:      need("INFISICAL_URL"),
		ClientID:     need("INFISICAL_CLIENT_ID"),
		ClientSecret: need("INFISICAL_CLIENT_SECRET"),
		SECProjectID: need("INFISICAL_SEC_PROJECT_ID"),
		KMSProjectID: need("INFISICAL_KMS_PROJECT_ID"),
		OrgSlug:      strings.TrimSpace(os.Getenv("INFISICAL_SUBORG_ID")),
	}
	if len(missing) > 0 {
		return Settings{}, fmt.Errorf("infisical: missing %s", strings.Join(missing, ", "))
	}
	return s, nil
}

// Client is a logged-in connection that reads secrets from one environment
// ("dev", "staging", "prod") of the secrets project.
type Client struct {
	sdk         sdk.InfisicalClientInterface
	environment string
	secProject  string
	kmsProject  string
	siteURL     string
}

// Connect logs in with s and reads secrets from env from then on. The SDK
// renews the access token by itself until ctx ends, so ctx should last as
// long as the Client is used: not a request's context.
func Connect(ctx context.Context, env string, s Settings) (*Client, error) {
	client := sdk.NewInfisicalClient(ctx, sdk.Config{SiteUrl: s.SiteURL})

	var auth sdk.AuthInterface = client.Auth()
	if s.OrgSlug != "" {
		auth = auth.WithOrganizationSlug(s.OrgSlug)
	}
	if _, err := auth.UniversalAuthLogin(s.ClientID, s.ClientSecret); err != nil {
		return nil, fmt.Errorf("infisical login: %w", err)
	}
	return New(env, s, client), nil
}

// New wraps an SDK client that is already logged in. Tests can pass their own.
func New(env string, s Settings, client sdk.InfisicalClientInterface) *Client {
	return &Client{
		sdk:         client,
		environment: env,
		secProject:  s.SECProjectID,
		kmsProject:  s.KMSProjectID,
		siteURL:     s.SiteURL,
	}
}

// Environment is the environment secrets are read from.
func (c *Client) Environment() string { return c.environment }

// SDK is the underlying client, for what this package does not cover.
func (c *Client) SDK() sdk.InfisicalClientInterface { return c.sdk }

// ErrNotConnected is returned by the package-level functions before
// ConnectFromEnv or SetDefault.
var ErrNotConnected = errors.New("infisical: not connected")
