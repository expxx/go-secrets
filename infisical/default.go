package infisical

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"

	sdkerrors "github.com/infisical/go-sdk/packages/errors"
)

// The process-wide Client the package-level functions use.
var (
	std     atomic.Pointer[Client]
	connect sync.Mutex
)

// ConnectFromEnv logs in with SettingsFromEnv and makes that the Client the
// package-level functions use, reading secrets from env. Calls after the
// first successful one do nothing. ctx should last as long as the process
// (see Connect).
func ConnectFromEnv(ctx context.Context, env string) error {
	connect.Lock()
	defer connect.Unlock()
	if std.Load() != nil {
		return nil
	}
	s, err := SettingsFromEnv()
	if err != nil {
		return err
	}
	c, err := Connect(ctx, env, s)
	if err != nil {
		return err
	}
	std.Store(c)
	return nil
}

// SetDefault makes c the Client the package-level functions use.
func SetDefault(c *Client) { std.Store(c) }

// Default is the Client the package-level functions use, or nil.
func Default() *Client { return std.Load() }

func def() (*Client, error) {
	if c := std.Load(); c != nil {
		return c, nil
	}
	return nil, ErrNotConnected
}

func GetSecret(secretName, secretPath string) (string, error) {
	c, err := def()
	if err != nil {
		return "", err
	}
	return c.GetSecret(secretName, secretPath)
}

func KMSGetKey(keyName string) (string, error) {
	c, err := def()
	if err != nil {
		return "", err
	}
	return c.KMSGetKey(keyName)
}

func KMSEncrypt(keyID, data string) (string, error) {
	c, err := def()
	if err != nil {
		return "", err
	}
	return c.KMSEncrypt(keyID, data)
}

func KMSDecrypt(keyID, ciphertext string) (string, error) {
	c, err := def()
	if err != nil {
		return "", err
	}
	return c.KMSDecrypt(keyID, ciphertext)
}

func KMSCreateKey(name, description string) (string, error) {
	c, err := def()
	if err != nil {
		return "", err
	}
	return c.KMSCreateKey(name, description)
}

func KMSDeleteKey(keyID string) error {
	c, err := def()
	if err != nil {
		return err
	}
	return c.KMSDeleteKey(keyID)
}

func NewKMSSigner(keyName string) (*KMSSigner, error) {
	c, err := def()
	if err != nil {
		return nil, err
	}
	return c.NewKMSSigner(keyName)
}

func NewIssuer(ctx context.Context, application, profileSlug, ttl string) (*Issuer, error) {
	c, err := def()
	if err != nil {
		return nil, err
	}
	return c.NewIssuer(ctx, application, profileSlug, ttl)
}

func KMSSign(keyID, data string) (string, error) {
	c, err := def()
	if err != nil {
		return "", err
	}
	return c.KMSSign(keyID, data)
}

func KMSVerify(keyID, data, signature string) (bool, error) {
	c, err := def()
	if err != nil {
		return false, err
	}
	return c.KMSVerify(keyID, data, signature)
}

func KMSPublicKey(keyID string) (string, error) {
	c, err := def()
	if err != nil {
		return "", err
	}
	return c.KMSPublicKey(keyID)
}

func FindCertProfile(ctx context.Context, application, profileSlug string) (CertProfile, error) {
	c, err := def()
	if err != nil {
		return CertProfile{}, err
	}
	return c.FindCertProfile(ctx, application, profileSlug)
}

func SignCertificate(ctx context.Context, profile CertProfile, csrPEM []byte, ttl string) (IssuedCertificate, error) {
	c, err := def()
	if err != nil {
		return IssuedCertificate{}, err
	}
	return c.SignCertificate(ctx, profile, csrPEM, ttl)
}

// StatusCode is the HTTP status of an Infisical API error, or 0 for any
// other error (no answer at all, for one).
func StatusCode(err error) int {
	var apiErr *sdkerrors.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

// IsNotFound says whether Infisical answered that the secret or key does not exist.
func IsNotFound(err error) bool { return StatusCode(err) == http.StatusNotFound }
