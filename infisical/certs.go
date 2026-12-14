package infisical

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Certificates come from Infisical's certificate manager. It belongs to the
// organization, not to a project, so nothing but the login is needed to reach
// it. The Go SDK has no functions for it, so this calls the REST API with the
// SDK's access token.

// IssuedCertificate is a certificate the certificate manager signed. All
// three are PEM.
type IssuedCertificate struct {
	Certificate string // the certificate itself
	Chain       string // what the certificate manager returns as its chain
	IssuingCA   string // the authority that signed it
	ID          string
	Serial      string
}

// certAPI is the certificate manager's REST API. It is a struct so tests can
// point it at their own server.
type certAPI struct {
	baseURL string
	token   func() string
	http    *http.Client
}

// requestWait is how long to wait for a request the certificate manager did
// not answer at once.
var requestWait = 60 * time.Second

func (c *Client) certAPI() *certAPI {
	return &certAPI{
		baseURL: strings.TrimRight(c.siteURL, "/"),
		token:   c.sdk.Auth().GetAccessToken,
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

// CertProfile says where certificates are issued from: a certificate profile,
// used through an application it is attached to. The certificate manager
// only issues through an application, and the application is where a machine
// identity is given the right to issue.
type CertProfile struct {
	ApplicationID string
	ProfileID     string
}

// FindCertProfile looks up an application by name and the profile attached
// to it with the given slug.
func (c *Client) FindCertProfile(ctx context.Context, application, profileSlug string) (CertProfile, error) {
	return c.certAPI().findProfile(ctx, application, profileSlug)
}

// SignCertificate has the profile's certificate authority sign a certificate
// request (PEM, PKCS #10). The private key stays with the caller. ttl is a
// number and a unit, such as "24h" or "7d"; the profile's policy caps it.
func (c *Client) SignCertificate(ctx context.Context, profile CertProfile, csrPEM []byte, ttl string) (IssuedCertificate, error) {
	return c.certAPI().sign(ctx, profile, csrPEM, ttl)
}

// Issuer signs certificate requests through a certificate profile, used
// through the application it is attached to. The profile's policy decides
// what may be asked for, so each service should have its own. It satisfies
// mtls.Issuer.
type Issuer struct {
	Client  *Client
	Profile CertProfile
	TTL     string // "24h", "7d"; the policy caps it
}

// NewIssuer looks up the application by name and the profile, attached to
// it, by slug.
func (c *Client) NewIssuer(ctx context.Context, application, profileSlug, ttl string) (*Issuer, error) {
	profile, err := c.FindCertProfile(ctx, application, profileSlug)
	if err != nil {
		return nil, err
	}
	return &Issuer{Client: c, Profile: profile, TTL: ttl}, nil
}

// Sign returns the certificate and the authorities that came with it, as PEM.
func (i *Issuer) Sign(ctx context.Context, csrPEM []byte) (certPEM, authoritiesPEM []byte, err error) {
	issued, err := i.Client.SignCertificate(ctx, i.Profile, csrPEM, i.TTL)
	if err != nil {
		return nil, nil, err
	}
	return []byte(issued.Certificate), []byte(issued.Chain + "\n" + issued.IssuingCA), nil
}

func (a *certAPI) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.baseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token())
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var apiErr struct {
			Message string `json:"message"`
			Details any    `json:"details"`
		}
		_ = json.Unmarshal(raw, &apiErr)
		msg := apiErr.Message
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		if apiErr.Details != nil { // a refused request lists every policy rule it broke
			msg = fmt.Sprintf("%s: %v", msg, apiErr.Details)
		}
		return fmt.Errorf("infisical certificate manager: %s %s: %d: %s", method, path, res.StatusCode, msg)
	}
	return json.Unmarshal(raw, out)
}

func (a *certAPI) findProfile(ctx context.Context, application, slug string) (CertProfile, error) {
	var app struct {
		Application struct {
			ID string `json:"id"`
		} `json:"application"`
	}
	if err := a.do(ctx, http.MethodGet, "/api/v1/cert-manager/applications/by-name/"+url.PathEscape(application), nil, &app); err != nil {
		return CertProfile{}, fmt.Errorf("application %q (does it exist, and is this machine identity a member of it?): %w", application, err)
	}
	if app.Application.ID == "" {
		return CertProfile{}, fmt.Errorf("infisical certificate manager: no application %q", application)
	}
	var attached struct {
		Profiles []struct {
			ProfileID string `json:"profileId"`
			Slug      string `json:"profileSlug"`
		} `json:"profiles"`
	}
	if err := a.do(ctx, http.MethodGet, "/api/v1/cert-manager/applications/"+url.PathEscape(app.Application.ID)+"/profiles", nil, &attached); err != nil {
		return CertProfile{}, err
	}
	var slugs []string
	for _, p := range attached.Profiles {
		if p.Slug == slug {
			return CertProfile{ApplicationID: app.Application.ID, ProfileID: p.ProfileID}, nil
		}
		slugs = append(slugs, p.Slug)
	}
	return CertProfile{}, fmt.Errorf("infisical certificate manager: application %q has no certificate profile %q attached (it has %v)", application, slug, slugs)
}

type signedCertificate struct {
	Certificate string `json:"certificate"`
	IssuingCA   string `json:"issuingCaCertificate"`
	Chain       string `json:"certificateChain"`
	Serial      string `json:"serialNumber"`
	ID          string `json:"certificateId"`
}

func (a *certAPI) sign(ctx context.Context, profile CertProfile, csrPEM []byte, ttl string) (IssuedCertificate, error) {
	body := map[string]any{"profileId": profile.ProfileID, "applicationId": profile.ApplicationID, "csr": string(csrPEM)}
	if ttl != "" {
		body["attributes"] = map[string]any{"ttl": ttl}
	}
	var out struct {
		Certificate *signedCertificate `json:"certificate"`
		RequestID   string             `json:"certificateRequestId"`
		Status      string             `json:"status"`
		Message     string             `json:"message"`
	}
	if err := a.do(ctx, http.MethodPost, "/api/v1/cert-manager/certificates", body, &out); err != nil {
		return IssuedCertificate{}, err
	}
	if c := out.Certificate; c != nil && c.Certificate != "" {
		return IssuedCertificate{Certificate: c.Certificate, Chain: c.Chain, IssuingCA: c.IssuingCA, ID: c.ID, Serial: c.Serial}, nil
	}

	// Not issued at once. A service cannot wait for a person, so a request
	// held for approval is an error; anything else is given a short while.
	deadline := time.Now().Add(requestWait)
	status, message := out.Status, out.Message
	for {
		switch status {
		case "pending_approval":
			return IssuedCertificate{}, errors.New("infisical certificate manager: the profile holds requests for approval; a service needs one that issues at once")
		case "failed", "rejected":
			return IssuedCertificate{}, fmt.Errorf("infisical certificate manager: request %s: %s", status, message)
		}
		if out.RequestID == "" || time.Now().After(deadline) {
			return IssuedCertificate{}, fmt.Errorf("infisical certificate manager: certificate not issued (status %q)", status)
		}
		select {
		case <-ctx.Done():
			return IssuedCertificate{}, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		var req struct {
			Status      string  `json:"status"`
			Certificate *string `json:"certificate"`
			Chain       *string `json:"certificateChain"`
			ID          *string `json:"certificateId"`
			Serial      *string `json:"serialNumber"`
			Error       *string `json:"errorMessage"`
		}
		if err := a.do(ctx, http.MethodGet, "/api/v1/cert-manager/certificates/certificate-requests/"+url.PathEscape(out.RequestID), nil, &req); err != nil {
			return IssuedCertificate{}, err
		}
		if req.Certificate != nil && *req.Certificate != "" {
			issued := IssuedCertificate{Certificate: *req.Certificate}
			if req.Chain != nil {
				issued.Chain = *req.Chain
			}
			if req.ID != nil {
				issued.ID = *req.ID
			}
			if req.Serial != nil {
				issued.Serial = *req.Serial
			}
			return issued, nil
		}
		status, message = req.Status, ""
		if req.Error != nil {
			message = *req.Error
		}
	}
}
