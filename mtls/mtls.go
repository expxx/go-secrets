// Package mtls is a service's own TLS identity on an internal network.
// The private key is made in memory at startup and never written anywhere;
// an Issuer (such as infisical.Issuer) signs a short-lived certificate for it,
// and both are replaced well before the certificate expires. The authority that
// signed it is also the one the service trusts its callers' certificates to
// come from.
package mtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// Issuer signs a certificate request. infisical.Issuer is one.
type Issuer interface {
	// Sign returns the certificate, and every authority certificate that came
	// with it, as PEM. The authorities may come in any order.
	Sign(ctx context.Context, csrPEM []byte) (certPEM, authoritiesPEM []byte, err error)
}

// Options say what certificate to ask for.
type Options struct {
	Name  string   // common name: the service's name, which callers are known by
	Hosts []string // DNS names and IP addresses this instance is reached at
}

type state struct {
	cert        tls.Certificate
	authorities *x509.CertPool
	bundle      []byte // the authorities, PEM
	notBefore   time.Time
	notAfter    time.Time
}

type Identity struct {
	issuer Issuer
	opts   Options
	cur    atomic.Pointer[state]
}

// New gets the first certificate. It fails if the certificate that comes back
// is not usable as asked: a wrong name, or not valid for both ends of a connection.
func New(ctx context.Context, issuer Issuer, opts Options) (*Identity, error) {
	id := &Identity{issuer: issuer, opts: opts}
	if err := id.renew(ctx); err != nil {
		return nil, err
	}
	return id, nil
}

var (
	oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidServerAuth  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidClientAuth  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
)

func (id *Identity) renew(ctx context.Context) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	// A service is a server to its callers and a client to the services it calls.
	usage, err := asn1.Marshal([]asn1.ObjectIdentifier{oidServerAuth, oidClientAuth})
	if err != nil {
		return err
	}
	tmpl := &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: id.opts.Name},
		ExtraExtensions: []pkix.Extension{{Id: oidExtKeyUsage, Value: usage}},
	}
	for _, h := range id.opts.Hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return err
	}
	certPEM, authPEM, err := id.issuer.Sign(ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	if err != nil {
		return fmt.Errorf("sign %s certificate: %w", id.opts.Name, err)
	}

	leaves := parse(certPEM)
	if len(leaves) == 0 {
		return errors.New("the issuer returned no certificate")
	}
	leaf := leaves[0]
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return errors.New("the issued certificate is for another key")
	}
	if leaf.Subject.CommonName != id.opts.Name {
		return fmt.Errorf("the issued certificate is named %q, not %q", leaf.Subject.CommonName, id.opts.Name)
	}

	// Every authority that came back is trusted to have signed our callers'
	// certificates. Those that are not self-signed are also sent along with
	// our certificate, for peers that know only the root.
	st := &state{authorities: x509.NewCertPool(), notBefore: leaf.NotBefore, notAfter: leaf.NotAfter}
	st.cert = tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	seen := map[string]bool{}
	for _, c := range append(leaves[1:], parse(authPEM)...) {
		if !c.IsCA || seen[string(c.Raw)] {
			continue
		}
		seen[string(c.Raw)] = true
		st.authorities.AddCert(c)
		st.bundle = append(st.bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		if string(c.RawSubject) != string(c.RawIssuer) {
			st.cert.Certificate = append(st.cert.Certificate, c.Raw)
		}
	}
	if len(seen) == 0 {
		return errors.New("the issuer returned no authority certificate")
	}
	for _, use := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: st.authorities, KeyUsages: []x509.ExtKeyUsage{use}}); err != nil {
			return fmt.Errorf("the issued certificate cannot be used as asked (check the certificate profile's policy allows server and client authentication): %w", err)
		}
	}
	id.cur.Store(st)
	slog.Info("TLS certificate issued", "name", id.opts.Name, "serial", leaf.SerialNumber.Text(16), "expires", leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func parse(pemBytes []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		if block, pemBytes = pem.Decode(pemBytes); block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// Run replaces the key and certificate once two thirds of the certificate's
// life has passed, until ctx ends. A failure is retried, sooner and sooner as
// expiry nears; the current certificate stays in use meanwhile.
func (id *Identity) Run(ctx context.Context) {
	for {
		st := id.cur.Load()
		at := st.notBefore.Add(st.notAfter.Sub(st.notBefore) * 2 / 3)
		wait := time.Until(at)
		for {
			if wait > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
			rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			err := id.renew(rctx)
			cancel()
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return
			}
			left := time.Until(st.notAfter)
			slog.Error("TLS certificate renewal failed", "err", err, "expires_in", left.Round(time.Second))
			wait = min(max(left/10, 10*time.Second), 10*time.Minute)
		}
	}
}

// NotAfter is when the current certificate expires.
func (id *Identity) NotAfter() time.Time { return id.cur.Load().notAfter }

// Authorities is the internal authority as PEM.
func (id *Identity) Authorities() []byte { return id.cur.Load().bundle }

// Server is the TLS configuration for a listener. With clients true, callers
// must present a certificate from the internal authority. clientCAs, if not
// nil, is used in place of the internal authority (the agent listener).
func (id *Identity) Server(clients bool, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		// Asked for on every connection, so a renewed certificate and
		// authority are picked up without a restart.
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			st := id.cur.Load()
			cfg := &tls.Config{
				MinVersion:   tls.VersionTLS13,
				NextProtos:   []string{"h2", "http/1.1"},
				Certificates: []tls.Certificate{st.cert},
			}
			if clients {
				cfg.ClientAuth = tls.RequireAndVerifyClientCert
				cfg.ClientCAs = st.authorities
				if clientCAs != nil {
					cfg.ClientCAs = clientCAs
				}
			}
			return cfg, nil
		},
	}
}

// Dial returns a dial function for http.Transport.DialTLSContext, for
// calling another internal service as this one. Each connection is made with
// the certificate and authority current at that moment, and the server's
// certificate is checked against the host being dialled in the usual way.
// protos are the protocols to offer, such as "h2" and "http/1.1".
func (id *Identity) Dial(protos ...string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		st := id.cur.Load()
		d := tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 10 * time.Second},
			Config: &tls.Config{
				MinVersion: tls.VersionTLS13, ServerName: host, RootCAs: st.authorities,
				Certificates: []tls.Certificate{st.cert}, NextProtos: protos,
			},
		}
		return d.DialContext(ctx, network, addr)
	}
}

// Client is an HTTP client for calling another internal service as this one:
// it presents this service's certificate and checks the server's against the
// internal authority.
func (id *Identity) Client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialTLSContext:    id.Dial("h2", "http/1.1"),
		ForceAttemptHTTP2: true,
		IdleConnTimeout:   90 * time.Second,
	}}
}
