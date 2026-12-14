package mtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// authority is a stand-in certificate manager: a root, an intermediate that
// signs, and knobs for the ways an issued certificate can be wrong.
type authority struct {
	root, inter *x509.Certificate
	interKey    *ecdsa.PrivateKey
	life        time.Duration
	usages      []x509.ExtKeyUsage
	rename      string
	fail        atomic.Bool
	issued      atomic.Int32
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	make := func(name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		tmpl := &x509.Certificate{
			SerialNumber: serial, Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert, key
	}
	a := &authority{life: time.Hour, usages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	root, rootKey := make("root "+t.Name(), nil, nil)
	a.root = root
	a.inter, a.interKey = make("intermediate "+t.Name(), root, rootKey)
	return a
}

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func (a *authority) Sign(_ context.Context, csrPEM []byte) ([]byte, []byte, error) {
	if a.fail.Load() {
		return nil, nil, errors.New("certificate manager is down")
	}
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, err
	}
	subject := csr.Subject
	if a.rename != "" {
		subject.CommonName = a.rename
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial, Subject: subject, DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses,
		NotBefore: time.Now(), NotAfter: time.Now().Add(a.life),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: a.usages,
	}, a.inter, csr.PublicKey, a.interKey)
	if err != nil {
		return nil, nil, err
	}
	a.issued.Add(1)
	// Leaf, then the chain as a certificate manager might send it: with the
	// issuing authority repeated.
	chain := append(append(pemOf(a.inter), pemOf(a.root)...), pemOf(a.inter)...)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), chain, nil
}

var hosts = []string{"localhost", "127.0.0.1"}

func TestMutualTLS(t *testing.T) {
	a := newAuthority(t)
	ctx := context.Background()
	fleet, err := New(ctx, a, Options{Name: "fleet", Hosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	peer, err := New(ctx, a, Options{Name: "scheduler", Hosts: hosts})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	srv.TLS = fleet.Server(true, nil)
	srv.StartTLS()
	defer srv.Close()

	as := func(id *Identity) *http.Transport { return &http.Transport{DialTLSContext: id.Dial("http/1.1")} }
	get := func(tr *http.Transport) (string, error) {
		client := &http.Client{Transport: tr}
		defer client.CloseIdleConnections()
		res, err := client.Get(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return string(body), nil
	}

	if who, err := get(as(peer)); err != nil || who != "scheduler" {
		t.Fatalf("a caller from the same authority: %q %v", who, err)
	}

	// A caller that knows only the root still builds a path: the intermediate is sent along.
	roots := x509.NewCertPool()
	roots.AddCert(a.root)
	cert := peer.cur.Load().cert
	if _, err := get(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert}}}); err != nil {
		t.Fatalf("a caller that trusts only the root: %v", err)
	}

	if _, err := get(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}); err == nil {
		t.Fatal("a caller with no certificate was served")
	}
	stranger, err := New(ctx, newAuthority(t), Options{Name: "scheduler", Hosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := get(as(stranger)); err == nil {
		t.Fatal("a caller from another authority was served")
	}

	// And the client side refuses a server from another authority, or under another name.
	other := httptest.NewUnstartedServer(http.NotFoundHandler())
	other.TLS = stranger.Server(false, nil)
	other.StartTLS()
	defer other.Close()
	client := &http.Client{Transport: as(peer)}
	if _, err := client.Get(other.URL); err == nil {
		t.Fatal("a server from another authority was trusted")
	}
	narrow, err := New(ctx, a, Options{Name: "fleet", Hosts: []string{"elsewhere.internal"}})
	if err != nil {
		t.Fatal(err)
	}
	wrongName := httptest.NewUnstartedServer(http.NotFoundHandler())
	wrongName.TLS = narrow.Server(false, nil)
	wrongName.StartTLS()
	defer wrongName.Close()
	if _, err := client.Get(wrongName.URL); err == nil {
		t.Fatal("a server certificate for another host name was trusted (dialled by address)")
	}
	if _, err := client.Get(strings.Replace(wrongName.URL, "127.0.0.1", "localhost", 1)); err == nil {
		t.Fatal("a server certificate for another host name was trusted (dialled by name)")
	}
}

func TestRefusesUnusableCertificates(t *testing.T) {
	ctx := context.Background()
	a := newAuthority(t)
	a.rename = "api"
	if _, err := New(ctx, a, Options{Name: "fleet", Hosts: hosts}); err == nil {
		t.Error("a certificate under another name was accepted")
	}
	a = newAuthority(t)
	a.usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if _, err := New(ctx, a, Options{Name: "fleet", Hosts: hosts}); err == nil {
		t.Error("a certificate that cannot be used as a client was accepted")
	}
	a = newAuthority(t)
	a.fail.Store(true)
	if _, err := New(ctx, a, Options{Name: "fleet", Hosts: hosts}); err == nil {
		t.Error("startup went ahead with no certificate")
	}
}

func TestRenews(t *testing.T) {
	a := newAuthority(t)
	a.life = 3 * time.Second // renewed after 2
	id, err := New(context.Background(), a, Options{Name: "fleet", Hosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	first := id.cur.Load()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = id.Server(false, nil)
	srv.StartTLS()
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go id.Run(ctx)

	deadline := time.Now().Add(10 * time.Second)
	for a.issued.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the certificate was not renewed")
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	second := id.cur.Load()
	if second == first || !second.notAfter.After(first.notAfter) {
		t.Fatal("renewal did not replace the certificate")
	}
	if first.cert.PrivateKey.(*ecdsa.PrivateKey).Equal(second.cert.PrivateKey) {
		t.Fatal("renewal kept the old key")
	}

	// The running listener serves the new certificate to new connections.
	roots := x509.NewCertPool()
	roots.AddCert(a.root)
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	served := conn.ConnectionState().PeerCertificates[0]
	conn.Close()
	if served.SerialNumber.Cmp(second.cert.Leaf.SerialNumber) != 0 {
		t.Fatal("the listener still serves the old certificate")
	}

	// A failed renewal keeps the current certificate and is tried again.
	a.fail.Store(true)
	time.Sleep(2500 * time.Millisecond)
	if id.cur.Load() != second && a.issued.Load() == 2 {
		t.Fatal("a failed renewal changed the certificate")
	}
}
