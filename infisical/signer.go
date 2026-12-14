package infisical

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	infisical "github.com/infisical/go-sdk"
)

// KMSSigner is a crypto.Signer whose private key stays in Infisical KMS. Every
// Sign is a call to Infisical; only the public key is held here. It works
// wherever Go takes a crypto.Signer: x509.CreateCertificate, tls.Certificate.
type KMSSigner struct {
	client *Client
	keyID  string
	public crypto.PublicKey
}

// NewKMSSigner looks up the sign-verify key called keyName (made as
// "rsa-4096" or "ecc-nist-p256") and fetches its public key.
func (c *Client) NewKMSSigner(keyName string) (*KMSSigner, error) {
	keyID, err := c.KMSGetKey(keyName)
	if err != nil {
		return nil, fmt.Errorf("kms key %q: %w", keyName, err)
	}
	raw, err := c.KMSPublicKey(keyID)
	if err != nil {
		return nil, fmt.Errorf("kms key %q: public key: %w", keyName, err)
	}
	pub, err := parsePublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("kms key %q: public key: %w", keyName, err)
	}
	return &KMSSigner{client: c, keyID: keyID, public: pub}, nil
}

func (s *KMSSigner) Public() crypto.PublicKey { return s.public }

// Sign signs digest, which must already be hashed with opts.HashFunc().
func (s *KMSSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	alg, err := kmsAlgorithm(s.public, opts)
	if err != nil {
		return nil, err
	}
	return s.client.sdk.Kms().Signing().SignData(infisical.KmsSignDataOptions{
		KeyId:            s.keyID,
		Data:             base64.StdEncoding.EncodeToString(digest),
		SigningAlgorithm: alg,
		IsDigest:         true,
	})
}

func kmsAlgorithm(pub crypto.PublicKey, opts crypto.SignerOpts) (string, error) {
	var bits string
	switch opts.HashFunc() {
	case crypto.SHA256:
		bits = "256"
	case crypto.SHA384:
		bits = "384"
	case crypto.SHA512:
		bits = "512"
	default:
		return "", fmt.Errorf("kms signer: unsupported hash %v", opts.HashFunc())
	}
	switch pub.(type) {
	case *rsa.PublicKey:
		if _, pss := opts.(*rsa.PSSOptions); pss {
			return "RSASSA_PSS_SHA_" + bits, nil
		}
		return "RSASSA_PKCS1_V1_5_SHA_" + bits, nil
	case *ecdsa.PublicKey:
		return "ECDSA_SHA_" + bits, nil
	default:
		return "", fmt.Errorf("kms signer: unsupported key type %T", pub)
	}
}

// parsePublicKey accepts PEM or base64 DER, as SubjectPublicKeyInfo or PKCS #1.
func parsePublicKey(raw string) (crypto.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	var der []byte
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		der = block.Bytes
	} else {
		b, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return nil, errors.New("neither PEM nor base64")
		}
		der = b
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		return pub, nil
	}
	if pub, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return pub, nil
	}
	return nil, errors.New("not a SubjectPublicKeyInfo or PKCS #1 public key")
}
