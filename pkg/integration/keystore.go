package integration

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/pavlo-v-chernykh/keystore-go/v4"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/itvolga/proberotator/pkg/bundle"
)

// keystore types
const (
	keystorePKCS12       = "pkcs12"        // aes-256 and sha-256, java 8u301+, 11.0.12+, 17+
	keystorePKCS12Legacy = "pkcs12-legacy" // rc2 and 3des, for older jvms
	keystoreJKS          = "jks"           // java keystore
)

// keystoreSpec says how to pack the bundle into a java keystore.
type keystoreSpec struct {
	kind     string
	alias    string
	password string
}

// encode packs the private key and the full chain into a keystore.
func (k keystoreSpec) encode(b bundle.Bundle) ([]byte, error) {
	chain, err := parseChain(b.Cert)
	if err != nil {
		return nil, err
	}
	key, err := parseKey(b.Key)
	if err != nil {
		return nil, err
	}
	switch k.kind {
	case keystorePKCS12, keystorePKCS12Legacy:
		enc := pkcs12.Modern
		if k.kind == keystorePKCS12Legacy {
			enc = pkcs12.LegacyRC2
		}
		data, err := enc.Encode(key, chain[0], chain[1:], k.password)
		if err != nil {
			return nil, fmt.Errorf("failed to encode pkcs12: %w", err)
		}
		return data, nil
	case keystoreJKS:
		return k.encodeJKS(key, chain)
	}
	return nil, fmt.Errorf("unknown keystore type %q", k.kind)
}

func (k keystoreSpec) encodeJKS(key crypto.PrivateKey, chain []*x509.Certificate) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to encode private key: %w", err)
	}
	entry := keystore.PrivateKeyEntry{CreationTime: time.Now().UTC(), PrivateKey: der}
	for _, c := range chain {
		entry.CertificateChain = append(entry.CertificateChain, keystore.Certificate{Type: "X509", Content: c.Raw})
	}
	ks := keystore.New()
	if err := ks.SetPrivateKeyEntry(k.alias, entry, []byte(k.password)); err != nil {
		return nil, fmt.Errorf("failed to add key to jks: %w", err)
	}
	var buf bytes.Buffer
	if err := ks.Store(&buf, []byte(k.password)); err != nil {
		return nil, fmt.Errorf("failed to encode jks: %w", err)
	}
	return buf.Bytes(), nil
}

// fingerprint returns the fingerprint of the leaf certificate stored in a keystore.
func (k keystoreSpec) fingerprint(data []byte) (string, error) {
	if k.kind == keystoreJKS {
		ks := keystore.New()
		if err := ks.Load(bytes.NewReader(data), []byte(k.password)); err != nil {
			return "", fmt.Errorf("failed to load jks: %w", err)
		}
		entry, err := ks.GetPrivateKeyEntry(k.alias, []byte(k.password))
		if err != nil {
			return "", fmt.Errorf("no key %q in jks: %w", k.alias, err)
		}
		if len(entry.CertificateChain) == 0 {
			return "", errors.New("jks entry has no certificate")
		}
		leaf, err := x509.ParseCertificate(entry.CertificateChain[0].Content)
		if err != nil {
			return "", fmt.Errorf("failed to parse jks certificate: %w", err)
		}
		return bundle.FingerprintOf(leaf), nil
	}
	_, leaf, _, err := pkcs12.DecodeChain(data, k.password)
	if err != nil {
		return "", fmt.Errorf("failed to decode pkcs12: %w", err)
	}
	return bundle.FingerprintOf(leaf), nil
}

// parseChain parses every certificate of a pem blob, leaf first.
func parseChain(certPEM []byte) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate: %w", err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, errors.New("no certificate in pem data")
	}
	return chain, nil
}

// parseKey parses a pem private key in pkcs8, sec1 (ec) or pkcs1 (rsa) form.
func parseKey(keyPEM []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("no private key in pem data")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("unsupported private key %q", block.Type)
}
