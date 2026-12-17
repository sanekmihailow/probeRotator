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

	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

// keystore types
const (
	keystorePKCS12       = "pkcs12"        // aes-256 and sha-256, java 8u301+, 11.0.12+, 17+
	keystorePKCS12Legacy = "pkcs12-legacy" // rc2 and 3des, for older jvms
	keystoreJKS          = "jks"           // java keystore
)

// keystore modes
const (
	keystoreMerge   = "merge"   // replace only our alias in the existing keystore, keep every other entry
	keystoreReplace = "replace" // write a keystore with our entry only, the whole file is replaced
)

// keystoreSpec says how to pack the bundle into a java keystore.
type keystoreSpec struct {
	kind     string
	mode     string
	alias    string // empty means the certificate name
	password string
}

// aliasFor returns the alias of the bundle's entry.
func (k keystoreSpec) aliasFor(b bundle.Bundle) string {
	if k.alias != "" {
		return k.alias
	}
	return b.Name
}

// encode packs the private key and the full chain into a keystore. In merge mode existing is
// the current keystore file, nil when there is none yet.
func (k keystoreSpec) encode(b bundle.Bundle, existing []byte) ([]byte, error) {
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
		return k.encodeJKS(key, chain, k.aliasFor(b), existing)
	}
	return nil, fmt.Errorf("unknown keystore type %q", k.kind)
}

// encodeJKS puts the entry under alias. Other entries of an existing keystore are kept as they
// are: private keys stay encrypted with their own passwords, only the store password is needed.
func (k keystoreSpec) encodeJKS(key crypto.PrivateKey, chain []*x509.Certificate, alias string, existing []byte) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to encode private key: %w", err)
	}
	entry := keystore.PrivateKeyEntry{CreationTime: time.Now().UTC(), PrivateKey: der}
	for _, c := range chain {
		entry.CertificateChain = append(entry.CertificateChain, keystore.Certificate{Type: "X509", Content: c.Raw})
	}
	ks := keystore.New()
	if k.mode == keystoreMerge && len(existing) > 0 {
		if err := ks.Load(bytes.NewReader(existing), []byte(k.password)); err != nil {
			return nil, fmt.Errorf("failed to open the existing jks (wrong password, or not a jks file), left untouched: %w", err)
		}
		ks.DeleteEntry(alias)
	}
	if err := ks.SetPrivateKeyEntry(alias, entry, []byte(k.password)); err != nil {
		return nil, fmt.Errorf("failed to add key to jks: %w", err)
	}
	var buf bytes.Buffer
	if err := ks.Store(&buf, []byte(k.password)); err != nil {
		return nil, fmt.Errorf("failed to encode jks: %w", err)
	}
	return buf.Bytes(), nil
}

// fingerprint returns the fingerprint of the leaf certificate stored under alias, a pkcs12
// keystore has a single entry and no alias.
func (k keystoreSpec) fingerprint(data []byte, alias string) (string, error) {
	if k.kind == keystoreJKS {
		ks := keystore.New()
		if err := ks.Load(bytes.NewReader(data), []byte(k.password)); err != nil {
			return "", fmt.Errorf("failed to load jks: %w", err)
		}
		chain, err := ks.GetPrivateKeyEntryCertificateChain(alias)
		if err != nil {
			return "", fmt.Errorf("no key %q in jks: %w", alias, err)
		}
		if len(chain) == 0 {
			return "", errors.New("jks entry has no certificate")
		}
		leaf, err := x509.ParseCertificate(chain[0].Content)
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
