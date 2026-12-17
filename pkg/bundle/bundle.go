// Package bundle holds an issued certificate together with its key and the helpers to inspect it.
package bundle

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Bundle is an issued certificate ready to be deployed.
type Bundle struct {
	Name        string    `json:"name"`
	Domains     []string  `json:"domains"`
	Cert        []byte    `json:"cert"`   // PEM full chain: leaf first, then intermediates
	Key         []byte    `json:"key"`    // PEM private key
	Issuer      []byte    `json:"issuer"` // PEM intermediates only, may be empty
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint"` // sha256 of the leaf DER, hex
}

// New builds a Bundle from PEM data, filling NotAfter and Fingerprint from the leaf certificate.
func New(name string, domains []string, cert, key, issuer []byte) (Bundle, error) {
	leaf, err := Leaf(cert)
	if err != nil {
		return Bundle{}, err
	}
	if len(key) == 0 {
		return Bundle{}, errors.New("empty private key")
	}
	return Bundle{
		Name:        name,
		Domains:     domains,
		Cert:        cert,
		Key:         key,
		Issuer:      issuer,
		NotAfter:    leaf.NotAfter,
		Fingerprint: fingerprint(leaf),
	}, nil
}

// Leaf parses the first certificate in a PEM blob.
func Leaf(certPEM []byte) (*x509.Certificate, error) {
	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no certificate found in pem data")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate: %w", err)
		}
		return cert, nil
	}
}

// Fingerprint returns the sha256 fingerprint of the first certificate in a PEM blob.
func Fingerprint(certPEM []byte) (string, error) {
	leaf, err := Leaf(certPEM)
	if err != nil {
		return "", err
	}
	return fingerprint(leaf), nil
}

// FingerprintOf returns the sha256 fingerprint of a parsed certificate, the same value as
// Bundle.Fingerprint.
func FingerprintOf(c *x509.Certificate) string { return fingerprint(c) }

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// DaysLeft returns whole days left until notAfter, rounded down; negative when already expired.
func DaysLeft(notAfter, now time.Time) int {
	d := notAfter.Sub(now)
	days := int(d / (24 * time.Hour))
	if d < 0 && d%(24*time.Hour) != 0 {
		days-- // floor for negative durations, so an expired cert never reports 0
	}
	return days
}

// SameDomains reports whether two domain lists contain the same names, ignoring order and case.
func SameDomains(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, d := range in {
			out = append(out, strings.ToLower(strings.TrimSpace(d)))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}
