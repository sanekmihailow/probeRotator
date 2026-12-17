// Package acme issues certificates over the dns-01 challenge with lego v5: CLI runs the lego
// binary (default), Lib uses lego compiled in (fallback).
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

var keyTypes = map[string]certcrypto.KeyType{
	"ec256": certcrypto.EC256, "ec384": certcrypto.EC384, "rsa2048": certcrypto.RSA2048, "rsa4096": certcrypto.RSA4096,
}

// Lib obtains certificates from an acme CA with lego compiled in. It is the fallback issuer,
// selected with PROBEROTATOR_ISSUER=lego-lib, and supports only the providers in providers.go.
type Lib struct {
	Email                   string
	Directory               string   // acme directory url
	KeyType                 string   // ec256, ec384, rsa2048 or rsa4096
	AccountDir              string   // where account keys and registrations are kept
	Resolvers               []string // recursive nameservers for the propagation check, optional
	DisablePropagationCheck bool     // trust the dns provider and skip waiting for the txt record

	HTTPClient  *http.Client                                                         // optional, lego's default when nil
	NewProvider func(name string, env map[string]string) (challenge.Provider, error) // optional, NewProviderWithEnv when nil
}

// Request describes a certificate to issue.
type Request struct {
	Name     string            // certificate name from the config
	Domains  []string          // first one becomes the common name
	Provider string            // dns provider name
	Account  string            // dns account name, for logs; empty for the global environment
	Env      map[string]string // provider settings of the dns account, nil for the global environment
}

// Issue obtains a new certificate for the request.
func (i *Lib) Issue(ctx context.Context, req Request) (bundle.Bundle, error) {
	if err := ctx.Err(); err != nil {
		return bundle.Bundle{}, err
	}
	keyType, ok := keyTypes[i.KeyType]
	if !ok {
		return bundle.Bundle{}, fmt.Errorf("unsupported key type %q", i.KeyType)
	}
	client, err := i.client(ctx)
	if err != nil {
		return bundle.Bundle{}, err
	}
	if err := i.setDNSProvider(client, req.Provider, req.Env); err != nil {
		return bundle.Bundle{}, err
	}

	log.Printf("[INFO] issuing certificate %s for %s via %s%s", req.Name, strings.Join(req.Domains, ","), req.Provider,
		accountNote(req.Account))
	res, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: req.Domains, Bundle: true, KeyType: keyType})
	if err != nil {
		return bundle.Bundle{}, fmt.Errorf("failed to obtain certificate %s: %w", req.Name, err)
	}
	b, err := bundle.New(req.Name, req.Domains, res.Certificate, res.PrivateKey, res.IssuerCertificate)
	if err != nil {
		return bundle.Bundle{}, fmt.Errorf("ca returned a bad certificate for %s: %w", req.Name, err)
	}
	log.Printf("[INFO] issued certificate %s, valid until %s", req.Name, b.NotAfter.Format("2006-01-02"))
	return b, nil
}

// client makes a lego client with a registered account, registering it on first use.
func (i *Lib) client(ctx context.Context) (*lego.Client, error) {
	user, err := i.loadAccount()
	if err != nil {
		return nil, err
	}
	cfg := lego.NewConfig(user)
	cfg.CADirURL = i.Directory
	if i.HTTPClient != nil {
		cfg.HTTPClient = i.HTTPClient
	}
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to make acme client for %s: %w", i.Directory, err)
	}
	if user.registration != nil && user.registration.Location != "" {
		return client, nil
	}
	reg, err := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return nil, fmt.Errorf("failed to register acme account %s: %w", i.Email, err)
	}
	user.registration = reg
	if err := i.saveRegistration(reg); err != nil {
		return nil, err
	}
	log.Printf("[INFO] registered acme account %s at %s", i.Email, i.Directory)
	return client, nil
}

func (i *Lib) setDNSProvider(client *lego.Client, name string, env map[string]string) error {
	mk := i.NewProvider
	if mk == nil {
		mk = NewProviderWithEnv
	}
	provider, err := mk(name, env)
	if err != nil {
		return err
	}
	var opts []dns01.ChallengeOption
	if i.DisablePropagationCheck {
		opts = append(opts, dns01.PropagationWait(0, true)) // replaces the dns lookup of the txt record with a no-op
	}
	if len(i.Resolvers) > 0 {
		// lego v5 keeps nameservers in a process-wide dns client
		dnsOpts := dns01.NewOptions()
		dnsOpts.RecursiveNameservers = i.Resolvers
		dns01.SetDefaultClient(dns01.NewClient(dnsOpts))
	}
	if err := client.Challenge.SetDNS01Provider(provider, opts...); err != nil {
		return fmt.Errorf("failed to set dns provider %s: %w", name, err)
	}
	return nil
}

// account implements registration.User.
type account struct {
	email        string
	key          crypto.Signer
	registration *legoacme.ExtendedAccount
}

func (a *account) GetEmail() string                           { return a.email }
func (a *account) GetRegistration() *legoacme.ExtendedAccount { return a.registration }
func (a *account) GetPrivateKey() crypto.Signer               { return a.key }

// accountPath returns <AccountDir>/<ca host>/<email>, so staging and production accounts never mix.
func (i *Lib) accountPath() (string, error) {
	u, err := url.Parse(i.Directory)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid acme directory %q", i.Directory)
	}
	email := filepath.Base(i.Email)
	if email != i.Email || i.Email == "" || strings.HasPrefix(email, ".") {
		return "", fmt.Errorf("invalid acme email %q", i.Email)
	}
	return filepath.Join(i.AccountDir, strings.ReplaceAll(u.Host, ":", "_"), email), nil
}

// loadAccount reads the account key and registration, making a new key when there is none.
func (i *Lib) loadAccount() (*account, error) {
	dir, err := i.accountPath()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to make account dir: %w", err)
	}
	key, err := loadOrCreateKey(filepath.Join(dir, "account.key"))
	if err != nil {
		return nil, err
	}
	acc := &account{email: i.Email, key: key}
	data, err := os.ReadFile(filepath.Join(dir, "account.json")) //nolint:gosec // path inside storage
	if errors.Is(err, os.ErrNotExist) {
		return acc, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read account registration: %w", err)
	}
	var reg legoacme.ExtendedAccount
	if err := json.Unmarshal(data, &reg); err != nil {
		return nil, fmt.Errorf("failed to decode account registration: %w", err)
	}
	acc.registration = &reg
	return acc, nil
}

func (i *Lib) saveRegistration(reg *legoacme.ExtendedAccount) error {
	dir, err := i.accountPath()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode account registration: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "account.json"), data, 0o600); err != nil {
		return fmt.Errorf("failed to save account registration: %w", err)
	}
	return nil
}

func loadOrCreateKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path inside storage
	if err == nil {
		key, parseErr := certcrypto.ParsePEMPrivateKey(data)
		if parseErr != nil {
			return nil, fmt.Errorf("failed to parse account key %s: %w", path, parseErr)
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("failed to read account key: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate account key: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to encode account key: %w", err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, fmt.Errorf("failed to save account key: %w", err)
	}
	return key, nil
}
