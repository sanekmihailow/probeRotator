package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/sanekmihailow/proberotator/pkg/acme"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/rotator"
)

// issuers
const (
	issuerCLI = "lego-cli" // run the lego binary installed next to proberotator
	issuerLib = "lego-lib" // lego compiled in, the fallback with a short provider list
)

// issuerOpts selects how certificates are issued.
type issuerOpts struct {
	Issuer string `long:"issuer" env:"PROBEROTATOR_ISSUER" choice:"lego-cli" choice:"lego-lib" default:"lego-cli" description:"lego-cli runs the lego binary, lego-lib uses lego compiled in as a fallback"`
	Lego   string `long:"lego" env:"PROBEROTATOR_LEGO" default:"lego" description:"lego v5 binary for the lego-cli issuer"`
}

// dnsChecker is what both issuers can tell about a dns provider before issuing. env holds
// the settings of a dns account, nil for the global environment.
type dnsChecker func(ctx context.Context, provider string, env map[string]string) error

// newIssuer makes the selected issuer and the check of its dns providers. Each issuer keeps
// its own acme account: lego-cli in <storage>/lego, lego-lib in <storage>/accounts.
func (o issuerOpts) newIssuer(conf *config.Config, storage string) (rotator.Issuer, dnsChecker) {
	if o.Issuer == issuerLib {
		lib := &acme.Lib{
			Email:                   conf.ACME.Email,
			Directory:               conf.ACME.Directory,
			KeyType:                 conf.ACME.KeyType,
			AccountDir:              filepath.Join(storage, "accounts"),
			Resolvers:               conf.DNS.Resolvers,
			DisablePropagationCheck: conf.DNS.DisablePropagationCheck,
		}
		return lib, func(_ context.Context, provider string, env map[string]string) error {
			_, err := acme.NewProviderWithEnv(provider, env)
			return err
		}
	}
	cli := &acme.CLI{
		Binary:                  o.Lego,
		Path:                    filepath.Join(storage, "lego"),
		Email:                   conf.ACME.Email,
		Directory:               conf.ACME.Directory,
		KeyType:                 conf.ACME.KeyType,
		Resolvers:               conf.DNS.Resolvers,
		DisablePropagationCheck: conf.DNS.DisablePropagationCheck,
		Debug:                   debug,
	}
	var versionErr error
	versionChecked := false
	return cli, func(ctx context.Context, provider string, env map[string]string) error {
		if !versionChecked {
			versionErr, versionChecked = cli.CheckVersion(ctx), true
			if versionErr != nil {
				return versionErr
			}
		}
		if versionErr != nil {
			return nil // already reported for the first provider
		}
		return cli.CheckProvider(ctx, provider, env)
	}
}

// checkProviders checks every dns provider the certificates use, so a missing binary or
// credentials fail at start and not months later at renewal time.
func checkProviders(ctx context.Context, check dnsChecker, certs []config.Certificate, dns config.DNS) error {
	var errs []error
	seen := map[string]bool{}
	for _, c := range certs {
		name, key := c.Provider(dns), c.Provider(dns)+"/"+c.DNSAccount
		if seen[key] {
			continue
		}
		seen[key] = true
		env, err := c.DNSEnv(dns)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := check(ctx, name, env); err != nil {
			if c.DNSAccount != "" {
				err = fmt.Errorf("dns account %s: %w", c.DNSAccount, err)
			}
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("dns providers are not ready: %w", err)
	}
	return nil
}
