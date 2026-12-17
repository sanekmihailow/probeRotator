package config

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
)

// DNSAccount is a dns provider with its own credentials, for domains that live in another
// account than the one set by the global environment. Secrets stay in env vars: Env maps a
// lego variable to the name of the env var holding its value.
//
//	accounts:
//	  cf-client:
//	    provider: cloudflare
//	    env: {CF_DNS_API_TOKEN: CF_CLIENT_TOKEN}
type DNSAccount struct {
	Provider string            `yaml:"provider"` // lego provider code
	Env      map[string]string `yaml:"env"`      // lego variable -> env var with the value, for secrets
	Vars     map[string]string `yaml:"vars"`     // lego variable -> value, for settings that aren't secret
}

var envNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// Provider returns the dns provider for this certificate: the provider of its dns account,
// its own dns_provider, or dns.default_provider.
func (c Certificate) Provider(dns DNS) string {
	if c.DNSAccount != "" {
		return dns.Accounts[c.DNSAccount].Provider
	}
	if c.DNSProvider != "" {
		return c.DNSProvider
	}
	return dns.DefaultProvider
}

// DNSEnv returns the provider settings of the certificate's dns account, read from the
// environment, or nil when the certificate uses the global environment.
func (c Certificate) DNSEnv(dns DNS) (map[string]string, error) {
	if c.DNSAccount == "" {
		return nil, nil
	}
	acc, ok := dns.Accounts[c.DNSAccount]
	if !ok {
		return nil, fmt.Errorf("unknown dns account %q", c.DNSAccount)
	}
	return acc.Resolve(c.DNSAccount)
}

// Resolve reads the account's secrets from the environment and adds its plain values.
func (a DNSAccount) Resolve(name string) (map[string]string, error) {
	res := make(map[string]string, len(a.Env)+len(a.Vars))
	maps.Copy(res, a.Vars)
	var missing []string
	for _, legoVar := range slices.Sorted(maps.Keys(a.Env)) {
		v := os.Getenv(a.Env[legoVar])
		if v == "" {
			missing = append(missing, fmt.Sprintf("%s (for %s)", a.Env[legoVar], legoVar))
			continue
		}
		res[legoVar] = v
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("dns account %s: empty env vars %v", name, missing)
	}
	return res, nil
}

func (d DNS) validateAccounts() error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(d.Accounts)) {
		acc := d.Accounts[name]
		where := "dns.accounts." + name
		if !nameRe.MatchString(name) {
			errs = append(errs, fmt.Errorf("%s: name must match %s", where, nameRe))
		}
		if acc.Provider == "" {
			errs = append(errs, fmt.Errorf("%s: provider is required", where))
		}
		if len(acc.Env)+len(acc.Vars) == 0 {
			errs = append(errs, fmt.Errorf("%s: no env and no vars, the account would have no credentials", where))
		}
		for legoVar, src := range acc.Env {
			if !envNameRe.MatchString(legoVar) || !envNameRe.MatchString(src) {
				errs = append(errs, fmt.Errorf("%s: env %s: %s must map an env var name to an env var name", where, legoVar, src))
			}
			if _, dup := acc.Vars[legoVar]; dup {
				errs = append(errs, fmt.Errorf("%s: %s is set in both env and vars", where, legoVar))
			}
		}
		for legoVar := range acc.Vars {
			if !envNameRe.MatchString(legoVar) {
				errs = append(errs, fmt.Errorf("%s: vars: %q is not an env var name", where, legoVar))
			}
		}
	}
	return errors.Join(errs...)
}

func (c Certificate) validateDNS(where string, dns DNS) error {
	if c.DNSAccount == "" {
		if c.Provider(dns) == "" {
			return fmt.Errorf("%s: no dns_provider, dns_account or dns.default_provider", where)
		}
		return nil
	}
	if c.DNSProvider != "" {
		return fmt.Errorf("%s: dns_account and dns_provider are exclusive, the account names its provider", where)
	}
	if _, ok := dns.Accounts[c.DNSAccount]; !ok {
		return fmt.Errorf("%s: unknown dns_account %q", where, c.DNSAccount)
	}
	return nil
}
