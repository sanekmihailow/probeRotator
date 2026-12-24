package config

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/idna"
)

// domainsToASCII converts internationalized names in domains and probe_targets to punycode:
// neither blackbox_exporter nor dns resolves them otherwise. Names in ascii are left as they are.
func (c *Config) domainsToASCII() error {
	errs := make([]error, 0, 2*len(c.Certificates))
	for i := range c.Certificates {
		cert := &c.Certificates[i]
		where := fmt.Sprintf("certificates[%d] (%s)", i, cert.Name)
		errs = append(errs, convertAll(cert.Domains, where+" domains", domainToASCII),
			convertAll(cert.ProbeTargets, where+" probe_targets", targetToASCII))
	}
	return errors.Join(errs...)
}

// convertAll replaces every value in place, a value that can't be converted is kept and reported.
func convertAll(values []string, where string, convert func(string) (string, error)) error {
	var errs []error
	for i, v := range values {
		res, err := convert(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: invalid name %q: %w", where, v, err))
			continue
		}
		values[i] = res
	}
	return errors.Join(errs...)
}

// domainToASCII converts a domain, the wildcard label is kept.
func domainToASCII(domain string) (string, error) {
	if isASCII(domain) {
		return domain, nil
	}
	name, wildcard := strings.CutPrefix(strings.TrimSpace(domain), "*.")
	res, err := idna.Lookup.ToASCII(name)
	if err != nil {
		return "", fmt.Errorf("failed to convert to punycode: %w", err)
	}
	if wildcard {
		return "*." + res, nil
	}
	return res, nil
}

// targetToASCII converts the host of a probe target: host, host:port, host:port:ip or a url for http modules.
func targetToASCII(target string) (string, error) {
	prefix, rest := "", strings.TrimSpace(target)
	if i := strings.Index(rest, "://"); i >= 0 {
		prefix, rest = rest[:i+3], rest[i+3:]
	}
	suffix := ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest, suffix = rest[:i], rest[i:]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		prefix, rest = prefix+rest[:i+1], rest[i+1:]
	}
	if isASCII(rest) {
		return target, nil
	}
	if i := strings.Index(rest, ":"); i >= 0 {
		rest, suffix = rest[:i], rest[i:]+suffix
	}
	host, err := domainToASCII(rest)
	if err != nil {
		return "", err
	}
	return prefix + host + suffix, nil
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
