package probe

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Target is a parsed probe target.
type Target struct {
	Address  string // where to connect: host:port, ip:port or a url
	Hostname string // name to ask the certificate for when Address is an ip, empty otherwise
}

// ParseTarget parses a probe target. "host:port:ip" works as in curl --resolve: connect to the
// ip and ask for the certificate of host, an ipv6 address may be in brackets. Any other form,
// such as host:port or a url, goes to the probe as it is.
func ParseTarget(s string) (Target, error) {
	plain := Target{Address: s}
	if strings.Contains(s, "://") || strings.HasPrefix(s, "[") || net.ParseIP(s) != nil {
		return plain, nil
	}
	parts := strings.SplitN(s, ":", 3)
	if len(parts) < 3 {
		return plain, nil
	}
	host, port, addr := parts[0], parts[1], parts[2]
	if n, err := strconv.ParseUint(port, 10, 16); host == "" || err != nil || n == 0 {
		return Target{}, fmt.Errorf("probe target %q is not host:port or host:port:ip", s)
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		addr = addr[1 : len(addr)-1]
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return Target{}, fmt.Errorf("probe target %q: %q is not an ip address", s, addr)
	}
	return Target{Address: net.JoinHostPort(ip.String(), port), Hostname: host}, nil
}

var chainNamesRe = regexp.MustCompile(`(?m)^probe_ssl_last_chain_info\{.*\bsubjectalternative="([^"]*)"`)

// foreignNames returns the names of the served certificate when it is not valid for hostname,
// empty when it is or when blackbox doesn't report the names.
func foreignNames(body []byte, hostname string) string {
	m := chainNamesRe.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	names := string(m[1])
	cert := x509.Certificate{DNSNames: strings.Split(names, ",")}
	if cert.VerifyHostname(hostname) == nil {
		return ""
	}
	return names
}
