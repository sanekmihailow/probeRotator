package acme

import (
	"fmt"
	"slices"
	"strings"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/exec"
	"github.com/go-acme/lego/v4/providers/dns/selectel"
	"github.com/go-acme/lego/v4/providers/dns/selectelv2"
)

// providers lists the supported lego dns providers by their lego names. Each one reads its
// credentials from env vars, see https://go-acme.github.io/lego/dns/<name>/.
// The list is explicit on purpose: lego's registry of all providers pulls hundreds of
// cloud sdk modules into the binary. Adding a provider is one line here.
var providers = map[string]func() (challenge.Provider, error){
	"cloudflare": func() (challenge.Provider, error) { return cloudflare.NewDNSProvider() }, // CF_DNS_API_TOKEN
	"selectel":   func() (challenge.Provider, error) { return selectel.NewDNSProvider() },   // SELECTEL_API_TOKEN
	"selectelv2": func() (challenge.Provider, error) { return selectelv2.NewDNSProvider() }, // SELECTELV2_USERNAME, ...
	"exec":       func() (challenge.Provider, error) { return exec.NewDNSProvider() },       // EXEC_PATH, any custom script
}

// NewProvider makes a dns provider by its lego name. It fails when the provider is not
// supported or its credentials are missing in env.
func NewProvider(name string) (challenge.Provider, error) {
	mk, ok := providers[name]
	if !ok {
		return nil, fmt.Errorf("unsupported dns provider %q, supported: %s", name, strings.Join(Providers(), ", "))
	}
	p, err := mk()
	if err != nil {
		return nil, fmt.Errorf("failed to init dns provider %s: %w", name, err)
	}
	return p, nil
}

// Providers returns the names of supported dns providers, sorted.
func Providers() []string {
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
