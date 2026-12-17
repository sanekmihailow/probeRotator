package acme

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/providers/dns/cloudflare"
	"github.com/go-acme/lego/v5/providers/dns/exec"
	"github.com/go-acme/lego/v5/providers/dns/selectel"
	"github.com/go-acme/lego/v5/providers/dns/selectelv2"
)

// providerDef makes a lego dns provider from env vars. prefixes are the env var prefixes the
// provider reads, they are cleared while a dns account's provider is made.
type providerDef struct {
	make     func() (challenge.Provider, error)
	prefixes []string
}

// providers lists the supported lego dns providers by their lego names. Each one reads its
// credentials from env vars, see https://go-acme.github.io/lego/dns/<name>/.
// The list is explicit on purpose: lego's registry of all providers pulls hundreds of
// cloud sdk modules into the binary. Adding a provider is one entry here.
var providers = map[string]providerDef{
	"cloudflare": {make: func() (challenge.Provider, error) { return cloudflare.NewDNSProvider() }, // CF_DNS_API_TOKEN
		prefixes: []string{"CF_", "CLOUDFLARE_"}},
	"selectel": {make: func() (challenge.Provider, error) { return selectel.NewDNSProvider() }, // SELECTEL_API_TOKEN
		prefixes: []string{"SELECTEL_"}},
	"selectelv2": {make: func() (challenge.Provider, error) { return selectelv2.NewDNSProvider() }, // SELECTELV2_USERNAME, ...
		prefixes: []string{"SELECTELV2_"}},
	"exec": {make: func() (challenge.Provider, error) { return exec.NewDNSProvider() }, // EXEC_PATH, any custom script
		prefixes: []string{"EXEC_"}},
}

// envMu serializes the env swaps of dns accounts: lego providers read os env vars when made.
var envMu sync.Mutex

// NewProvider makes a dns provider by its lego name from the global environment. It fails
// when the provider is not supported or its credentials are missing.
func NewProvider(name string) (challenge.Provider, error) {
	return NewProviderWithEnv(name, nil)
}

// NewProviderWithEnv makes a dns provider with the settings of a dns account: while the
// provider is made, its own env vars are cleared and env is set, then everything is restored.
// lego providers read env vars only when made, so the account's settings stay with the provider.
// A nil env uses the global environment.
func NewProviderWithEnv(name string, env map[string]string) (challenge.Provider, error) {
	def, ok := providers[name]
	if !ok {
		return nil, fmt.Errorf("unsupported dns provider %q, supported: %s", name, strings.Join(Providers(), ", "))
	}
	mk := def.make
	if env != nil {
		mk = func() (challenge.Provider, error) {
			envMu.Lock()
			defer envMu.Unlock()
			restore := swapEnv(def.prefixes, env)
			defer restore()
			return def.make()
		}
	}
	p, err := mk()
	if err != nil {
		return nil, fmt.Errorf("failed to init dns provider %s: %w", name, err)
	}
	return p, nil
}

// swapEnv unsets the env vars with the prefixes, sets env and returns a func restoring the
// previous state.
func swapEnv(prefixes []string, env map[string]string) func() {
	saved := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		_, overridden := env[k]
		if overridden || slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(k, p) }) {
			saved[k] = v
			_ = os.Unsetenv(k)
		}
	}
	for k, v := range env {
		_ = os.Setenv(k, v)
	}
	return func() {
		for k := range env {
			_ = os.Unsetenv(k)
		}
		for k, v := range saved {
			_ = os.Setenv(k, v)
		}
	}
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
