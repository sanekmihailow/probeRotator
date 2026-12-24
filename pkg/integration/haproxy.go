package integration

import (
	"errors"
	"path"
)

// HAProxyOptions describes the single pem file haproxy reads with "bind ... ssl crt <file>":
// the full chain followed by the private key.
type HAProxyOptions struct {
	PemPath   string `yaml:"pem_path"`   // full chain and private key in one file
	Owner     string `yaml:"owner"`      // "user" or "user:group", optional
	KeyMode   string `yaml:"key_mode"`   // octal mode of the file, it holds the private key, 0600 by default
	Sudo      bool   `yaml:"sudo"`       // wrap privileged commands into "sudo -n"
	TestCmd   string `yaml:"test_cmd"`   // default "haproxy -c -f /etc/haproxy/haproxy.cfg", "-" skips it
	ReloadCmd string `yaml:"reload_cmd"` // default "systemctl reload haproxy", "-" skips it
}

// NewHAProxy makes the haproxy integration.
func NewHAProxy(opts HAProxyOptions) (*Files, error) {
	if !path.IsAbs(opts.PemPath) {
		return nil, errors.New("haproxy: pem_path must be an absolute path")
	}
	def := filePresets["haproxy"]
	fo := FileOptions{Owner: opts.Owner, KeyMode: opts.KeyMode, Sudo: opts.Sudo, TestCmd: withDefault(opts.TestCmd, def.test),
		ReloadCmd: withDefault(opts.ReloadCmd, def.reload)}
	if err := fo.setModes("haproxy"); err != nil {
		return nil, err
	}
	return &Files{kind: "haproxy", opts: fo, combinedPath: opts.PemPath}, nil
}
