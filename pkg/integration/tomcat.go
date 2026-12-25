package integration

import (
	"errors"
	"fmt"
	"os"
	"path"
	"slices"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

// ErrNoPassword means the env var named in keystore_password_env is empty on this host.
var ErrNoPassword = errors.New("is empty")

// TomcatOptions installs pem files for SSLHostConfig (tomcat 8.5+), a java keystore for
// older setups or both. The keystore password comes from an env var on the host running
// the deploy: the rotator for ssh targets, the agent for agent targets.
type TomcatOptions struct {
	FileOptions         `yaml:",inline"`
	KeystorePath        string `yaml:"keystore_path"`         // .p12 or .jks, enables the keystore
	KeystoreType        string `yaml:"keystore_type"`         // pkcs12 (default), pkcs12-legacy, jks
	KeystoreMode        string `yaml:"keystore_mode"`         // jks: merge (default) or replace; pkcs12: replace only
	KeystorePasswordEnv string `yaml:"keystore_password_env"` // env var with the keystore password
	KeystoreAlias       string `yaml:"keystore_alias"`        // jks entry alias, the certificate name by default
}

// NewTomcat validates options and reads the keystore password.
func NewTomcat(opts TomcatOptions) (*Files, error) {
	pemSet := opts.CertPath != "" || opts.KeyPath != ""
	if !pemSet && opts.KeystorePath == "" {
		return nil, errors.New("tomcat: set cert_path and key_path, keystore_path or both")
	}
	if !pemSet && opts.ChainPath != "" {
		return nil, errors.New("tomcat: chain_path needs cert_path and key_path")
	}
	if !pemSet && opts.CertMode != "" {
		return nil, errors.New("tomcat: cert_mode needs cert_path and key_path, use key_mode for the keystore")
	}
	if pemSet {
		if err := checkPEMPaths("tomcat", opts.FileOptions); err != nil {
			return nil, err
		}
	}
	if err := opts.setModes("tomcat"); err != nil {
		return nil, err
	}
	def := filePresets["tomcat"]
	opts.TestCmd = withDefault(opts.TestCmd, def.test)
	opts.ReloadCmd = withDefault(opts.ReloadCmd, def.reload)
	f := &Files{kind: "tomcat", opts: opts.FileOptions}
	if opts.KeystorePath == "" {
		return f, nil
	}

	if !path.IsAbs(opts.KeystorePath) || slices.Contains([]string{opts.CertPath, opts.KeyPath, opts.ChainPath}, opts.KeystorePath) {
		return nil, errors.New("tomcat: keystore_path must be an absolute path different from the pem files")
	}
	spec, err := newKeystoreSpec(opts)
	if err != nil {
		return nil, err
	}
	if opts.KeystorePasswordEnv == "" {
		return nil, errors.New("tomcat: keystore_password_env is required with keystore_path")
	}
	if spec.password = os.Getenv(opts.KeystorePasswordEnv); spec.password == "" {
		return nil, fmt.Errorf("tomcat: keystore password env %s %w", opts.KeystorePasswordEnv, ErrNoPassword)
	}
	f.keystore, f.keystorePath = &spec, opts.KeystorePath
	return f, nil
}

// newKeystoreSpec fills defaults: pkcs12, and merge mode for jks, the only format that can
// keep several entries.
func newKeystoreSpec(opts TomcatOptions) (keystoreSpec, error) {
	spec := keystoreSpec{kind: opts.KeystoreType, mode: opts.KeystoreMode, alias: opts.KeystoreAlias}
	if spec.kind == "" {
		spec.kind = keystorePKCS12
	}
	if !slices.Contains([]string{keystorePKCS12, keystorePKCS12Legacy, keystoreJKS}, spec.kind) {
		return spec, fmt.Errorf("tomcat: keystore_type %q is not one of pkcs12, pkcs12-legacy, jks", spec.kind)
	}
	switch {
	case spec.mode == "" && spec.kind == keystoreJKS:
		spec.mode = keystoreMerge
	case spec.mode == "":
		spec.mode = keystoreReplace
	case spec.mode != keystoreMerge && spec.mode != keystoreReplace:
		return spec, fmt.Errorf("tomcat: keystore_mode %q is not merge or replace", spec.mode)
	case spec.mode == keystoreMerge && spec.kind != keystoreJKS:
		return spec, fmt.Errorf("tomcat: keystore_mode merge needs keystore_type jks, %s holds a single entry", spec.kind)
	}
	return spec, nil
}

// KeystoreUse is the keystore file a tomcat integration writes for one certificate.
type KeystoreUse struct {
	File  string
	Alias string
	Merge bool
}

// KeystoreUse returns the keystore the integration writes for the certificate, so the config
// can catch several certificates fighting over one file. ok is false without a keystore.
func (c Config) KeystoreUse(certName string) (KeystoreUse, bool) {
	if c.Type != "tomcat" || c.Tomcat == nil || c.Tomcat.KeystorePath == "" {
		return KeystoreUse{}, false
	}
	spec, err := newKeystoreSpec(*c.Tomcat)
	if err != nil {
		return KeystoreUse{}, false
	}
	return KeystoreUse{File: c.Tomcat.KeystorePath, Alias: spec.aliasFor(bundle.Bundle{Name: certName}),
		Merge: spec.mode == keystoreMerge}, true
}
