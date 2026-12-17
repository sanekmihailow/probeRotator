package integration

import (
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
)

// TomcatOptions installs pem files for SSLHostConfig (tomcat 8.5+), a java keystore for
// older setups or both. The keystore password comes from an env var on the host running
// the deploy: the rotator for ssh targets, the agent for agent targets.
type TomcatOptions struct {
	FileOptions         `yaml:",inline"`
	KeystorePath        string `yaml:"keystore_path"`         // .p12 or .jks, enables the keystore
	KeystoreType        string `yaml:"keystore_type"`         // pkcs12 (default), pkcs12-legacy, jks
	KeystorePasswordEnv string `yaml:"keystore_password_env"` // env var with certificateKeystorePassword
	KeystoreAlias       string `yaml:"keystore_alias"`        // jks entry alias, "tomcat" by default; a pkcs12 entry has no alias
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
	if pemSet {
		if err := checkPEMPaths("tomcat", opts.FileOptions); err != nil {
			return nil, err
		}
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
	spec := keystoreSpec{kind: opts.KeystoreType, alias: opts.KeystoreAlias}
	if spec.kind == "" {
		spec.kind = keystorePKCS12
	}
	if !slices.Contains([]string{keystorePKCS12, keystorePKCS12Legacy, keystoreJKS}, spec.kind) {
		return nil, fmt.Errorf("tomcat: keystore_type %q is not one of pkcs12, pkcs12-legacy, jks", spec.kind)
	}
	if spec.alias == "" {
		spec.alias = "tomcat"
	}
	if opts.KeystorePasswordEnv == "" {
		return nil, errors.New("tomcat: keystore_password_env is required with keystore_path")
	}
	if spec.password = os.Getenv(opts.KeystorePasswordEnv); spec.password == "" {
		return nil, fmt.Errorf("tomcat: keystore password env %s is empty", opts.KeystorePasswordEnv)
	}
	f.keystore, f.keystorePath = &spec, opts.KeystorePath
	return f, nil
}
