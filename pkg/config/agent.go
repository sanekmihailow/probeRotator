package config

import (
	"errors"
	"fmt"

	"github.com/sanekmihailow/proberotator/pkg/integration"
)

// Agent is the config of the pull agent running on a target host.
type Agent struct {
	Certificates []AgentCertificate `yaml:"certificates"`
	Templates    any                `yaml:"templates"` // a place for yaml anchors, not used by itself
}

// AgentCertificate is a certificate the agent fetches from the rotator and installs locally.
type AgentCertificate struct {
	Name               string `yaml:"name"` // must match certificates[].name on the rotator
	integration.Config `yaml:",inline"`

	present []string // options set in the file, known only for overrides
}

// LoadAgent reads and validates the agent config.
func LoadAgent(path string) (*Agent, error) {
	var a Agent
	if err := decodeFile(path, &a); err != nil {
		return nil, err
	}
	if len(a.Certificates) == 0 {
		return nil, fmt.Errorf("invalid agent config %s: no certificates configured", path)
	}
	var errs []error
	keystores := map[string][]keystoreUser{}
	for i, c := range a.Certificates {
		if use, ok := c.KeystoreUse(c.Name); ok {
			keystores[use.File] = append(keystores[use.File], keystoreUser{cert: c.Name, use: use})
		}
		if !nameRe.MatchString(c.Name) {
			errs = append(errs, fmt.Errorf("certificates[%d]: name must match %s", i, nameRe))
		}
		if err := c.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("certificates[%d] (%s): %w", i, c.Name, err))
		}
	}
	errs = append(errs, checkKeystores(keystores))
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("invalid agent config %s: %w", path, err)
	}
	return &a, nil
}
