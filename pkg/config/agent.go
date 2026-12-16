package config

import (
	"errors"
	"fmt"

	"github.com/itvolga/proberotator/pkg/integration"
)

// Agent is the config of the pull agent running on a target host.
type Agent struct {
	Certificates []AgentCertificate `yaml:"certificates"`
}

// AgentCertificate is a certificate the agent fetches from the rotator and installs locally.
type AgentCertificate struct {
	Name               string `yaml:"name"` // must match certificates[].name on the rotator
	integration.Config `yaml:",inline"`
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
	for i, c := range a.Certificates {
		if !nameRe.MatchString(c.Name) {
			errs = append(errs, fmt.Errorf("certificates[%d]: name must match %s", i, nameRe))
		}
		if err := c.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("certificates[%d] (%s): %w", i, c.Name, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("invalid agent config %s: %w", path, err)
	}
	return &a, nil
}
