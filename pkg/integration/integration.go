// Package integration installs a certificate bundle into server software (nginx for now,
// apache, caddy, traefik, tomcat, docker and kubernetes later) through an Executor, so the
// same code runs over ssh (push) and locally (agent pull).
package integration

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/itvolga/proberotator/pkg/bundle"
)

//go:generate moq -out mocks/executor.go -pkg mocks -skip-ensure -fmt goimports . Executor

// Executor runs commands and writes files on the target host.
// Implemented by executor.Local and executor.Remote.
type Executor interface {
	Run(ctx context.Context, cmd string) (out string, err error)
	WriteFile(ctx context.Context, path string, data []byte, mode os.FileMode) error
}

// Interface installs a bundle on a host and reloads the service if needed.
type Interface interface {
	// Deploy installs b, changed is false when the host already has the same certificate.
	Deploy(ctx context.Context, ex Executor, b bundle.Bundle) (changed bool, err error)
}

// Config selects an integration and carries its options.
// It is embedded inline into deploy targets of the yaml config.
type Config struct {
	Type  string        `yaml:"integration"`
	Nginx *NginxOptions `yaml:"nginx"`
}

// New makes an integration from its config.
func New(c Config) (Interface, error) {
	switch c.Type {
	case "nginx":
		if c.Nginx == nil {
			return nil, errors.New("integration nginx: missing nginx options")
		}
		return NewNginx(*c.Nginx)
	case "":
		return nil, errors.New("integration is not set")
	default:
		return nil, fmt.Errorf("unsupported integration %q", c.Type)
	}
}

// Validate checks the config without keeping the result.
func (c Config) Validate() error {
	_, err := New(c)
	return err
}
