// Package integration installs a certificate bundle into server software through an
// Executor, so the same code runs over ssh (push) and locally (agent pull).
//
// File based integrations (nginx, apache, caddy, traefik, tomcat, docker, haproxy) put pem files on
// disk, check the config and reload the service; they differ in default commands only.
// kubernetes updates a tls secret with kubectl.
package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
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

// Config selects an integration and carries its options, the options block is named after
// the integration. It is embedded inline into deploy targets of the yaml config.
type Config struct {
	Type       string             `yaml:"integration"`
	Nginx      *FileOptions       `yaml:"nginx"`
	Apache     *FileOptions       `yaml:"apache"`
	Caddy      *FileOptions       `yaml:"caddy"`
	Traefik    *FileOptions       `yaml:"traefik"`
	HAProxy    *HAProxyOptions    `yaml:"haproxy"`
	Tomcat     *TomcatOptions     `yaml:"tomcat"`
	Docker     *DockerOptions     `yaml:"docker"`
	Kubernetes *KubernetesOptions `yaml:"kubernetes"`
}

// Types returns the names of supported integrations.
func Types() []string {
	return []string{"apache", "caddy", "docker", "haproxy", "kubernetes", "nginx", "tomcat", "traefik"}
}

// New makes an integration from its config.
func New(c Config) (Interface, error) {
	if c.Type == "" {
		return nil, errors.New("integration is not set")
	}
	if !slices.Contains(Types(), c.Type) {
		return nil, fmt.Errorf("unsupported integration %q, supported: %s", c.Type, strings.Join(Types(), ", "))
	}
	if err := c.checkBlocks(); err != nil {
		return nil, err
	}
	switch c.Type {
	case "docker":
		return NewDocker(*c.Docker)
	case "kubernetes":
		if c.Kubernetes.InCluster {
			return NewKubernetesAPI(*c.Kubernetes)
		}
		return NewKubernetes(*c.Kubernetes)
	case "tomcat":
		return NewTomcat(*c.Tomcat)
	case "haproxy":
		return NewHAProxy(*c.HAProxy)
	}
	return newFiles(c.Type, *c.fileOptions())
}

// Validate checks the config without keeping the result.
func (c Config) Validate() error {
	_, err := New(c)
	return err
}

// checkBlocks requires the options block of the selected integration and no other block,
// a block of another integration is most likely a typo in "integration".
func (c Config) checkBlocks() error {
	blocks := map[string]bool{
		"nginx": c.Nginx != nil, "apache": c.Apache != nil, "caddy": c.Caddy != nil, "traefik": c.Traefik != nil,
		"tomcat": c.Tomcat != nil, "docker": c.Docker != nil, "kubernetes": c.Kubernetes != nil, "haproxy": c.HAProxy != nil,
	}
	if !blocks[c.Type] {
		return fmt.Errorf("integration %s: missing %s options", c.Type, c.Type)
	}
	for name, set := range blocks {
		if set && name != c.Type {
			return fmt.Errorf("integration %s: unexpected %s options", c.Type, name)
		}
	}
	return nil
}

func (c Config) fileOptions() *FileOptions {
	switch c.Type {
	case "apache":
		return c.Apache
	case "caddy":
		return c.Caddy
	case "traefik":
		return c.Traefik
	}
	return c.Nginx
}
