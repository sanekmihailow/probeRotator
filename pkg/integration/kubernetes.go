package integration

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/executor"
)

// KubernetesOptions describes a tls secret updated with kubectl on the host it runs on.
type KubernetesOptions struct {
	Namespace string   `yaml:"namespace"`  // "default" when empty
	Secret    string   `yaml:"secret"`     // name of the kubernetes.io/tls secret
	Kubectl   string   `yaml:"kubectl"`    // command prefix, e.g. "kubectl --kubeconfig /etc/kube/prod.yml"; "kubectl" when empty
	Restart   []string `yaml:"restart"`    // resources to "rollout restart" after an update, e.g. deployment/web
	Sudo      bool     `yaml:"sudo"`       // wrap commands into "sudo -n"
	InCluster bool     `yaml:"in_cluster"` // agent running as a pod: talk to the api with the service account, no kubectl
}

// Kubernetes stores the certificate in a tls secret.
type Kubernetes struct {
	opts KubernetesOptions
}

// NewKubernetes validates options and fills defaults.
func NewKubernetes(opts KubernetesOptions) (*Kubernetes, error) {
	if opts.Secret == "" {
		return nil, errors.New("kubernetes: secret is required")
	}
	if opts.Namespace == "" {
		opts.Namespace = "default"
	}
	if opts.Kubectl == "" {
		opts.Kubectl = "kubectl"
	}
	return &Kubernetes{opts: opts}, nil
}

// Deploy creates or updates the secret and restarts the listed resources. It does nothing
// when the secret already holds the certificate. The secret is applied server-side: a client
// side apply would copy the private key into the last-applied-configuration annotation.
func (k *Kubernetes) Deploy(ctx context.Context, ex Executor, b bundle.Bundle) (bool, error) {
	if k.isCurrent(ctx, ex, b.Fingerprint) {
		log.Printf("[DEBUG] kubernetes: secret %s/%s already has fingerprint %s", k.opts.Namespace, k.opts.Secret, short(b.Fingerprint))
		return false, nil
	}

	tmp, err := ex.Run(ctx, "mktemp -d /tmp/proberotator.XXXXXX")
	if err != nil {
		return false, fmt.Errorf("failed to create staging dir: %w", err)
	}
	tmp = strings.TrimSpace(tmp)
	defer func() {
		if _, rmErr := ex.Run(context.WithoutCancel(ctx), "rm -rf "+executor.Quote(tmp)); rmErr != nil {
			log.Printf("[WARN] kubernetes: failed to remove staging dir %s: %v", tmp, rmErr)
		}
	}()
	certFile, keyFile := tmp+"/tls.crt", tmp+"/tls.key"
	if err := ex.WriteFile(ctx, certFile, b.Cert, 0o600); err != nil {
		return false, fmt.Errorf("failed to stage certificate: %w", err)
	}
	if err := ex.WriteFile(ctx, keyFile, b.Key, 0o600); err != nil {
		return false, fmt.Errorf("failed to stage key: %w", err)
	}

	apply := k.kubectl("create secret tls "+executor.Quote(k.opts.Secret)+" --cert="+executor.Quote(certFile)+
		" --key="+executor.Quote(keyFile)+" --dry-run=client -o yaml") + " | " +
		k.kubectl("apply --server-side --force-conflicts --field-manager=proberotator -f -")
	if _, err := k.run(ctx, ex, apply); err != nil {
		return false, fmt.Errorf("failed to apply secret %s/%s: %w", k.opts.Namespace, k.opts.Secret, err)
	}
	for _, res := range k.opts.Restart {
		if _, err := k.run(ctx, ex, k.kubectl("rollout restart "+executor.Quote(res))); err != nil {
			return false, fmt.Errorf("secret updated, but failed to restart %s: %w", res, err)
		}
	}
	log.Printf("[INFO] kubernetes: updated secret %s/%s (fingerprint %s, valid until %s)",
		k.opts.Namespace, k.opts.Secret, short(b.Fingerprint), b.NotAfter.Format("2006-01-02"))
	return true, nil
}

// isCurrent reports whether the secret already holds the certificate with this fingerprint.
func (k *Kubernetes) isCurrent(ctx context.Context, ex Executor, fingerprint string) bool {
	out, err := k.run(ctx, ex, k.kubectl("get secret "+executor.Quote(k.opts.Secret)+` -o 'jsonpath={.data.tls\.crt}'`))
	if err != nil {
		return false
	}
	pemData, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		return false
	}
	fp, err := bundle.Fingerprint(pemData)
	return err == nil && fp == fingerprint
}

// kubectl builds a kubectl command in the configured namespace.
func (k *Kubernetes) kubectl(args string) string {
	return k.opts.Kubectl + " -n " + executor.Quote(k.opts.Namespace) + " " + args
}

func (k *Kubernetes) run(ctx context.Context, ex Executor, cmd string) (string, error) {
	if k.opts.Sudo {
		cmd = "sudo -n sh -c " + executor.Quote(cmd)
	}
	return ex.Run(ctx, cmd)
}
