package integration

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/executor"
)

// restartPendingAnnotation on the secret lists the workloads, comma separated, that were not
// restarted since the certificate changed. It lives in the secret, so it is written together with
// the certificate and needs no rights beyond get and patch of the secret.
const restartPendingAnnotation = "proberotator/restart-pending"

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

// Deploy creates or updates the secret and restarts the listed resources. When the secret
// already holds the certificate, it only repeats restarts that failed before. The secret is applied server-side: a client
// side apply would copy the private key into the last-applied-configuration annotation.
func (k *Kubernetes) Deploy(ctx context.Context, ex Executor, b bundle.Bundle) (bool, error) {
	if fp, annotation := k.current(ctx, ex); fp == b.Fingerprint {
		pending := pendingRestarts(annotation, k.opts.Restart)
		if len(pending) == 0 {
			log.Printf("[DEBUG] kubernetes: secret %s/%s already has fingerprint %s", k.opts.Namespace, k.opts.Secret, short(b.Fingerprint))
			return false, nil
		}
		log.Printf("[INFO] kubernetes: secret %s/%s is up to date, repeating failed restarts: %s",
			k.opts.Namespace, k.opts.Secret, strings.Join(pending, ", "))
		if err := k.restart(ctx, ex, pending); err != nil {
			return false, err
		}
		return true, nil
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
		k.annotatePending() +
		k.kubectl("apply --server-side --force-conflicts --field-manager=proberotator -f -")
	if _, err := k.run(ctx, ex, apply); err != nil {
		return false, fmt.Errorf("failed to apply secret %s/%s: %w", k.opts.Namespace, k.opts.Secret, err)
	}
	if err := k.restart(ctx, ex, k.opts.Restart); err != nil {
		return false, err
	}
	log.Printf("[INFO] kubernetes: updated secret %s/%s (fingerprint %s, valid until %s)",
		k.opts.Namespace, k.opts.Secret, short(b.Fingerprint), b.NotAfter.Format("2006-01-02"))
	return true, nil
}

// annotatePending is the part of the apply pipeline that marks every restart as pending, so an
// interrupted deploy leaves the mark too. Empty when there is nothing to restart.
func (k *Kubernetes) annotatePending() string {
	if len(k.opts.Restart) == 0 {
		return ""
	}
	return k.kubectl("annotate --local -f - "+
		executor.Quote(restartPendingAnnotation+"="+strings.Join(k.opts.Restart, ","))+" -o yaml") + " | "
}

// restart restarts the resources, one failure doesn't stop the others, and leaves only the
// failed ones marked as pending.
func (k *Kubernetes) restart(ctx context.Context, ex Executor, resources []string) error {
	if len(resources) == 0 {
		return nil
	}
	var failed []string
	var errs []error
	for _, res := range resources {
		if _, err := k.run(ctx, ex, k.kubectl("rollout restart "+executor.Quote(res))); err != nil {
			failed = append(failed, res)
			errs = append(errs, restartError(res, err))
		}
	}
	if len(failed) == len(resources) {
		return errors.Join(errs...) // the mark lists them already
	}
	mark := restartPendingAnnotation + "-" // removes the annotation
	if len(failed) > 0 {
		mark = restartPendingAnnotation + "=" + strings.Join(failed, ",")
	}
	cmd := k.kubectl("annotate --overwrite secret " + executor.Quote(k.opts.Secret) + " " + executor.Quote(mark))
	if _, err := k.run(context.WithoutCancel(ctx), ex, cmd); err != nil {
		log.Printf("[WARN] kubernetes: failed to update pending restarts of secret %s/%s, they will be repeated: %v",
			k.opts.Namespace, k.opts.Secret, err)
	}
	return errors.Join(errs...)
}

// restartError describes a failed restart, the secret is updated by then.
func restartError(resource string, err error) error {
	return fmt.Errorf("secret updated, but failed to restart %s, will retry on the next deploy: %w", resource, err)
}

// pendingRestarts returns the configured resources listed in the annotation; one removed from
// the config is not restarted anymore.
func pendingRestarts(annotation string, configured []string) []string {
	pending := strings.Split(annotation, ",")
	var res []string
	for _, c := range configured {
		if slices.Contains(pending, c) {
			res = append(res, c)
		}
	}
	return res
}

// current returns the fingerprint of the certificate in the secret, empty when it is missing or
// can't be parsed, and the annotation with pending restarts.
func (k *Kubernetes) current(ctx context.Context, ex Executor) (fingerprint, pending string) {
	out, err := k.run(ctx, ex, k.kubectl("get secret "+executor.Quote(k.opts.Secret)+
		` -o 'jsonpath={.data.tls\.crt} {.metadata.annotations.`+restartPendingAnnotation+`}'`))
	if err != nil {
		return "", ""
	}
	data, pending, _ := strings.Cut(out, " ")
	pemData, err := base64.StdEncoding.DecodeString(strings.TrimSpace(data))
	if err != nil {
		return "", ""
	}
	fp, err := bundle.Fingerprint(pemData)
	if err != nil {
		return "", ""
	}
	return fp, strings.TrimSpace(pending)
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
