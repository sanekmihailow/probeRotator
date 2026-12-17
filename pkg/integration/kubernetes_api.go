package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

// serviceAccountDir is where kubernetes mounts the pod's service account credentials.
const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// restartable workloads: "kind/name" in options -> api group path and plural
var restartKinds = map[string]string{
	"deployment": "deployments", "deployments": "deployments",
	"statefulset": "statefulsets", "statefulsets": "statefulsets",
	"daemonset": "daemonsets", "daemonsets": "daemonsets",
}

// KubernetesAPI updates a tls secret through the kubernetes api from inside the cluster,
// with the pod's service account: no kubectl, no client library, no ssh. Used by an agent
// running as a pod.
type KubernetesAPI struct {
	opts    KubernetesOptions
	restart []workload

	// in-cluster defaults, replaced in tests
	saDir  string
	server string // https://host:port, from KUBERNETES_SERVICE_HOST/PORT when empty
	now    func() time.Time
}

type workload struct {
	plural, name string
}

// NewKubernetesAPI validates options. The service account is read at deploy time, so the
// config can be validated outside the cluster.
func NewKubernetesAPI(opts KubernetesOptions) (*KubernetesAPI, error) {
	if opts.Secret == "" {
		return nil, errors.New("kubernetes: secret is required")
	}
	if opts.Kubectl != "" || opts.Sudo {
		return nil, errors.New("kubernetes: kubectl and sudo don't apply with in_cluster")
	}
	k := &KubernetesAPI{opts: opts, saDir: serviceAccountDir, now: time.Now}
	for _, r := range opts.Restart {
		kind, name, ok := strings.Cut(r, "/")
		plural := restartKinds[strings.ToLower(kind)]
		if !ok || plural == "" || name == "" {
			return nil, fmt.Errorf("kubernetes: restart %q is not deployment/<name>, statefulset/<name> or daemonset/<name>", r)
		}
		k.restart = append(k.restart, workload{plural: plural, name: name})
	}
	return k, nil
}

// Deploy applies the secret server-side and restarts the listed workloads. It does nothing
// when the secret already holds the certificate. The executor is not used.
func (k *KubernetesAPI) Deploy(ctx context.Context, _ Executor, b bundle.Bundle) (bool, error) {
	c, err := k.connect()
	if err != nil {
		return false, err
	}
	if fp, err := c.secretFingerprint(ctx, k.opts.Secret); err == nil && fp == b.Fingerprint {
		log.Printf("[DEBUG] kubernetes: secret %s/%s already has fingerprint %s", c.namespace, k.opts.Secret, short(b.Fingerprint))
		return false, nil
	}

	secret := map[string]any{
		"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
		"metadata": map[string]any{"name": k.opts.Secret, "namespace": c.namespace},
		"data": map[string]string{
			"tls.crt": base64.StdEncoding.EncodeToString(b.Cert),
			"tls.key": base64.StdEncoding.EncodeToString(b.Key),
		},
	}
	path := "/api/v1/namespaces/" + url.PathEscape(c.namespace) + "/secrets/" + url.PathEscape(k.opts.Secret) +
		"?fieldManager=proberotator&force=true"
	if err := c.patch(ctx, path, "application/apply-patch+yaml", secret); err != nil {
		return false, fmt.Errorf("failed to apply secret %s/%s: %w", c.namespace, k.opts.Secret, err)
	}

	// what "kubectl rollout restart" does: a new pod template annotation starts a rollout
	restartedAt := map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
		"annotations": map[string]string{"kubectl.kubernetes.io/restartedAt": k.now().UTC().Format(time.RFC3339)}}}}}
	for _, w := range k.restart {
		wpath := "/apis/apps/v1/namespaces/" + url.PathEscape(c.namespace) + "/" + w.plural + "/" + url.PathEscape(w.name)
		if err := c.patch(ctx, wpath, "application/strategic-merge-patch+json", restartedAt); err != nil {
			return false, fmt.Errorf("secret updated, but failed to restart %s/%s: %w", w.plural, w.name, err)
		}
	}
	log.Printf("[INFO] kubernetes: updated secret %s/%s via the api (fingerprint %s, valid until %s)",
		c.namespace, k.opts.Secret, short(b.Fingerprint), b.NotAfter.Format("2006-01-02"))
	return true, nil
}

// kubeClient is a connection to the api server with the service account token.
type kubeClient struct {
	server, token, namespace string
	http                     *http.Client
}

// connect reads the service account: the token every time, since projected tokens rotate.
func (k *KubernetesAPI) connect() (*kubeClient, error) {
	server := k.server
	if server == "" {
		host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if host == "" || port == "" {
			return nil, errors.New("kubernetes: in_cluster needs KUBERNETES_SERVICE_HOST and _PORT, the agent is not in a pod")
		}
		server = "https://" + net.JoinHostPort(host, port)
	}
	token, err := os.ReadFile(filepath.Join(k.saDir, "token"))
	if err != nil {
		return nil, fmt.Errorf("kubernetes: failed to read service account token: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(k.saDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("kubernetes: failed to read cluster ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("kubernetes: no certificates in the cluster ca")
	}
	namespace := k.opts.Namespace
	if namespace == "" {
		ns, err := os.ReadFile(filepath.Join(k.saDir, "namespace"))
		if err != nil {
			return nil, fmt.Errorf("kubernetes: no namespace set and failed to read the pod's: %w", err)
		}
		namespace = strings.TrimSpace(string(ns))
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &kubeClient{server: server, token: strings.TrimSpace(string(token)), namespace: namespace,
		http: &http.Client{Timeout: 30 * time.Second, Transport: transport}}, nil
}

// secretFingerprint returns the fingerprint of tls.crt in the secret.
func (c *kubeClient) secretFingerprint(ctx context.Context, name string) (string, error) {
	path := "/api/v1/namespaces/" + url.PathEscape(c.namespace) + "/secrets/" + url.PathEscape(name)
	body, err := c.do(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return "", err
	}
	var secret struct {
		Data map[string][]byte `json:"data"` // base64 in json, decoded by encoding/json
	}
	if err := json.Unmarshal(body, &secret); err != nil {
		return "", fmt.Errorf("failed to decode secret: %w", err)
	}
	return bundle.Fingerprint(secret.Data["tls.crt"])
}

func (c *kubeClient) patch(ctx context.Context, path, contentType string, obj any) error {
	data, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("failed to encode patch: %w", err)
	}
	_, err = c.do(ctx, http.MethodPatch, path, contentType, data)
	return err
}

func (c *kubeClient) do(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.server+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to make request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kubernetes api %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	log.Printf("[DEBUG] kubernetes api %s %s: %d", method, strings.SplitN(path, "?", 2)[0], resp.StatusCode)
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("failed to read kubernetes api response: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		var status struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &status)
		return nil, fmt.Errorf("kubernetes api %s %s: %d %s", method, strings.SplitN(path, "?", 2)[0], resp.StatusCode, status.Message)
	}
	return data, nil
}
