package integration

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

// containerExecutor runs commands inside a container, here the k3s node with its kubectl.
type containerExecutor struct {
	c testcontainers.Container
}

func (e containerExecutor) Run(ctx context.Context, cmd string) (string, error) {
	code, r, err := e.c.Exec(ctx, []string{"sh", "-c", cmd}, tcexec.Multiplexed())
	if err != nil {
		return "", err
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return string(out), fmt.Errorf("%q exited with %d: %s", cmd, code, out)
	}
	return string(out), nil
}

func (e containerExecutor) WriteFile(ctx context.Context, path string, data []byte, mode os.FileMode) error {
	return e.c.CopyToContainer(ctx, data, path, int64(mode))
}

// TestKubernetes_DeployK3s updates a tls secret in a real k3s cluster with its kubectl.
func TestKubernetes_DeployK3s(t *testing.T) {
	if testing.Short() {
		t.Skip("container test")
	}
	ctx := t.Context()
	k3s, err := testcontainers.Run(ctx, "rancher/k3s:v1.31.4-k3s1",
		testcontainers.WithCmd("server", "--disable=traefik,metrics-server,servicelb"),
		testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) { hc.Privileged = true }),
		testcontainers.WithWaitStrategy(wait.ForExec([]string{"kubectl", "get", "serviceaccount", "default"}).
			WithStartupTimeout(3*time.Minute).WithPollInterval(2*time.Second)),
	)
	testcontainers.CleanupContainer(t, k3s)
	require.NoError(t, err)
	ex := containerExecutor{c: k3s}
	_, err = ex.Run(ctx, "kubectl create namespace web && kubectl -n web create deployment web --image=pause --replicas=0")
	require.NoError(t, err)

	k, err := NewKubernetes(KubernetesOptions{Namespace: "web", Secret: "web-tls", Restart: []string{"deployment/web"}})
	require.NoError(t, err)

	first := testBundle(t)
	changed, err := k.Deploy(ctx, ex, first)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, first.Fingerprint, secretFingerprint(ctx, t, ex))

	changed, err = k.Deploy(ctx, ex, first)
	require.NoError(t, err)
	assert.False(t, changed, "same certificate is not applied again")

	second := testBundle(t)
	changed, err = k.Deploy(ctx, ex, second)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, second.Fingerprint, secretFingerprint(ctx, t, ex))

	out, err := ex.Run(ctx, "kubectl -n web get secret web-tls -o jsonpath='{.type} {.metadata.annotations}'")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(out, "kubernetes.io/tls"), out)
	assert.NotContains(t, out, "last-applied-configuration", "the key must not be copied into annotations")

	out, err = ex.Run(ctx, `kubectl -n web get deployment web -o jsonpath='{.spec.template.metadata.annotations}'`)
	require.NoError(t, err)
	assert.Contains(t, out, "kubectl.kubernetes.io/restartedAt", "deployment restarted")

	k, err = NewKubernetes(KubernetesOptions{Namespace: "web", Secret: "web-tls", Restart: []string{"deployment/late", "deployment/web"}})
	require.NoError(t, err)
	checkRestartRetry(ctx, t, ex, func(b bundle.Bundle) (bool, error) { return k.Deploy(ctx, ex, b) })
}

// checkRestartRetry deploys while deployment/late is missing, creates it and deploys again: only
// late is restarted then, and the pending mark is gone. deploy restarts late and web.
func checkRestartRetry(ctx context.Context, t *testing.T, ex containerExecutor, deploy func(b bundle.Bundle) (bool, error)) {
	t.Helper()
	get := func(what, jsonpath string) string {
		out, err := ex.Run(ctx, "kubectl -n web get "+what+" -o 'jsonpath="+jsonpath+"'")
		require.NoError(t, err)
		return out
	}
	const pending, generation = `{.metadata.annotations.proberotator/restart-pending}`, `{.metadata.generation}`
	b := testBundle(t)

	_, err := deploy(b)
	require.ErrorContains(t, err, "failed to restart deployment/late")
	assert.Equal(t, b.Fingerprint, secretFingerprint(ctx, t, ex))
	assert.Equal(t, "deployment/late", get("secret web-tls", pending))
	webGeneration := get("deployment web", generation)

	_, err = ex.Run(ctx, "kubectl -n web create deployment late --image=pause --replicas=0")
	require.NoError(t, err)
	changed, err := deploy(b)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Contains(t, get("deployment late", "{.spec.template.metadata.annotations}"), "restartedAt")
	assert.Equal(t, webGeneration, get("deployment web", generation), "web is not restarted again")
	assert.Empty(t, get("secret web-tls", pending))

	changed, err = deploy(b)
	require.NoError(t, err)
	assert.False(t, changed)
}

func secretFingerprint(ctx context.Context, t *testing.T, ex containerExecutor) string {
	t.Helper()
	out, err := ex.Run(ctx, `kubectl -n web get secret web-tls -o 'jsonpath={.data.tls\.crt}'`)
	require.NoError(t, err)
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	require.NoError(t, err)
	fp, err := bundle.Fingerprint(data)
	require.NoError(t, err)
	return fp
}

// TestKubernetesAPI_DeployK3s runs the in-cluster client against k3s as a service account
// limited by a role to the one secret and the one deployment. A server-side apply that
// creates the secret needs create besides patch; create can't be limited by name, so with a
// pre-created secret the create rule can be dropped.
func TestKubernetesAPI_DeployK3s(t *testing.T) {
	if testing.Short() {
		t.Skip("container test")
	}
	ctx := t.Context()
	k3s, err := testcontainers.Run(ctx, "rancher/k3s:v1.31.4-k3s1",
		testcontainers.WithCmd("server", "--disable=traefik,metrics-server,servicelb"),
		testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) { hc.Privileged = true }),
		testcontainers.WithExposedPorts("6443/tcp"),
		testcontainers.WithWaitStrategy(wait.ForExec([]string{"kubectl", "get", "serviceaccount", "default"}).
			WithStartupTimeout(3*time.Minute).WithPollInterval(2*time.Second)),
	)
	testcontainers.CleanupContainer(t, k3s)
	require.NoError(t, err)
	ex := containerExecutor{c: k3s}
	role := `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: proberotator, namespace: web}
rules:
  - {apiGroups: [""], resources: [secrets], resourceNames: [web-tls], verbs: [get, patch]}
  - {apiGroups: [""], resources: [secrets], verbs: [create]}
  - {apiGroups: [apps], resources: [deployments], resourceNames: [web, late], verbs: [get, patch]}
`
	require.NoError(t, ex.WriteFile(ctx, "/tmp/role.yml", []byte(role), 0o644))
	_, err = ex.Run(ctx, "kubectl create namespace web && kubectl -n web create deployment web --image=pause --replicas=0 && "+
		"kubectl -n web create serviceaccount proberotator && kubectl apply -f /tmp/role.yml && "+
		"kubectl -n web create rolebinding proberotator --role=proberotator --serviceaccount=web:proberotator")
	require.NoError(t, err)
	token, err := ex.Run(ctx, "kubectl -n web create token proberotator --duration=1h")
	require.NoError(t, err)
	ca, err := ex.Run(ctx, "cat /var/lib/rancher/k3s/server/tls/server-ca.crt")
	require.NoError(t, err)
	saDir := t.TempDir()
	require.NoError(t, os.WriteFile(saDir+"/token", []byte(token), 0o600))
	require.NoError(t, os.WriteFile(saDir+"/ca.crt", []byte(ca), 0o600))
	require.NoError(t, os.WriteFile(saDir+"/namespace", []byte("web"), 0o600))
	server, err := k3s.PortEndpoint(ctx, "6443/tcp", "https")
	require.NoError(t, err)

	k, err := NewKubernetesAPI(KubernetesOptions{Secret: "web-tls", Restart: []string{"deployment/web"}, InCluster: true})
	require.NoError(t, err)
	k.saDir, k.server = saDir, server

	first := testBundle(t)
	changed, err := k.Deploy(ctx, nil, first)
	require.NoError(t, err, "the secret is created by a server-side apply")
	assert.True(t, changed)
	assert.Equal(t, first.Fingerprint, secretFingerprint(ctx, t, ex))

	changed, err = k.Deploy(ctx, nil, first)
	require.NoError(t, err)
	assert.False(t, changed)

	second := testBundle(t)
	changed, err = k.Deploy(ctx, nil, second)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, second.Fingerprint, secretFingerprint(ctx, t, ex))

	out, err := ex.Run(ctx, "kubectl -n web get secret web-tls -o jsonpath='{.type} {.metadata.annotations}'")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(out, "kubernetes.io/tls"), out)
	assert.NotContains(t, out, "last-applied-configuration")
	out, err = ex.Run(ctx, `kubectl -n web get deployment web -o jsonpath='{.spec.template.metadata.annotations}'`)
	require.NoError(t, err)
	assert.Contains(t, out, "kubectl.kubernetes.io/restartedAt")

	k, err = NewKubernetesAPI(KubernetesOptions{Secret: "web-tls", Restart: []string{"deployment/late", "deployment/web"}, InCluster: true})
	require.NoError(t, err)
	k.saDir, k.server = saDir, server
	checkRestartRetry(ctx, t, ex, func(b bundle.Bundle) (bool, error) { return k.Deploy(ctx, nil, b) })

	t.Run("the role limits the agent to its secret", func(t *testing.T) {
		other, err := NewKubernetesAPI(KubernetesOptions{Secret: "someone-elses-tls", InCluster: true})
		require.NoError(t, err)
		other.saDir, other.server = saDir, server
		_, err = other.Deploy(ctx, nil, testBundle(t))
		require.ErrorContains(t, err, `403 secrets "someone-elses-tls" is forbidden`, "create alone doesn't allow an apply")
	})
}
