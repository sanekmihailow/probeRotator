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
