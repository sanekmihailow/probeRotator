package integration

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/integration/mocks"
)

func TestKubernetes_Deploy(t *testing.T) {
	b := testBundle(t)
	tbl := []struct {
		name        string
		current     string // output of "get secret", base64 pem
		applyErr    error
		wantChanged bool
		wantErr     string
		wantCmds    []string
	}{
		{name: "secret missing", wantChanged: true, wantCmds: []string{
			`kubectl --context prod -n web get secret web-tls -o 'jsonpath={.data.tls\.crt}'`,
			"mktemp -d /tmp/proberotator.XXXXXX",
			"kubectl --context prod -n web create secret tls web-tls --cert=/tmp/p.1/tls.crt --key=/tmp/p.1/tls.key " +
				"--dry-run=client -o yaml | kubectl --context prod -n web apply --server-side --force-conflicts " +
				"--field-manager=proberotator -f -",
			"kubectl --context prod -n web rollout restart deployment/web",
			"kubectl --context prod -n web rollout restart statefulset/api",
			"rm -rf /tmp/p.1",
		}},
		{name: "same certificate", current: base64.StdEncoding.EncodeToString(b.Cert), wantCmds: []string{
			`kubectl --context prod -n web get secret web-tls -o 'jsonpath={.data.tls\.crt}'`,
		}},
		{name: "apply fails, nothing restarted", applyErr: errors.New("forbidden"), wantErr: "failed to apply secret web/web-tls",
			wantCmds: []string{
				`kubectl --context prod -n web get secret web-tls -o 'jsonpath={.data.tls\.crt}'`,
				"mktemp -d /tmp/proberotator.XXXXXX",
				"kubectl --context prod -n web create secret tls web-tls --cert=/tmp/p.1/tls.crt --key=/tmp/p.1/tls.key " +
					"--dry-run=client -o yaml | kubectl --context prod -n web apply --server-side --force-conflicts " +
					"--field-manager=proberotator -f -",
				"rm -rf /tmp/p.1",
			}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			ex := &mocks.ExecutorMock{
				RunFunc: func(_ context.Context, cmd string) (string, error) {
					switch {
					case strings.Contains(cmd, "get secret"):
						if tt.current == "" {
							return "", errors.New(`secrets "web-tls" not found`)
						}
						return tt.current, nil
					case strings.HasPrefix(cmd, "mktemp"):
						return "/tmp/p.1\n", nil
					case strings.Contains(cmd, "apply"):
						return "", tt.applyErr
					}
					return "", nil
				},
				WriteFileFunc: func(context.Context, string, []byte, os.FileMode) error { return nil },
			}
			k, err := NewKubernetes(KubernetesOptions{Namespace: "web", Secret: "web-tls", Kubectl: "kubectl --context prod",
				Restart: []string{"deployment/web", "statefulset/api"}})
			require.NoError(t, err)

			changed, err := k.Deploy(t.Context(), ex, b)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantChanged, changed)
			cmds := make([]string, 0, len(ex.RunCalls()))
			for _, c := range ex.RunCalls() {
				cmds = append(cmds, c.Cmd)
			}
			assert.Equal(t, tt.wantCmds, cmds)
			for _, w := range ex.WriteFileCalls() {
				assert.Equal(t, os.FileMode(0o600), w.Mode, "staged %s must be private", w.Path)
			}
		})
	}
}

func TestNewKubernetes(t *testing.T) {
	k, err := NewKubernetes(KubernetesOptions{Secret: "s"})
	require.NoError(t, err)
	assert.Equal(t, "default", k.opts.Namespace)
	assert.Equal(t, "kubectl", k.opts.Kubectl)

	_, err = NewKubernetes(KubernetesOptions{})
	require.ErrorContains(t, err, "secret is required")
}
