package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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
	"github.com/sanekmihailow/proberotator/pkg/store"
)

// TestAgentPod_InK3s runs the whole kubernetes path: the daemon on this host serves a stored
// certificate over https, the agent runs as a pod in k3s from deployments/kubernetes/agent.yaml,
// pulls the certificate and writes the tls secret with its service account. Then a new
// certificate appears in the daemon's store and the pod updates the secret.
//
// It needs the proberotator image: make e2e-k8s builds it and sets PROBEROTATOR_TEST_IMAGE.
func TestAgentPod_InK3s(t *testing.T) {
	image := os.Getenv("PROBEROTATOR_TEST_IMAGE")
	if image == "" || testing.Short() {
		t.Skip("set PROBEROTATOR_TEST_IMAGE, see make e2e-k8s")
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
	kube := func(cmd string) string {
		code, r, err := k3s.Exec(ctx, []string{"sh", "-c", cmd}, tcexec.Multiplexed())
		require.NoError(t, err)
		out, _ := io.ReadAll(r)
		require.Equal(t, 0, code, "%s: %s", cmd, out)
		return string(out)
	}

	// the image goes into k3s containerd, the pod never pulls it
	saved, err := exec.CommandContext(ctx, "docker", "save", image).Output() //nolint:gosec // test image name
	require.NoError(t, err)
	require.NoError(t, k3s.CopyToContainer(ctx, saved, "/tmp/image.tar", 0o644))
	kube("ctr -n k8s.io images import /tmp/image.tar")

	// pods reach this host through the docker bridge gateway of the k3s container
	info, err := k3s.Inspect(ctx)
	require.NoError(t, err)
	var gateway string
	for _, n := range info.NetworkSettings.Networks {
		if n.Gateway.IsValid() {
			gateway = n.Gateway.String()
		}
	}
	require.NotEmpty(t, gateway, "no gateway of the k3s container")

	dir := t.TempDir()
	apiCert, apiKey := certForIP(t, net.ParseIP(gateway))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "api.crt"), apiCert, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "api.key"), apiKey, 0o600))

	first := storedBundle(t, 60)
	st, err := store.New(filepath.Join(dir, "st"))
	require.NoError(t, err)
	require.NoError(t, st.Save(first, time.Now(), nil))

	bb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "probe_success 1\nprobe_ssl_earliest_cert_expiry %d\n", time.Now().AddDate(0, 0, 60).Unix())
	}))
	defer bb.Close()
	t.Setenv("SELECTEL_API_TOKEN", "token")
	t.Setenv("PROBEROTATOR_AGENT_K8S_TOKEN", "token-of-the-k8s-agent")
	cfg := filepath.Join(dir, "config.yml")
	require.NoError(t, os.WriteFile(cfg, []byte(`
probe:
  blackbox: {url: "`+bb.URL+`", module: tls_expiry}
acme: {email: admin@example.com}
dns: {default_provider: selectel}
certificates:
  - name: example
    domains: [example.com]
    probe_targets: ["example.com:443"]
    targets:
      - transport: agent
        agent_id: k8s
        token_env: PROBEROTATOR_AGENT_K8S_TOKEN
        integration: kubernetes
        kubernetes: {in_cluster: true, namespace: web, secret: example-com-tls}
`), 0o600))

	l, err := net.Listen("tcp", "0.0.0.0:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	d := daemonCmd{configOpts: configOpts{Config: cfg, RenewBeforeDays: 30}, storageOpts: storageOpts{Storage: filepath.Join(dir, "st")},
		issuerOpts: issuerOpts{Issuer: issuerLib}, Interval: time.Hour, Listen: fmt.Sprintf("0.0.0.0:%d", port),
		TLSCert: filepath.Join(dir, "api.crt"), TLSKey: filepath.Join(dir, "api.key")}
	dctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { _ = d.run(dctx) }()

	// the real manifest, only image, server, token, ca and interval replaced
	manifest, err := os.ReadFile("../../deployments/kubernetes/agent.yaml")
	require.NoError(t, err)
	m := string(manifest)
	m = strings.Replace(m, "image: docker.io/sanekmihailow/proberotator:latest", "image: "+image, 1)
	m = strings.Replace(m, `"https://rotator.example.com:8443"`, fmt.Sprintf(`"https://%s:%d"`, gateway, port), 1)
	m = strings.Replace(m, "token: change-me-to-the-agent-token", "token: token-of-the-k8s-agent", 1)
	m = strings.Replace(m, "    -----BEGIN CERTIFICATE-----\n    ca of the rotator api (--tls-cert of the daemon), drop api-ca.crt for a public ca\n    -----END CERTIFICATE-----\n",
		indent(string(apiCert), "    "), 1)
	m = strings.Replace(m, "            - {name: PROBEROTATOR_AGENT_CONFIG, value: /etc/proberotator/agent.yml}",
		"            - {name: PROBEROTATOR_AGENT_CONFIG, value: /etc/proberotator/agent.yml}\n"+
			"            - {name: PROBEROTATOR_AGENT_INTERVAL, value: 10s}", 1)
	require.NoError(t, k3s.CopyToContainer(ctx, []byte(m), "/tmp/agent.yaml", 0o644))
	kube("kubectl create namespace web && kubectl apply -f /tmp/agent.yaml")

	secretFP := func() string {
		code, r, err := k3s.Exec(ctx, []string{"kubectl", "-n", "web", "get", "secret", "example-com-tls",
			"-o", `jsonpath={.data.tls\.crt}`}, tcexec.Multiplexed())
		if err != nil || code != 0 {
			return ""
		}
		out, _ := io.ReadAll(r)
		pemData, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
		if err != nil {
			return ""
		}
		fp, _ := bundle.Fingerprint(pemData)
		return fp
	}
	logs := func() string {
		code, r, _ := k3s.Exec(ctx, []string{"sh", "-c", "kubectl -n proberotator get pods -o wide; " +
			"kubectl -n proberotator logs deploy/proberotator-agent --tail=30"}, tcexec.Multiplexed())
		out, _ := io.ReadAll(r)
		return fmt.Sprintf("exit %d\n%s", code, out)
	}

	if !assert.Eventually(t, func() bool { return secretFP() == first.Fingerprint }, 3*time.Minute, 2*time.Second,
		"the pod must create the secret") {
		t.Fatal(logs())
	}

	second := storedBundle(t, 90)
	require.NoError(t, st.Save(second, time.Now(), nil))
	if !assert.Eventually(t, func() bool { return secretFP() == second.Fingerprint }, time.Minute, 2*time.Second,
		"the pod must pick up the renewed certificate") {
		t.Fatal(logs())
	}
	assert.Contains(t, logs(), "updated secret web/example-com-tls via the api")

	// the same agent without agent.yml, the secret is described on the rotator
	kube("kubectl -n proberotator set env deploy/proberotator-agent PROBEROTATOR_AGENT_REMOTE=true PROBEROTATOR_AGENT_CONFIG=/none.yml")
	kube("kubectl -n proberotator rollout status deploy/proberotator-agent --timeout=60s")
	third := storedBundle(t, 120)
	require.NoError(t, st.Save(third, time.Now(), nil))
	if !assert.Eventually(t, func() bool { return secretFP() == third.Fingerprint }, time.Minute, 2*time.Second,
		"the pod must take the target from the rotator") {
		t.Fatal(logs())
	}
	assert.Equal(t, "kubernetes.io/tls", kube("kubectl -n web get secret example-com-tls -o jsonpath={.type}"))
}

// certForIP makes a self-signed server certificate for an ip address, the agent pins it as its ca.
func certForIP(t *testing.T, ip net.IP) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rotator"}, IPAddresses: []net.IP{ip},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func storedBundle(t *testing.T, days int) bundle.Bundle {
	t.Helper()
	certPEM, keyPEM, err := bundle.SelfSigned([]string{"example.com"}, time.Now().AddDate(0, 0, days))
	require.NoError(t, err)
	b, err := bundle.New("example", []string{"example.com"}, certPEM, keyPEM, nil)
	require.NoError(t, err)
	return b
}

func indent(s, prefix string) string {
	var buf bytes.Buffer
	for line := range strings.SplitSeq(strings.TrimRight(s, "\n"), "\n") {
		buf.WriteString(prefix + line + "\n")
	}
	return buf.String()
}
