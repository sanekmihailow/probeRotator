// Package pebbletest starts pebble, the test acme server, with pebble-challtestsrv, the test
// dns server pebble validates dns-01 challenges against.
package pebbletest

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Server is a running pebble with challtestsrv.
type Server struct {
	Directory    string // acme directory url
	Challtestsrv string // management api url, POST /set-txt {"host","value"}, /clear-txt {"host"}
	CACert       string // file with the ca of pebble's https endpoint, for LEGO_CA_CERTIFICATES
	ExecScript   string // script for lego's exec dns provider (EXEC_PATH) writing txt records to challtestsrv
}

// execScript sets txt records in challtestsrv, args: present|cleanup <fqdn> <value>.
const execScript = `#!/bin/sh
set -e
case "$1" in
  present) curl -sf -X POST -d "{\"host\":\"$2\",\"value\":\"$3\"}" "%[1]s/set-txt" ;;
  cleanup) curl -sf -X POST -d "{\"host\":\"$2\"}" "%[1]s/clear-txt" ;;
esac
`

// Start runs both containers on a private network, skipping the test under -short.
// Tests using ExecScript set EXEC_SEQUENCE_INTERVAL low: lego's exec provider waits 60s
// between domains by default.
func Start(t *testing.T) Server {
	t.Helper()
	if testing.Short() {
		t.Skip("container test")
	}
	ctx := t.Context()
	nw, err := network.New(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nw.Remove(context.Background()) })

	dnsSrv, err := testcontainers.Run(ctx, "ghcr.io/letsencrypt/pebble-challtestsrv:latest",
		testcontainers.WithCmd("-defaultIPv6", "", "-defaultIPv4", "127.0.0.1"),
		testcontainers.WithExposedPorts("8055/tcp"),
		network.WithNetwork([]string{"challtestsrv"}, nw),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("8055/tcp")),
	)
	testcontainers.CleanupContainer(t, dnsSrv)
	require.NoError(t, err)

	pebble, err := testcontainers.Run(ctx, "ghcr.io/letsencrypt/pebble:latest",
		testcontainers.WithCmd("-config", "test/config/pebble-config.json", "-dnsserver", "challtestsrv:8053"),
		testcontainers.WithEnv(map[string]string{"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0"}),
		testcontainers.WithExposedPorts("14000/tcp"),
		network.WithNetwork([]string{"pebble"}, nw),
		// the docker proxy opens the port before pebble serves it, and pebble logs that it is ready
		// before it listens: only an answer over https tells it is up
		testcontainers.WithWaitStrategy(wait.ForHTTP("/dir").WithPort("14000/tcp").WithTLS(true).WithAllowInsecure(true)),
	)
	testcontainers.CleanupContainer(t, pebble)
	require.NoError(t, err)

	pebbleURL, err := pebble.PortEndpoint(ctx, "14000/tcp", "https")
	require.NoError(t, err)
	challURL, err := dnsSrv.PortEndpoint(ctx, "8055/tcp", "http")
	require.NoError(t, err)

	rc, err := pebble.CopyFileFromContainer(ctx, "/test/certs/pebble.minica.pem")
	require.NoError(t, err)
	defer rc.Close()
	ca, err := io.ReadAll(rc)
	require.NoError(t, err)
	caFile := filepath.Join(t.TempDir(), "pebble.minica.pem")
	require.NoError(t, os.WriteFile(caFile, ca, 0o600))

	script := filepath.Join(t.TempDir(), "challtestsrv.sh")
	require.NoError(t, os.WriteFile(script, []byte(fmt.Sprintf(execScript, challURL)), 0o700)) //nolint:gosec // test script

	return Server{Directory: pebbleURL + "/dir", Challtestsrv: challURL, CACert: caFile, ExecScript: script}
}
