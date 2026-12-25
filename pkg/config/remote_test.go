package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/integration"
)

func nginxTarget(cert string, opts integration.FileOptions) RemoteTarget {
	return RemoteTarget{Certificate: cert, Target: "agent:web2", Config: integration.Config{Type: "nginx", Nginx: &opts}}
}

func TestTargets_RoundTrip(t *testing.T) {
	want := []RemoteTarget{
		nginxTarget("a", integration.FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", KeyMode: "0640", ReloadCmd: "-"}),
		{Certificate: "b", Target: "k8s", Config: integration.Config{Type: "kubernetes", Kubernetes: &integration.KubernetesOptions{
			Secret: "s", InCluster: true, Restart: []string{"deployment/web"}}}},
	}
	data, err := EncodeTargets(want)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "test_cmd", "options that are not set stay out")
	assert.NotContains(t, string(data), "haproxy", "other integrations stay out")
	got, err := DecodeTargets(data)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestDecodeTargets_KeepsGoodOnes(t *testing.T) {
	got, err := DecodeTargets([]byte(`
targets:
  - {certificate: new, target: x, integration: nginx, nginx: {cert_path: /a, option_of_the_future: 1}}
  - {certificate: ../up, target: x, integration: nginx, nginx: {cert_path: /a}}
  - {certificate: good, target: x, integration: nginx, nginx: {cert_path: /a}}
`))
	require.ErrorContains(t, err, "option_of_the_future")
	require.ErrorContains(t, err, "certificate name must match")
	require.Len(t, got, 1)
	assert.Equal(t, "good", got[0].Certificate)

	_, err = DecodeTargets([]byte("<html>"))
	require.ErrorContains(t, err, "failed to decode targets")
}

func TestMergeAgent(t *testing.T) {
	server := integration.FileOptions{CertPath: "/etc/nginx/ssl/a.crt", KeyPath: "/etc/nginx/ssl/a.key", ReloadCmd: "reload", Sudo: true}
	tbl := []struct {
		name, agent string
		remote      []RemoteTarget
		want        []integration.Config
		wantNotes   []string
		wantErr     string
	}{
		{name: "no agent.yml", remote: []RemoteTarget{nginxTarget("a", server)},
			want: []integration.Config{{Type: "nginx", Nginx: &server}}},
		{name: "path is overridden", remote: []RemoteTarget{nginxTarget("a", server)},
			agent: "certificates: [{name: a, integration: nginx, nginx: {cert_path: /etc/ssl/a.crt, reload_cmd: reload}}]",
			want: []integration.Config{{Type: "nginx", Nginx: &integration.FileOptions{CertPath: "/etc/ssl/a.crt",
				KeyPath: "/etc/nginx/ssl/a.key", ReloadCmd: "reload", Sudo: true}}},
			wantNotes: []string{"[WARN] a: nginx cert_path /etc/ssl/a.crt is taken from agent.yml, " +
				"/etc/nginx/ssl/a.crt from the server is not applied"}},
		{name: "explicit false and an unquoted mode", remote: []RemoteTarget{nginxTarget("a", server)},
			agent: "certificates: [{name: a, integration: nginx, nginx: {sudo: false, key_mode: 0640}}]",
			want: []integration.Config{{Type: "nginx", Nginx: &integration.FileOptions{CertPath: "/etc/nginx/ssl/a.crt",
				KeyPath: "/etc/nginx/ssl/a.key", ReloadCmd: "reload", KeyMode: "0640"}}},
			wantNotes: []string{"[INFO] a: nginx key_mode 0640 is taken from agent.yml, the server doesn't set it",
				"[WARN] a: nginx sudo false is taken from agent.yml, true from the server is not applied"}},
		{name: "another integration replaces", remote: []RemoteTarget{nginxTarget("a", server)},
			agent:     "certificates: [{name: a, integration: haproxy, haproxy: {pem_path: /a.pem}}]",
			want:      []integration.Config{{Type: "haproxy", HAProxy: &integration.HAProxyOptions{PemPath: "/a.pem"}}},
			wantNotes: []string{"[WARN] a: integration haproxy is taken from agent.yml, nginx (agent:web2) from the server is not applied"}},
		{name: "certificate only in agent.yml", remote: []RemoteTarget{nginxTarget("a", server)},
			agent: "certificates: [{name: b, integration: haproxy, haproxy: {pem_path: /b.pem}}]",
			want: []integration.Config{{Type: "haproxy", HAProxy: &integration.HAProxyOptions{PemPath: "/b.pem"}},
				{Type: "nginx", Nginx: &server}}},
		{name: "two targets of one kind", remote: []RemoteTarget{nginxTarget("a", server), nginxTarget("a", server), nginxTarget("b", server)},
			agent: "certificates: [{name: a, integration: nginx, nginx: {cert_path: /x.crt}}]",
			want:  []integration.Config{{Type: "nginx", Nginx: &server}}, wantErr: "it's not clear which one agent.yml overrides"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "agent.yml")
			if tt.agent != "" {
				require.NoError(t, os.WriteFile(file, []byte(tt.agent), 0o600))
			}
			local, err := LoadAgentOverrides(file)
			require.NoError(t, err)
			certs, notes, err := MergeAgent(tt.remote, local)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
			got := make([]integration.Config, 0, len(certs))
			for _, c := range certs {
				got = append(got, c.Config)
			}
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantNotes, notes)
		})
	}
}

func TestMergeAgent_KeystoreConflict(t *testing.T) {
	keystore := func(name string) RemoteTarget {
		return RemoteTarget{Certificate: name, Config: integration.Config{Type: "tomcat", Tomcat: &integration.TomcatOptions{
			KeystorePath: "/k.p12", KeystorePasswordEnv: "P"}}}
	}
	certs, _, err := MergeAgent([]RemoteTarget{keystore("a"), nginxTarget("b", integration.FileOptions{}), keystore("c")}, nil)
	require.ErrorContains(t, err, "keystore /k.p12 is shared by a, c")
	require.Len(t, certs, 1, "conflicting certificates are left out, the others stay")
	assert.Equal(t, "b", certs[0].Name)
}

func TestLoadAgentOverrides_Errors(t *testing.T) {
	tbl := []struct{ name, yaml, wantErr string }{
		{name: "typo", yaml: "certificates: [{name: a, integration: nginx, nginx: {cert_pth: /a}}]", wantErr: "cert_pth"},
		{name: "no integration", yaml: "certificates: [{name: a, nginx: {cert_path: /a}}]", wantErr: "integration is not set"},
		{name: "bad name", yaml: "certificates: [{name: ../a, integration: nginx}]", wantErr: "name must match"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "agent.yml")
			require.NoError(t, os.WriteFile(file, []byte(tt.yaml), 0o600))
			_, err := LoadAgentOverrides(file)
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}
