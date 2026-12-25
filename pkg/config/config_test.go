package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/sanekmihailow/proberotator/pkg/integration"
)

func TestLoad(t *testing.T) {
	c, err := Load("testdata/config.yml")
	require.NoError(t, err)

	assert.Equal(t, SourceBlackbox, c.Probe.Source, "default source")
	assert.Equal(t, "http_2xx", c.Probe.Blackbox.Module, "default module")
	assert.Equal(t, "ec256", c.ACME.KeyType, "default key type")
	require.Len(t, c.Certificates, 2)

	cert := c.Certificates[0]
	assert.Equal(t, "cloudflare", cert.Provider(c.DNS))
	assert.Equal(t, "selectel", c.Certificates[1].Provider(c.DNS), "default provider")
	assert.True(t, cert.Verify)
	require.Len(t, cert.Targets, 2)

	ssh := cert.Targets[0]
	assert.Equal(t, TransportSSH, ssh.Transport, "default transport")
	assert.Equal(t, "web1:22", ssh.ID())
	assert.Equal(t, "nginx", ssh.Type)
	require.NotNil(t, ssh.Nginx)
	assert.Equal(t, "/etc/nginx/ssl/example.crt", ssh.Nginx.CertPath)
	assert.True(t, ssh.Nginx.Sudo)

	agent := cert.Targets[1]
	assert.Equal(t, "agent:web2", agent.ID())
	assert.Equal(t, "PROBEROTATOR_AGENT_WEB2_TOKEN", agent.TokenEnv)
}

func TestLoad_Errors(t *testing.T) {
	tbl := []struct {
		name, file string
		wantErrs   []string
	}{
		{name: "missing file", file: "testdata/nope.yml", wantErrs: []string{"failed to read config"}},
		{name: "unknown key", file: "testdata/unknown_key.yml", wantErrs: []string{"renew_befor_days"}},
		{name: "prometheus query without target", file: "testdata/prom_query_no_target.yml",
			wantErrs: []string{"probe.prometheus.query must contain %s"}},
		{name: "invalid", file: "testdata/invalid.yml", wantErrs: []string{
			`probe.source must be "blackbox" or "prometheus"`, "acme.email is required", `acme.key_type "dsa"`,
			"name must match", "no domains", "no dns_provider", "renew_before_days must be positive", "no probe_targets",
			`transport must be "ssh" or "agent", got "ftp"`, "agent transport needs agent_id and token_env",
			`unsupported integration "iis"`,
		}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(tt.file)
			require.Error(t, err)
			for _, want := range tt.wantErrs {
				assert.ErrorContains(t, err, want)
			}
		})
	}
}

func TestCertificate_RenewBefore(t *testing.T) {
	own := 14
	tbl := []struct {
		name   string
		cert   Certificate
		global int
		want   int
	}{
		{name: "global from env", cert: Certificate{}, global: 30, want: 30},
		{name: "own overrides global", cert: Certificate{RenewBeforeDays: &own}, global: 30, want: 14},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.cert.RenewBefore(tt.global))
		})
	}
}

func TestConfig_DuplicateNames(t *testing.T) {
	c, err := Load("testdata/config.yml")
	require.NoError(t, err)
	c.Certificates = append(c.Certificates, c.Certificates[0])
	c.Certificates[0].Targets = append(c.Certificates[0].Targets, c.Certificates[0].Targets[0])
	err = c.Validate()
	require.ErrorContains(t, err, "duplicate name")
	require.ErrorContains(t, err, "duplicate target id")
}

func TestLoadAgent(t *testing.T) {
	a, err := LoadAgent("testdata/agent.yml")
	require.NoError(t, err)
	require.Len(t, a.Certificates, 1)
	assert.Equal(t, "example", a.Certificates[0].Name)
	assert.Equal(t, "/etc/nginx/ssl/example.key", a.Certificates[0].Nginx.KeyPath)

	_, err = LoadAgent("testdata/agent_invalid.yml")
	require.ErrorContains(t, err, "missing nginx options")
}

func TestLoad_DeploymentExamples(t *testing.T) {
	c, err := Load("../../deployments/config.example.yml")
	require.NoError(t, err, "deployments/config.example.yml must stay valid")
	assert.NotEmpty(t, c.Certificates)
	a, err := LoadAgent("../../deployments/agent.example.yml")
	require.NoError(t, err, "deployments/agent.example.yml must stay valid")
	assert.NotEmpty(t, a.Certificates)
}

func TestLoad_SharedKeystores(t *testing.T) {
	t.Setenv("KS_PASS", "store-pass")

	_, err := Load("testdata/keystore_shared.yml")
	require.NoError(t, err, "jks shared in merge mode with distinct aliases is fine")

	_, err = Load("testdata/keystore_conflict.yml")
	require.ErrorContains(t, err, "keystore app1:/opt/tomcat/conf/keys.jks is shared by site-a, site-b, site-c: site-b needs keystore_type jks with keystore_mode merge")
	require.ErrorContains(t, err, `site-a and site-c use the same alias "site-a"`)

	_, err = LoadAgent("testdata/agent_keystore_conflict.yml")
	require.ErrorContains(t, err, "keystore /opt/tomcat/conf/keys.p12 is shared by site-a, site-b")
}

func TestLoadAgent_KubernetesManifest(t *testing.T) {
	f, err := os.Open("../../deployments/kubernetes/agent.yaml")
	require.NoError(t, err)
	defer f.Close()
	dec := yaml.NewDecoder(f)
	var agentYML string
	for {
		var doc struct {
			Kind string            `yaml:"kind"`
			Data map[string]string `yaml:"data"`
		}
		if err := dec.Decode(&doc); err != nil {
			break
		}
		if doc.Kind == "ConfigMap" {
			agentYML = doc.Data["agent.yml"]
		}
	}
	require.NotEmpty(t, agentYML, "deployments/kubernetes/agent.yaml must have the agent.yml ConfigMap")
	path := filepath.Join(t.TempDir(), "agent.yml")
	require.NoError(t, os.WriteFile(path, []byte(agentYML), 0o600))
	a, err := LoadAgent(path)
	require.NoError(t, err, "agent.yml in the kubernetes manifest must stay valid")
	require.Len(t, a.Certificates, 1)
	assert.True(t, a.Certificates[0].Kubernetes.InCluster)
}

func TestLoad_InClusterIsNotForSSH(t *testing.T) {
	c, err := Load("testdata/config.yml")
	require.NoError(t, err)
	c.Certificates[1].Targets[0].Config = integration.Config{Type: "kubernetes",
		Kubernetes: &integration.KubernetesOptions{Secret: "s", InCluster: true}}
	require.ErrorContains(t, c.Validate(), "kubernetes in_cluster is for an agent running in the cluster, not for ssh")
}

func TestLoadAgent_FileModes(t *testing.T) {
	tbl := []struct{ name, yaml, wantErr string }{
		{name: "unquoted", yaml: "integration: nginx, nginx: {cert_path: /a.crt, key_path: /a.key, key_mode: 0640}"},
		{name: "quoted", yaml: `integration: nginx, nginx: {cert_path: /a.crt, key_path: /a.key, key_mode: "0640"}`},
		{name: "invalid", yaml: "integration: nginx, nginx: {cert_path: /a.crt, key_path: /a.key, key_mode: rw}", wantErr: `key_mode "rw"`},
		{name: "cert_mode of haproxy", yaml: "integration: haproxy, haproxy: {pem_path: /a.pem, cert_mode: 0644}",
			wantErr: "cert_mode"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "agent.yml")
			require.NoError(t, os.WriteFile(file, []byte("certificates:\n  - {name: example, "+tt.yaml+"}\n"), 0o600))
			a, err := LoadAgent(file)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "0640", a.Certificates[0].Nginx.KeyMode)
		})
	}
}

func TestConfig_ProbeTargetResolve(t *testing.T) {
	c, err := Load("testdata/config.yml")
	require.NoError(t, err)
	c.Certificates[0].ProbeTargets = []string{"example.com:443:10.0.0.5"}
	require.NoError(t, c.Validate())

	c.Certificates[0].ProbeTargets = []string{"example.com:443:origin"}
	require.ErrorContains(t, c.Validate(), `"origin" is not an ip address`)

	c.Certificates[0].ProbeTargets = []string{"example.com:443:10.0.0.5"}
	c.Probe.Source, c.Probe.Prometheus.URL = SourcePrometheus, "http://prometheus:9090"
	require.ErrorContains(t, c.Validate(), "an ip address needs probe.source blackbox")
}

func TestLoad_Templates(t *testing.T) {
	const conf = `
templates:
  nginx: &nginx {test_cmd: "sudo -n /usr/sbin/nginx -t", reload_cmd: "sudo -n /usr/bin/systemctl reload nginx"%s}
probe:
  blackbox: {url: "http://127.0.0.1:9115"}
acme: {email: admin@example.com}
dns: {default_provider: selectelv2}
certificates:
  - name: example
    domains: [example.com]
    probe_targets: ["example.com:443"]
    targets:
      - transport: agent
        agent_id: web2
        token_env: AGENT_TOKEN
        integration: nginx
        nginx:
          <<: *nginx
          cert_path: /a.crt
          key_path: /a.key
          key_mode: 0640
          reload_cmd: nginx -s reload
`
	file := filepath.Join(t.TempDir(), "config.yml")
	require.NoError(t, os.WriteFile(file, fmt.Appendf(nil, conf, ""), 0o600))
	c, err := Load(file)
	require.NoError(t, err)
	assert.Equal(t, &integration.FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", KeyMode: "0640", TestCmd: "sudo -n /usr/sbin/nginx -t",
		ReloadCmd: "nginx -s reload"}, c.Certificates[0].Targets[0].Nginx, "own keys win over the template")

	require.NoError(t, os.WriteFile(file, fmt.Appendf(nil, conf, ", relod_cmd: x"), 0o600))
	_, err = Load(file)
	require.ErrorContains(t, err, "relod_cmd", "a typo in a template is found where it is used")
}

func TestLoad_AgentTargetIntegration(t *testing.T) {
	keystore := func(certAlias string) integration.Config {
		return integration.Config{Type: "tomcat", Tomcat: &integration.TomcatOptions{KeystorePath: "/k.jks", KeystoreType: "jks",
			KeystorePasswordEnv: "PASSWORD_OF_THE_AGENT_HOST", KeystoreAlias: certAlias}}
	}
	tbl := []struct {
		name          string
		first, second integration.Config
		wantErr       string
	}{
		{name: "described on the agent"},
		{name: "keystore password is on the agent", first: keystore("a"), second: keystore("b")},
		{name: "same alias on one agent", first: keystore("a"), second: keystore("a"), wantErr: `use the same alias "a"`},
		{name: "in cluster", first: integration.Config{Type: "kubernetes",
			Kubernetes: &integration.KubernetesOptions{Secret: "s", InCluster: true}}},
		{name: "invalid", first: integration.Config{Type: "nginx", Nginx: &integration.FileOptions{CertPath: "a.crt"}},
			wantErr: "must be absolute paths"},
		{name: "options without integration", first: integration.Config{Nginx: &integration.FileOptions{CertPath: "/a.crt"}},
			wantErr: "integration is not set"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Load("testdata/config.yml")
			require.NoError(t, err)
			for i, conf := range []integration.Config{tt.first, tt.second} {
				c.Certificates[i].Targets = []Target{{Transport: TransportAgent, AgentID: "web2", TokenEnv: "T", Config: conf}}
			}
			if tt.wantErr != "" {
				require.ErrorContains(t, c.Validate(), tt.wantErr)
				return
			}
			require.NoError(t, c.Validate())
		})
	}
}
