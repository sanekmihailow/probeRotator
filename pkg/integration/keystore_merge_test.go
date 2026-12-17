package integration

import (
	"bytes"
	"crypto/x509"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pavlo-v-chernykh/keystore-go/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/executor"
)

// foreignJKS makes a jks with entries proberotator doesn't own: a key protected by its own
// password and a trusted ca certificate.
func foreignJKS(t *testing.T, storePass string) []byte {
	t.Helper()
	other := chainBundle(t, false)
	key, err := parseKey(other.Key)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	chain, err := parseChain(other.Cert)
	require.NoError(t, err)

	ks := keystore.New()
	require.NoError(t, ks.SetPrivateKeyEntry("other", keystore.PrivateKeyEntry{CreationTime: time.Now(), PrivateKey: der,
		CertificateChain: []keystore.Certificate{{Type: "X509", Content: chain[0].Raw}}}, []byte("other-key-pass")))
	require.NoError(t, ks.SetTrustedCertificateEntry("trusted-ca", keystore.TrustedCertificateEntry{CreationTime: time.Now(),
		Certificate: keystore.Certificate{Type: "X509", Content: chain[1].Raw}}))
	var buf bytes.Buffer
	require.NoError(t, ks.Store(&buf, []byte(storePass)))
	return buf.Bytes()
}

func loadJKS(t *testing.T, data []byte, storePass string) keystore.KeyStore {
	t.Helper()
	ks := keystore.New()
	require.NoError(t, ks.Load(bytes.NewReader(data), []byte(storePass)))
	return ks
}

func TestKeystoreSpec_MergeKeepsOtherEntries(t *testing.T) {
	existing := foreignJKS(t, "store-pass")
	before := loadJKS(t, existing, "store-pass")
	otherBefore, err := before.GetPrivateKeyEntry("other", []byte("other-key-pass"))
	require.NoError(t, err)

	spec := keystoreSpec{kind: keystoreJKS, mode: keystoreMerge, password: "store-pass"}
	first := chainBundle(t, false)
	merged, err := spec.encode(first, existing)
	require.NoError(t, err)
	second := chainBundle(t, true)
	second.Name = "site-b"
	merged, err = spec.encode(second, merged)
	require.NoError(t, err)
	renewed := chainBundle(t, false)
	merged, err = spec.encode(renewed, merged)
	require.NoError(t, err)

	after := loadJKS(t, merged, "store-pass")
	aliases := after.Aliases()
	slices.Sort(aliases)
	assert.Equal(t, []string{"example", "other", "site-b", "trusted-ca"}, aliases)
	otherAfter, err := after.GetPrivateKeyEntry("other", []byte("other-key-pass"))
	require.NoError(t, err, "a key with its own password still opens with it")
	assert.Equal(t, otherBefore.PrivateKey, otherAfter.PrivateKey)
	assert.True(t, after.IsTrustedCertificateEntry("trusted-ca"))

	fp, err := spec.fingerprint(merged, "example")
	require.NoError(t, err)
	assert.Equal(t, renewed.Fingerprint, fp, "own alias replaced by the renewed certificate")
	fp, err = spec.fingerprint(merged, "site-b")
	require.NoError(t, err)
	assert.Equal(t, second.Fingerprint, fp)

	t.Run("replace mode drops other entries", func(t *testing.T) {
		data, err := keystoreSpec{kind: keystoreJKS, mode: keystoreReplace, password: "store-pass"}.encode(first, existing)
		require.NoError(t, err)
		assert.Equal(t, []string{"example"}, loadJKS(t, data, "store-pass").Aliases())
	})

	t.Run("wrong store password", func(t *testing.T) {
		_, err := keystoreSpec{kind: keystoreJKS, mode: keystoreMerge, password: "wrong-pass"}.encode(first, existing)
		require.ErrorContains(t, err, "failed to open the existing jks")
	})

	t.Run("not a jks", func(t *testing.T) {
		p12, err := keystoreSpec{kind: keystorePKCS12, password: "store-pass"}.encode(first, nil)
		require.NoError(t, err)
		_, err = spec.encode(first, p12)
		require.ErrorContains(t, err, "not a jks file")
	})
}

func TestTomcat_DeployMerge(t *testing.T) {
	t.Setenv("TOMCAT_KS_PASS", "store-pass")
	t.Setenv("WRONG_PASS", "wrong-pass")
	dir := t.TempDir()
	ksPath := filepath.Join(dir, "keys.jks")
	require.NoError(t, os.WriteFile(ksPath, foreignJKS(t, "store-pass"), 0o600))
	mk := func(passEnv string) *Files {
		f, err := NewTomcat(TomcatOptions{KeystorePath: ksPath, KeystoreType: "jks", KeystorePasswordEnv: passEnv,
			FileOptions: FileOptions{ReloadCmd: "-"}})
		require.NoError(t, err)
		return f
	}

	siteA := chainBundle(t, false)
	siteA.Name = "site-a"
	siteB := chainBundle(t, false)
	siteB.Name = "site-b"
	for _, b := range []bundle.Bundle{siteA, siteB} {
		changed, err := mk("TOMCAT_KS_PASS").Deploy(t.Context(), executor.Local{}, b)
		require.NoError(t, err)
		assert.True(t, changed)
	}
	changed, err := mk("TOMCAT_KS_PASS").Deploy(t.Context(), executor.Local{}, siteA)
	require.NoError(t, err)
	assert.False(t, changed, "site-a entry is current, nothing to do")

	data, err := os.ReadFile(ksPath) //nolint:gosec // test path
	require.NoError(t, err)
	aliases := loadJKS(t, data, "store-pass").Aliases()
	slices.Sort(aliases)
	assert.Equal(t, []string{"other", "site-a", "site-b", "trusted-ca"}, aliases)

	renewed := chainBundle(t, false)
	renewed.Name = "site-a"
	_, err = mk("WRONG_PASS").Deploy(t.Context(), executor.Local{}, renewed)
	require.ErrorContains(t, err, "failed to open the existing jks")
	after, err := os.ReadFile(ksPath) //nolint:gosec // test path
	require.NoError(t, err)
	assert.Equal(t, data, after, "keystore untouched when it can't be opened")
}

func TestTomcat_DeployMergeCreatesMissingKeystore(t *testing.T) {
	t.Setenv("TOMCAT_KS_PASS", "store-pass")
	ksPath := filepath.Join(t.TempDir(), "conf", "new.jks")
	f, err := NewTomcat(TomcatOptions{KeystorePath: ksPath, KeystoreType: "jks", KeystorePasswordEnv: "TOMCAT_KS_PASS",
		FileOptions: FileOptions{ReloadCmd: "-"}})
	require.NoError(t, err)
	_, err = f.Deploy(t.Context(), executor.Local{}, chainBundle(t, false))
	require.NoError(t, err)
	data, err := os.ReadFile(ksPath) //nolint:gosec // test path
	require.NoError(t, err)
	assert.Equal(t, []string{"example"}, loadJKS(t, data, "store-pass").Aliases())
}

// TestKeystoreSpec_MergeKeytool merges into a keystore made by keytool and checks it with keytool.
func TestKeystoreSpec_MergeKeytool(t *testing.T) {
	if testing.Short() {
		t.Skip("container test")
	}
	ctx := t.Context()
	java, err := testcontainers.Run(ctx, "eclipse-temurin:21-jre", testcontainers.WithEntrypoint("sleep", "infinity"))
	testcontainers.CleanupContainer(t, java)
	require.NoError(t, err)
	run := func(cmd ...string) string {
		code, r, err := java.Exec(ctx, cmd, tcexec.Multiplexed())
		require.NoError(t, err)
		out, err := io.ReadAll(r)
		require.NoError(t, err)
		require.Equal(t, 0, code, string(out))
		return string(out)
	}
	run("keytool", "-genkeypair", "-alias", "legacy-app", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=legacy",
		"-keystore", "/tmp/keys.jks", "-storetype", "JKS", "-storepass", "store-pass", "-keypass", "own-key-pass")
	run("keytool", "-genkeypair", "-alias", "example", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=old-example",
		"-keystore", "/tmp/keys.jks", "-storetype", "JKS", "-storepass", "store-pass", "-keypass", "store-pass")

	rc, err := java.CopyFileFromContainer(ctx, "/tmp/keys.jks")
	require.NoError(t, err)
	existing, err := io.ReadAll(rc)
	require.NoError(t, err)
	_ = rc.Close()

	b := chainBundle(t, false)
	merged, err := keystoreSpec{kind: keystoreJKS, mode: keystoreMerge, password: "store-pass"}.encode(b, existing)
	require.NoError(t, err)
	require.NoError(t, java.CopyToContainer(ctx, merged, "/tmp/merged.jks", 0o644))

	out := run("keytool", "-list", "-v", "-alias", "example", "-keystore", "/tmp/merged.jks", "-storepass", "store-pass")
	assert.Contains(t, out, "Owner: CN=example.com", "own alias replaced")
	assert.Contains(t, out, "Certificate chain length: 2")
	out = run("keytool", "-list", "-v", "-alias", "legacy-app", "-keystore", "/tmp/merged.jks", "-storepass", "store-pass")
	assert.Contains(t, out, "Owner: CN=legacy", "foreign entry kept")
	run("keytool", "-importkeystore", "-srckeystore", "/tmp/merged.jks", "-srcstorepass", "store-pass", "-srcalias", "legacy-app",
		"-srckeypass", "own-key-pass", "-destkeystore", "/tmp/check.p12", "-deststorepass", "check-pass")
}

func TestConfig_KeystoreUse(t *testing.T) {
	tbl := []struct {
		name  string
		cfg   Config
		want  KeystoreUse
		wantK bool
	}{
		{name: "jks defaults to merge and the certificate name", cfg: Config{Type: "tomcat",
			Tomcat: &TomcatOptions{KeystorePath: "/k.jks", KeystoreType: "jks"}}, want: KeystoreUse{File: "/k.jks", Alias: "site-a", Merge: true}, wantK: true},
		{name: "explicit alias", cfg: Config{Type: "tomcat", Tomcat: &TomcatOptions{KeystorePath: "/k.jks", KeystoreType: "jks",
			KeystoreAlias: "tomcat"}}, want: KeystoreUse{File: "/k.jks", Alias: "tomcat", Merge: true}, wantK: true},
		{name: "pkcs12 replaces", cfg: Config{Type: "tomcat", Tomcat: &TomcatOptions{KeystorePath: "/k.p12"}},
			want: KeystoreUse{File: "/k.p12", Alias: "site-a"}, wantK: true},
		{name: "pem only", cfg: Config{Type: "tomcat", Tomcat: &TomcatOptions{FileOptions: FileOptions{CertPath: "/a", KeyPath: "/b"}}}},
		{name: "not tomcat", cfg: Config{Type: "nginx"}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := tt.cfg.KeystoreUse("site-a")
			assert.Equal(t, tt.wantK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}
