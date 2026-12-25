package integration

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/executor"
)

// chainBundle makes a bundle with a leaf signed by an intermediate, the leaf key is ec in
// sec1 form (as lego writes it) or rsa in pkcs1 form.
func chainBundle(t *testing.T, rsaKey bool) bundle.Bundle {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)

	var leafKey crypto.Signer
	var keyPEM []byte
	if rsaKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		leafKey, keyPEM = k, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalECPrivateKey(k)
		require.NoError(t, err)
		leafKey, keyPEM = k, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "example.com"},
		DNSNames: []string{"example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	require.NoError(t, err)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	full := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...)
	b, err := bundle.New("example", []string{"example.com"}, full, keyPEM, caPEM)
	require.NoError(t, err)
	return b
}

func TestKeystoreSpec_RoundTrip(t *testing.T) {
	for _, kind := range []string{keystorePKCS12, keystorePKCS12Legacy, keystoreJKS} {
		for _, rsaKey := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s rsa=%v", kind, rsaKey), func(t *testing.T) {
				b := chainBundle(t, rsaKey)
				spec := keystoreSpec{kind: kind, alias: "tomcat", password: "s3cret"}
				data, err := spec.encode(b, nil)
				require.NoError(t, err)
				fp, err := spec.fingerprint(data, "tomcat")
				require.NoError(t, err)
				assert.Equal(t, b.Fingerprint, fp)

				_, err = keystoreSpec{kind: kind, alias: "tomcat", password: "wrong"}.fingerprint(data, "tomcat")
				require.Error(t, err, "wrong password must not open the keystore")
			})
		}
	}
}

func TestTomcat_DeployKeystore(t *testing.T) {
	t.Setenv("TOMCAT_KS_PASS", "s3cret")
	dir := t.TempDir()
	reloadLog := filepath.Join(dir, "reload.log")
	f, err := NewTomcat(TomcatOptions{KeystorePath: dir + "/conf/tomcat.p12", KeystorePasswordEnv: "TOMCAT_KS_PASS",
		FileOptions: FileOptions{ReloadCmd: "echo restarted >> " + executor.Quote(reloadLog)}})
	require.NoError(t, err)
	reloads := func() int {
		data, _ := os.ReadFile(reloadLog) //nolint:gosec // test path
		return strings.Count(string(data), "restarted")
	}

	first := chainBundle(t, false)
	changed, err := f.Deploy(t.Context(), executor.Local{}, first)
	require.NoError(t, err)
	assert.True(t, changed)
	st, err := os.Stat(dir + "/conf/tomcat.p12")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "keystore holds the private key")
	assert.NoFileExists(t, dir+"/conf/tomcat.crt", "no pem files without cert_path")
	assert.Equal(t, 1, reloads())

	changed, err = f.Deploy(t.Context(), executor.Local{}, first)
	require.NoError(t, err)
	assert.False(t, changed, "keystore with the same certificate is left alone")
	assert.Equal(t, 1, reloads())

	second := chainBundle(t, false)
	changed, err = f.Deploy(t.Context(), executor.Local{}, second)
	require.NoError(t, err)
	assert.True(t, changed)
	data, err := os.ReadFile(dir + "/conf/tomcat.p12")
	require.NoError(t, err)
	fp, err := f.keystore.fingerprint(data, "example")
	require.NoError(t, err)
	assert.Equal(t, second.Fingerprint, fp)
	assert.Equal(t, 2, reloads())
}

func TestTomcat_DeployPEMAndKeystore(t *testing.T) {
	t.Setenv("TOMCAT_KS_PASS", "s3cret")
	dir := t.TempDir()
	f, err := NewTomcat(TomcatOptions{FileOptions: FileOptions{CertPath: dir + "/a.crt", KeyPath: dir + "/a.key", KeyMode: "0640",
		ReloadCmd: "-"},
		KeystorePath: dir + "/a.jks", KeystoreType: "jks", KeystorePasswordEnv: "TOMCAT_KS_PASS"})
	require.NoError(t, err)
	b := chainBundle(t, true)
	_, err = f.Deploy(t.Context(), executor.Local{}, b)
	require.NoError(t, err)
	assertFile(t, dir+"/a.crt", b.Cert, 0o644)
	assertFile(t, dir+"/a.key", b.Key, 0o640)
	st, err := os.Stat(dir + "/a.jks")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), st.Mode().Perm(), "key_mode applies to the keystore")

	require.NoError(t, os.Remove(dir+"/a.jks"))
	changed, err := f.Deploy(t.Context(), executor.Local{}, b)
	require.NoError(t, err)
	assert.True(t, changed, "a missing keystore is installed even when the pem cert is current")
	assert.FileExists(t, dir+"/a.jks")
}

func TestNewTomcat(t *testing.T) {
	t.Setenv("TOMCAT_KS_PASS", "s3cret")
	t.Setenv("EMPTY_PASS", "")
	pemOpts := FileOptions{CertPath: "/a.crt", KeyPath: "/a.key"}
	tbl := []struct {
		name    string
		opts    TomcatOptions
		wantErr string
	}{
		{name: "pem only", opts: TomcatOptions{FileOptions: pemOpts}},
		{name: "keystore only", opts: TomcatOptions{KeystorePath: "/k.p12", KeystorePasswordEnv: "TOMCAT_KS_PASS"}},
		{name: "jks", opts: TomcatOptions{KeystorePath: "/k.jks", KeystoreType: "jks", KeystorePasswordEnv: "TOMCAT_KS_PASS"}},
		{name: "jks replace", opts: TomcatOptions{KeystorePath: "/k.jks", KeystoreType: "jks", KeystoreMode: "replace",
			KeystorePasswordEnv: "TOMCAT_KS_PASS"}},
		{name: "merge needs jks", opts: TomcatOptions{KeystorePath: "/k.p12", KeystoreMode: "merge", KeystorePasswordEnv: "TOMCAT_KS_PASS"},
			wantErr: "keystore_mode merge needs keystore_type jks"},
		{name: "unknown mode", opts: TomcatOptions{KeystorePath: "/k.jks", KeystoreType: "jks", KeystoreMode: "append",
			KeystorePasswordEnv: "TOMCAT_KS_PASS"}, wantErr: `keystore_mode "append"`},
		{name: "nothing", opts: TomcatOptions{}, wantErr: "set cert_path and key_path, keystore_path or both"},
		{name: "chain without pem", opts: TomcatOptions{KeystorePath: "/k.p12", KeystorePasswordEnv: "TOMCAT_KS_PASS",
			FileOptions: FileOptions{ChainPath: "/c.pem"}}, wantErr: "chain_path needs cert_path"},
		{name: "cert mode without pem", opts: TomcatOptions{KeystorePath: "/k.p12", KeystorePasswordEnv: "TOMCAT_KS_PASS",
			FileOptions: FileOptions{CertMode: "0644"}}, wantErr: "cert_mode needs cert_path"},
		{name: "bad key mode", opts: TomcatOptions{FileOptions: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", KeyMode: "rw"}},
			wantErr: `tomcat: key_mode "rw"`},
		{name: "relative keystore", opts: TomcatOptions{KeystorePath: "k.p12", KeystorePasswordEnv: "TOMCAT_KS_PASS"},
			wantErr: "keystore_path must be an absolute path"},
		{name: "keystore over the cert", opts: TomcatOptions{FileOptions: pemOpts, KeystorePath: "/a.crt",
			KeystorePasswordEnv: "TOMCAT_KS_PASS"}, wantErr: "different from the pem files"},
		{name: "unknown type", opts: TomcatOptions{KeystorePath: "/k.bks", KeystoreType: "bks", KeystorePasswordEnv: "TOMCAT_KS_PASS"},
			wantErr: `keystore_type "bks"`},
		{name: "no password env", opts: TomcatOptions{KeystorePath: "/k.p12"}, wantErr: "keystore_password_env is required"},
		{name: "empty password", opts: TomcatOptions{KeystorePath: "/k.p12", KeystorePasswordEnv: "EMPTY_PASS"},
			wantErr: "keystore password env EMPTY_PASS is empty"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			f, err := NewTomcat(tt.opts)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "systemctl restart tomcat", f.opts.ReloadCmd)
		})
	}
}

// TestKeystoreSpec_Keytool checks the keystores with java's own keytool.
func TestKeystoreSpec_Keytool(t *testing.T) {
	if testing.Short() {
		t.Skip("container test")
	}
	ctx := t.Context()
	java, err := testcontainers.Run(ctx, "eclipse-temurin:21-jre", testcontainers.WithEntrypoint("sleep", "infinity"))
	testcontainers.CleanupContainer(t, java)
	require.NoError(t, err)

	tbl := []struct{ kind, storeType string }{
		{kind: keystorePKCS12, storeType: "PKCS12"}, {kind: keystorePKCS12Legacy, storeType: "PKCS12"}, {kind: keystoreJKS, storeType: "JKS"},
	}
	for _, tt := range tbl {
		t.Run(tt.kind, func(t *testing.T) {
			b := chainBundle(t, false)
			data, err := keystoreSpec{kind: tt.kind, alias: "tomcat", password: "s3cret"}.encode(b, nil)
			require.NoError(t, err)
			require.NoError(t, java.CopyToContainer(ctx, data, "/tmp/ks", 0o644))

			code, r, err := java.Exec(ctx, []string{"keytool", "-list", "-v", "-keystore", "/tmp/ks", "-storepass", "s3cret",
				"-storetype", tt.storeType}, tcexec.Multiplexed())
			require.NoError(t, err)
			out, err := io.ReadAll(r)
			require.NoError(t, err)
			require.Equal(t, 0, code, string(out))

			assert.Contains(t, string(out), "Entry type: PrivateKeyEntry")
			assert.Contains(t, string(out), "Certificate chain length: 2")
			assert.Contains(t, strings.ReplaceAll(string(out), ":", ""), strings.ToUpper(b.Fingerprint), "leaf sha-256 fingerprint")
			if tt.kind == keystoreJKS {
				assert.Contains(t, string(out), "Alias name: tomcat")
			}
		})
	}
}
