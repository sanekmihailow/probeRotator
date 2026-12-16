package acme

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewProvider(t *testing.T) {
	t.Setenv("CF_DNS_API_TOKEN", "")
	t.Setenv("CLOUDFLARE_DNS_API_TOKEN", "")
	t.Setenv("CF_API_EMAIL", "")
	t.Setenv("CF_API_KEY", "")
	t.Setenv("SELECTEL_API_TOKEN", "")

	tbl := []struct {
		name, provider, env, val, wantErr string
	}{
		{name: "unsupported", provider: "route53", wantErr: "unsupported dns provider \"route53\", supported: cloudflare, exec, selectel"},
		{name: "cloudflare without token", provider: "cloudflare", wantErr: "failed to init dns provider cloudflare"},
		{name: "cloudflare with token", provider: "cloudflare", env: "CF_DNS_API_TOKEN", val: "token"},
		{name: "selectel without token", provider: "selectel", wantErr: "failed to init dns provider selectel"},
		{name: "selectel with token", provider: "selectel", env: "SELECTEL_API_TOKEN", val: "token"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			if tt.env != "" {
				t.Setenv(tt.env, tt.val)
			}
			p, err := NewProvider(tt.provider)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, p)
		})
	}
}

func TestProviders(t *testing.T) {
	assert.Equal(t, []string{"cloudflare", "exec", "selectel", "selectelv2"}, Providers())
}

func TestIssuer_AccountPath(t *testing.T) {
	tbl := []struct {
		name, directory, email, want, wantErr string
	}{
		{name: "production", directory: "https://acme-v02.api.letsencrypt.org/directory", email: "a@b.c",
			want: "acc/acme-v02.api.letsencrypt.org/a@b.c"},
		{name: "staging is separate", directory: "https://acme-staging-v02.api.letsencrypt.org/directory", email: "a@b.c",
			want: "acc/acme-staging-v02.api.letsencrypt.org/a@b.c"},
		{name: "port", directory: "https://localhost:14000/dir", email: "a@b.c", want: "acc/localhost_14000/a@b.c"},
		{name: "email with path", directory: "https://ca/dir", email: "../x", wantErr: "invalid acme email"},
		{name: "empty email", directory: "https://ca/dir", email: "", wantErr: "invalid acme email"},
		{name: "bad directory", directory: "not a url", email: "a@b.c", wantErr: "invalid acme directory"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			i := Issuer{Directory: tt.directory, Email: tt.email, AccountDir: "acc"}
			got, err := i.accountPath()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIssuer_LoadAccount(t *testing.T) {
	i := Issuer{Directory: "https://ca.example/dir", Email: "a@b.c", AccountDir: t.TempDir()}

	first, err := i.loadAccount()
	require.NoError(t, err)
	assert.Nil(t, first.registration, "new account is not registered yet")
	keyPath := filepath.Join(i.AccountDir, "ca.example", "a@b.c", "account.key")
	st, err := os.Stat(keyPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	second, err := i.loadAccount()
	require.NoError(t, err)
	assert.Equal(t, first.key, second.key, "the same key is reused")

	require.NoError(t, os.WriteFile(keyPath, []byte("junk"), 0o600))
	_, err = i.loadAccount()
	require.ErrorContains(t, err, "failed to parse account key")
}

func TestIssuer_IssueErrors(t *testing.T) {
	t.Run("unsupported key type", func(t *testing.T) {
		i := Issuer{KeyType: "dsa"}
		_, err := i.Issue(t.Context(), Request{Name: "x"})
		require.ErrorContains(t, err, "unsupported key type")
	})

	t.Run("canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := (&Issuer{KeyType: "ec256"}).Issue(ctx, Request{Name: "x"})
		require.ErrorIs(t, err, context.Canceled)
	})
}
