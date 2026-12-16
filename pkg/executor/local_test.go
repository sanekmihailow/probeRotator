package executor

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuote(t *testing.T) {
	tbl := []struct{ in, want string }{
		{in: "", want: "''"},
		{in: "/etc/nginx/a.crt", want: "/etc/nginx/a.crt"},
		{in: "root:www-data", want: "root:www-data"},
		{in: "with space", want: "'with space'"},
		{in: "it's", want: `'it'\''s'`},
		{in: "$(rm -rf /)", want: "'$(rm -rf /)'"},
		{in: "a;b", want: "'a;b'"},
	}
	for _, tt := range tbl {
		t.Run(tt.in, func(t *testing.T) {
			assert.Equal(t, tt.want, Quote(tt.in))
		})
	}
}

func TestLocal_WriteFileAndRun(t *testing.T) {
	var l Local
	path := filepath.Join(t.TempDir(), "f.txt")

	require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
	require.NoError(t, l.WriteFile(t.Context(), path, []byte("hello"), 0o600))
	st, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "mode of an existing file must be changed")

	out, err := l.Run(t.Context(), "cat "+Quote(path))
	require.NoError(t, err)
	assert.Equal(t, "hello", out)
}

func TestLocal_RunError(t *testing.T) {
	out, err := Local{}.Run(t.Context(), "echo boom && exit 3")
	require.Error(t, err)
	assert.Equal(t, "boom\n", out)
	assert.Contains(t, err.Error(), "boom")
}
