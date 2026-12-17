package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseArgs(t *testing.T) {
	tbl := []struct {
		name      string
		args      []string
		env       *string
		wantCmd   string
		wantDebug bool
		wantErr   string
	}{
		{name: "debug before the command", args: []string{"--debug", "check"}, wantCmd: "check", wantDebug: true},
		{name: "debug after the command", args: []string{"run", "--dry-run", "--debug"}, wantCmd: "run", wantDebug: true},
		{name: "debug from env", args: []string{"validate"}, env: new("true"), wantCmd: "validate", wantDebug: true},
		{name: "no debug", args: []string{"daemon"}, wantCmd: "daemon"},
		{name: "debug env false", args: []string{"daemon"}, env: new("false"), wantCmd: "daemon"},
		{name: "empty debug env is off", args: []string{"daemon"}, env: new(""), wantCmd: "daemon"},
		{name: "old flag is gone", args: []string{"--dbg", "run"}, wantErr: "unknown flag `dbg'"},
		{name: "no command", args: []string{}, wantErr: "Please specify one command"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			if tt.env != nil {
				t.Setenv("PROBEROTATOR_DEBUG", *tt.env)
			}
			opts, name, cmd, err := parseArgs(tt.args)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantCmd, name)
			assert.NotNil(t, cmd)
			assert.Equal(t, tt.wantDebug, opts.Debug)
		})
	}
}

func TestParseArgs_EmptyAllowPlainHTTPIsOff(t *testing.T) {
	t.Setenv("PROBEROTATOR_ALLOW_PLAIN_HTTP", "")
	opts, _, _, err := parseArgs([]string{"daemon"})
	require.NoError(t, err)
	assert.False(t, opts.Daemon.AllowPlainHTTP, "an empty value in an env file must not allow private keys over plain http")

	t.Setenv("PROBEROTATOR_ALLOW_PLAIN_HTTP", "true")
	opts, _, _, err = parseArgs([]string{"daemon"})
	require.NoError(t, err)
	assert.True(t, opts.Daemon.AllowPlainHTTP)
}
