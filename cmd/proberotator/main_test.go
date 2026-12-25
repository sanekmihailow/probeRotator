package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	log "github.com/go-pkgz/lgr"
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
		{name: "certificate without --cert", args: []string{"check", "example.com"},
			wantErr: "unexpected arguments of check: example.com, for one certificate use: check --cert example.com"},
		{name: "extra words", args: []string{"validate", "a", "b"}, wantErr: "unexpected arguments of validate: a b"},
		{name: "cert option", args: []string{"check", "--cert", "example"}, wantCmd: "check"},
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

func TestSetupLog_File(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "proberotator.log")
	closer := setupLog(false, logFileOpts{LogFile: path, LogMaxSize: 1, LogMaxFiles: 2, LogMaxAge: 7})
	t.Cleanup(func() { log.Setup() })
	require.NotNil(t, closer)

	log.Printf("[INFO] renewed example")
	log.Printf("[ERROR] deploy to web2 failed")
	log.Printf("[DEBUG] not in info mode")
	require.NoError(t, closer.Close())

	data, err := os.ReadFile(path) //nolint:gosec // test path
	require.NoError(t, err)
	assert.Contains(t, string(data), "[INFO]  renewed example")
	assert.Contains(t, string(data), "[ERROR] deploy to web2 failed")
	assert.NotContains(t, string(data), "not in info mode")

	assert.Nil(t, setupLog(false, logFileOpts{}), "no file without --log-file")
}

func TestParseArgs_LogFile(t *testing.T) {
	t.Setenv("PROBEROTATOR_LOG_MAX_FILES", "9")
	opts, _, _, err := parseArgs([]string{"run", "--log-file", "/var/log/proberotator.log", "--log-max-size", "20"})
	require.NoError(t, err)
	assert.Equal(t, logFileOpts{LogFile: "/var/log/proberotator.log", LogMaxSize: 20, LogMaxFiles: 9, LogMaxAge: 30},
		opts.logFileOpts)
	assert.Equal(t, 10, opts.Run.HistoryMaxSize, "history rotation default")
}

// TestEnvExampleCoversOptions keeps .env.example in step with the env vars of the options.
func TestEnvExampleCoversOptions(t *testing.T) {
	data, err := os.ReadFile("../../.env.example")
	require.NoError(t, err)
	var envs []string
	var walk func(reflect.Type)
	walk = func(tp reflect.Type) {
		for f := range tp.Fields() {
			if env := f.Tag.Get("env"); env != "" {
				envs = append(envs, env)
			}
			if f.Type.Kind() == reflect.Struct {
				walk(f.Type)
			}
		}
	}
	walk(reflect.TypeFor[options]())
	require.Greater(t, len(envs), 20)
	for _, env := range envs {
		assert.Regexp(t, `(?m)^(# )?`+env+`=`, string(data), "%s is missing in .env.example", env)
	}
}
