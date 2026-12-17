package acme

import (
	"io"
	"log/slog"
	"os"

	legolog "github.com/go-acme/lego/v5/log"
)

// SetLogLevel sets the level and the output of lego's own logs for the lego-lib issuer: debug
// or info, to out (stdout when nil). The lego-cli issuer passes the level to the binary with
// --log.level, its output goes to proberotator's log.
func SetLogLevel(debug bool, out io.Writer) {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	if out == nil {
		out = os.Stdout
	}
	legolog.SetDefault(slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: level})))
}
