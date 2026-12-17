package acme

import (
	"log/slog"
	"os"

	legolog "github.com/go-acme/lego/v5/log"
)

// SetLogLevel sets the level of lego's own logs for the lego-lib issuer: debug or info.
// The lego-cli issuer passes the level to the binary with --log.level.
func SetLogLevel(debug bool) {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	legolog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level})))
}
