// Package executor runs commands and writes files on a host, either locally (agent mode)
// or over ssh (push mode). Integrations depend only on Run and WriteFile, so the same
// integration code serves both delivery modes.
package executor

import (
	"context"
	"os"
	"strings"
)

// Interface is implemented by Local and Remote.
type Interface interface {
	Run(ctx context.Context, cmd string) (out string, err error)
	WriteFile(ctx context.Context, path string, data []byte, mode os.FileMode) error
	Close() error
}

// Quote returns s quoted for safe use as a single posix shell word.
func Quote(s string) string {
	if s == "" {
		return "''"
	}
	if strings.IndexFunc(s, unsafeRune) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func unsafeRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return false
	case strings.ContainsRune("-_./:=@%+,", r):
		return false
	}
	return true
}
