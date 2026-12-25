// Command proberotator renews tls certificates when blackbox_exporter reports they are about
// to expire, issues new ones with lego over dns-01 and delivers them to servers.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	log "github.com/go-pkgz/lgr"
	"github.com/jessevdk/go-flags"
	"gopkg.in/natefinch/lumberjack.v2"

	"github.com/sanekmihailow/proberotator/pkg/acme"
)

var revision = "latest"

type options struct {
	Validate validateCmd `command:"validate" description:"validate the config and print what is configured"`
	Check    checkCmd    `command:"check" description:"probe certificates, show days left and the renewal decision, change nothing"`
	Run      runCmd      `command:"run" description:"run one renewal cycle: probe, issue when due, deploy"`
	Daemon   daemonCmd   `command:"daemon" description:"run renewal cycles on an interval, serve /metrics and the agent api"`
	Agent    agentCmd    `command:"agent" description:"on a target host: pull certificates from the daemon and install them"`
	History  historyCmd  `command:"history" description:"show what was issued and deployed, from the history in the storage"`

	Debug bool `long:"debug" env:"PROBEROTATOR_DEBUG" description:"debug logs: probe answers, stored state, commands on hosts, api calls, lego debug output"`

	logFileOpts
}

// logFileOpts writes the log to a rotated file in addition to stdout.
type logFileOpts struct {
	LogFile     string `long:"log-file" env:"PROBEROTATOR_LOG_FILE" description:"also write the log to this file, rotated by size"`
	LogMaxSize  int    `long:"log-max-size" env:"PROBEROTATOR_LOG_MAX_SIZE" default:"100" description:"rotate the log file at this size, MB"`
	LogMaxFiles int    `long:"log-max-files" env:"PROBEROTATOR_LOG_MAX_FILES" default:"5" description:"rotated log files to keep, compressed"`
	LogMaxAge   int    `long:"log-max-age" env:"PROBEROTATOR_LOG_MAX_AGE" default:"30" description:"remove rotated log files older than this, days; 0 keeps them by count only"`
}

// debug is set from --debug, commands pass it to the parts they build, e.g. lego.
var debug bool

// configOpts is shared by commands working with the rotator config.
type configOpts struct {
	Config          string `short:"c" long:"config" env:"PROBEROTATOR_CONFIG" default:"/etc/proberotator/config.yml" description:"config file"`
	RenewBeforeDays int    `long:"renew-before-days" env:"PROBEROTATOR_RENEW_BEFORE_DAYS" default:"30" description:"renew when days left <= this, unless a certificate sets renew_before_days"`
}

// command is implemented by every cli command.
type command interface {
	run(ctx context.Context) error
}

func main() {
	fmt.Printf("proberotator %s\n", revision)

	opts, name, cmd, err := parseArgs(os.Args[1:])
	if err != nil {
		var flagsErr *flags.Error
		if errors.As(err, &flagsErr) && flagsErr.Type == flags.ErrHelp {
			fmt.Println(err)
			os.Exit(0)
		}
		fmt.Println(err)
		os.Exit(2)
	}
	debug = opts.Debug
	logFile := setupLog(debug, opts.logFileOpts)
	if logFile != nil {
		defer logFile.Close() //nolint:errcheck // flushed on every write, closing at exit is best effort
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := cmd.run(ctx); err != nil {
		log.Printf("[ERROR] %s failed: %v", name, err)
		cancel()
		os.Exit(1) //nolint:gocritic // cancel is called explicitly above
	}
}

// boolEnvs are env vars of boolean options. go-flags turns an option on when its env var is
// set to an empty string, e.g. "PROBEROTATOR_ALLOW_PLAIN_HTTP=" in an env file; empty means unset here.
var boolEnvs = []string{"PROBEROTATOR_DEBUG", "PROBEROTATOR_ALLOW_PLAIN_HTTP", "PROBEROTATOR_AGENT_REMOTE"}

// parseArgs parses the command line and returns the active command. Global options such as
// --debug are accepted before and after the command name.
func parseArgs(args []string) (*options, string, command, error) {
	for _, name := range boolEnvs {
		if v, ok := os.LookupEnv(name); ok && strings.TrimSpace(v) == "" {
			_ = os.Unsetenv(name)
		}
	}
	opts := &options{}
	p := flags.NewParser(opts, flags.PassDoubleDash|flags.HelpFlag)
	rest, err := p.ParseArgs(args)
	if err != nil {
		return nil, "", nil, err
	}
	if len(rest) > 0 {
		return nil, "", nil, unexpectedArgs(p.Active, rest)
	}
	commands := map[string]command{
		"validate": &opts.Validate,
		"check":    &opts.Check,
		"run":      &opts.Run,
		"daemon":   &opts.Daemon,
		"agent":    &opts.Agent,
		"history":  &opts.History,
	}
	cmd, ok := commands[p.Active.Name]
	if !ok {
		return nil, "", nil, fmt.Errorf("unknown command %q", p.Active.Name)
	}
	return opts, p.Active.Name, cmd, nil
}

// unexpectedArgs reports words that are not options, commands take none. For a command with
// --cert the word is most likely a certificate name.
func unexpectedArgs(cmd *flags.Command, args []string) error {
	hint := ""
	if cmd.FindOptionByLongName("cert") != nil {
		hint = fmt.Sprintf(", for one certificate use: %s --cert %s", cmd.Name, args[0])
	}
	return fmt.Errorf("unexpected arguments of %s: %s%s", cmd.Name, strings.Join(args, " "), hint)
}

// setupLog configures lgr and lego's logger. With a log file both write to stdout and to the
// file; lgr also copies errors to stderr. It returns the log file to close at exit, or nil.
func setupLog(dbg bool, lf logFileOpts) io.WriteCloser {
	var out io.Writer = os.Stdout
	var file *lumberjack.Logger
	if lf.LogFile != "" {
		file = &lumberjack.Logger{Filename: lf.LogFile, MaxSize: lf.LogMaxSize, MaxBackups: lf.LogMaxFiles,
			MaxAge: lf.LogMaxAge, Compress: true}
		out = io.MultiWriter(os.Stdout, file)
	}
	acme.SetLogLevel(dbg, out)
	opts := []log.Option{log.Out(out), log.Msec, log.LevelBraces}
	if dbg {
		opts = append(opts, log.Debug, log.CallerFile, log.CallerFunc)
	}
	log.Setup(opts...)
	if file == nil {
		return nil
	}
	return file
}
