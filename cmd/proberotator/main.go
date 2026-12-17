// Command proberotator renews tls certificates when blackbox_exporter reports they are about
// to expire, issues new ones with lego over dns-01 and delivers them to servers.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	log "github.com/go-pkgz/lgr"
	"github.com/jessevdk/go-flags"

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
	setupLog(debug)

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
var boolEnvs = []string{"PROBEROTATOR_DEBUG", "PROBEROTATOR_ALLOW_PLAIN_HTTP"}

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
	if _, err := p.ParseArgs(args); err != nil {
		return nil, "", nil, err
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

func setupLog(dbg bool) {
	acme.SetLogLevel(dbg)
	if dbg {
		log.Setup(log.Debug, log.CallerFile, log.CallerFunc, log.Msec, log.LevelBraces)
		return
	}
	log.Setup(log.Msec, log.LevelBraces)
}
