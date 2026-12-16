// Command proberotator renews tls certificates when blackbox_exporter reports they are about
// to expire, issues new ones with lego over dns-01 and delivers them to servers.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	log "github.com/go-pkgz/lgr"
	"github.com/jessevdk/go-flags"
)

var revision = "latest"

type options struct {
	Validate validateCmd `command:"validate" description:"validate the config and print what is configured"`
	Check    checkCmd    `command:"check" description:"probe certificates, show days left and the renewal decision, change nothing"`
	Run      runCmd      `command:"run" description:"run one renewal cycle: probe, issue when due, deploy"`
	Daemon   daemonCmd   `command:"daemon" description:"run renewal cycles on an interval, serve /metrics and the agent api"`
	Agent    agentCmd    `command:"agent" description:"on a target host: pull certificates from the daemon and install them"`

	Dbg bool `long:"dbg" env:"DEBUG" description:"debug mode"`
}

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

	var opts options
	p := flags.NewParser(&opts, flags.PassDoubleDash|flags.HelpFlag)
	if _, err := p.Parse(); err != nil {
		var flagsErr *flags.Error
		if errors.As(err, &flagsErr) && flagsErr.Type == flags.ErrHelp {
			fmt.Println(err)
			os.Exit(0)
		}
		fmt.Println(err)
		os.Exit(2)
	}
	setupLog(opts.Dbg)

	commands := map[string]command{
		"validate": &opts.Validate,
		"check":    &opts.Check,
		"run":      &opts.Run,
		"daemon":   &opts.Daemon,
		"agent":    &opts.Agent,
	}
	cmd, ok := commands[p.Active.Name]
	if !ok {
		log.Fatalf("[ERROR] unknown command %q", p.Active.Name)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := cmd.run(ctx); err != nil {
		log.Printf("[ERROR] %s failed: %v", p.Active.Name, err)
		cancel()
		os.Exit(1) //nolint:gocritic // cancel is called explicitly above
	}
}

func setupLog(dbg bool) {
	if dbg {
		log.Setup(log.Debug, log.CallerFile, log.CallerFunc, log.Msec, log.LevelBraces)
		return
	}
	log.Setup(log.Msec, log.LevelBraces)
}
