// Package cli implements the ipfence command line. Output never contains
// terminal escape codes.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"

	"ipfence/internal/config"
	"ipfence/internal/daemon"
	"ipfence/internal/discovery"
	"ipfence/internal/product"
)

// Exit codes are a stable interface.
const (
	ExitOK             = 0
	ExitError          = 1
	ExitUsage          = 2
	ExitPermission     = 3
	ExitBusy           = 4
	ExitUnsafeFirewall = 5
	ExitRefused        = 6
	ExitNotFound       = 7
	ExitNoMatch        = 10
)

// Env is the command's surroundings. Zero values select the real system.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	// Ancestors returns a variable's values in parent processes.
	Ancestors func(string) []string
	// Connected reports whether a TCP connection from the peer is open.
	Connected     func(netip.AddrPort) bool
	Deps          daemon.Deps
	DefaultConfig string
}

func (e Env) withDefaults() Env {
	if e.Stdin == nil {
		e.Stdin = os.Stdin
	}
	if e.Stdout == nil {
		e.Stdout = os.Stdout
	}
	if e.Stderr == nil {
		e.Stderr = os.Stderr
	}
	if e.Getenv == nil {
		e.Getenv = os.Getenv
	}
	if e.Ancestors == nil {
		e.Ancestors = discovery.AncestorEnv
	}
	if e.Connected == nil {
		e.Connected = discovery.EstablishedPeer
	}
	if e.DefaultConfig == "" {
		e.DefaultConfig = product.ConfigPath
	}
	return e
}

const usage = `Usage: ipfence <command> [options]

Local intrusion prevention for Linux. Nothing is sent off this machine.

Commands:
  init                  discover services, report what can be protected, write a
                        minimal config if none exists. Changes no firewall state.
  daemon                run in the foreground (observes until enabled)
  status                show health, detectors, firewall, bans and allowlist
  test <line>           parse one log line; reads and writes nothing else
  enable                start blocking: create the ipfence nftables table
  disable --yes         stop blocking: remove the ipfence nftables table
  ban <IP|CIDR>         block now; requires --for <duration> or --permanent
  unban <IP|CIDR>       remove an active ban (does not allowlist it)
  allow <IP|CIDR>       never block this address; --remove undoes it
  version               show build information
  help                  show this text

Common options:
  --config <path>       configuration file (default %s)
  --json                machine-readable output

Exit codes:
  0 success   1 error   2 usage   3 permission denied   4 another writer busy
  5 firewall ownership unproven   6 refused for safety   7 not found
  10 test: the line is not a failure ipfence counts
`

// usageError is a mistake in how the command was invoked.
type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func usagef(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

// exitError carries an exit code. A nil err means the message was printed.
type exitError struct {
	code int
	err  error
}

func (x exitError) Error() string {
	if x.err == nil {
		return ""
	}
	return x.err.Error()
}
func (x exitError) Unwrap() error { return x.err }

// command is one invocation of a subcommand.
type command struct {
	env        Env
	ctx        context.Context
	flags      *flag.FlagSet
	args       []string
	configPath *string
	json       *bool
}

// parse accepts options before and after positional arguments.
func (c *command) parse() ([]string, error) {
	rest, literal := c.args, []string(nil)
	if i := slices.Index(rest, "--"); i >= 0 {
		rest, literal = rest[:i], rest[i+1:]
	}
	var positional []string
	for {
		if err := c.flags.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, exitError{code: ExitOK}
			}
			return nil, exitError{code: ExitUsage} // the flag package printed it
		}
		rest = c.flags.Args()
		if len(rest) == 0 {
			return append(positional, literal...), nil
		}
		positional, rest = append(positional, rest[0]), rest[1:]
	}
}

// args returns exactly n positional arguments.
func (c *command) positional(n int, what string) ([]string, error) {
	got, err := c.parse()
	if err != nil {
		return nil, err
	}
	if len(got) != n {
		if n == 0 {
			return nil, usagef("%s takes no arguments", c.flags.Name())
		}
		return nil, usagef("%s needs exactly %s", c.flags.Name(), what)
	}
	return got, nil
}

func (c *command) load() (daemon.Loaded, error) {
	cfg, warnings, found, err := config.Load(*c.configPath)
	if err != nil {
		return daemon.Loaded{}, err
	}
	return daemon.Loaded{Config: cfg, Path: *c.configPath, Found: found, Warnings: warnings}, nil
}

func (c *command) printf(format string, args ...any) { fmt.Fprintf(c.env.Stdout, format, args...) }

func (c *command) emit(v any) error {
	enc := json.NewEncoder(c.env.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

var commands = map[string]func(*command) error{
	"init": runInit, "daemon": runDaemon, "status": runStatus, "test": runTest,
	"enable": runEnable, "disable": runDisable, "ban": runBan, "unban": runUnban,
	"allow": runAllow, "version": runVersion,
}

// Run executes one command line and returns the exit code.
func Run(ctx context.Context, env Env, args []string) int {
	env = env.withDefaults()
	help := func(w io.Writer) { fmt.Fprintf(w, usage, env.DefaultConfig) }
	if len(args) == 0 {
		help(env.Stderr)
		return ExitUsage
	}
	name := args[0]
	switch name {
	case "help", "-h", "-help", "--help":
		help(env.Stdout)
		return ExitOK
	case "--version", "-version":
		name = "version"
	}
	run, ok := commands[name]
	if !ok {
		fmt.Fprintf(env.Stderr, "ipfence: unknown command %q (see \"ipfence help\")\n", name)
		return ExitUsage
	}
	c := &command{env: env, ctx: ctx, args: args[1:], flags: flag.NewFlagSet(name, flag.ContinueOnError)}
	c.flags.SetOutput(env.Stderr)
	c.configPath = c.flags.String("config", env.DefaultConfig, "configuration `file`")
	c.json = c.flags.Bool("json", false, "machine-readable output")

	err := run(c)
	var x exitError
	var u usageError
	switch {
	case err == nil:
		return ExitOK
	case errors.As(err, &u):
		fmt.Fprintf(env.Stderr, "ipfence: %s (see \"ipfence %s --help\")\n", u.msg, name)
		return ExitUsage
	case errors.As(err, &x):
		if x.err != nil {
			fmt.Fprintf(env.Stderr, "ipfence: %v\n", x.err)
		}
		return x.code
	case errors.Is(err, fs.ErrPermission):
		fmt.Fprintf(env.Stderr, "ipfence: %v\nThis needs root; try sudo.\n", err)
		return ExitPermission
	}
	fmt.Fprintf(env.Stderr, "ipfence: %v\n", err)
	return ExitError
}

type versionInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Built   string `json:"built"`
	Go      string `json:"go"`
	Target  string `json:"target"`
}

func runVersion(c *command) error {
	if _, err := c.positional(0, ""); err != nil {
		return err
	}
	v := versionInfo{
		Name: product.Name, Version: product.Version, Commit: product.Commit, Built: product.BuildDate,
		Go: runtime.Version(), Target: runtime.GOOS + "/" + runtime.GOARCH,
	}
	if *c.json {
		return c.emit(v)
	}
	c.printf("%s %s (commit %s, built %s, %s %s)\n", v.Name, v.Version, v.Commit, v.Built,
		strings.TrimSpace(v.Go), v.Target)
	return nil
}
