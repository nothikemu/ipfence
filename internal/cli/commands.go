package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ipfence/internal/config"
	"ipfence/internal/control"
	"ipfence/internal/daemon"
	"ipfence/internal/discovery"
	"ipfence/internal/netaddr"
	"ipfence/internal/safepath"
	"ipfence/internal/status"
)

func runDaemon(c *command) error {
	if _, err := c.positional(0, ""); err != nil {
		return err
	}
	loaded, err := c.load()
	if err != nil {
		return err
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(loaded.Config.Log.Level)); err != nil {
		return err
	}
	deps := c.env.Deps
	deps.Logger = slog.New(slog.NewTextHandler(c.env.Stderr, &slog.HandlerOptions{
		Level: level,
		// The journal already records times.
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey && c.env.Getenv("JOURNAL_STREAM") != "" {
				return slog.Attr{}
			}
			return a
		},
	}))
	ctx, stop := signal.NotifyContext(c.ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// There is no reload; ignore the signal that would otherwise end us.
	signal.Ignore(syscall.SIGHUP)
	err = daemon.Run(ctx, loaded, deps)
	if errors.Is(err, safepath.ErrLocked) {
		return exitError{ExitBusy, err}
	}
	return err
}

// offlineStatus builds the report when no daemon is running.
func offlineStatus(ctx context.Context, c *command, loaded daemon.Loaded) (status.Report, error) {
	snap, err := daemon.ReadSnapshot(ctx, loaded.Config, c.env.Deps)
	if err != nil {
		return status.Report{}, err
	}
	return daemon.BuildReport(loaded, snap, discover(ctx, c, loaded.Config), status.Daemon{}, nil), nil
}

func discover(ctx context.Context, c *command, cfg *config.Config) discovery.Report {
	deps := c.env.Deps
	fw := newFirewall(deps, cfg, daemon.InstallID(cfg))
	var system discovery.System
	if deps.System != nil {
		system = deps.System(cfg, fw)
	} else {
		system = discovery.NewLocal(cfg, fw)
	}
	return discovery.Run(ctx, cfg, system)
}

// dispatch sends a request to the daemon, or carries it out here under the
// writer lock when the daemon is not running.
func dispatch(c *command, loaded daemon.Loaded, req control.Request) (resp control.Response, viaDaemon bool, err error) {
	resp, err = control.Do(c.ctx, daemon.SocketPath(loaded.Config), req)
	switch {
	case err == nil:
		return resp, true, nil
	case errors.Is(err, fs.ErrPermission):
		return resp, false, err
	case !errors.Is(err, control.ErrNoDaemon):
		return resp, false, exitError{ExitBusy, err}
	}
	if req.Op == control.OpStatus {
		s, err := offlineStatus(c.ctx, c, loaded)
		if err != nil {
			return resp, false, err
		}
		return control.Response{OK: true, Status: &s}, false, nil
	}
	core, err := daemon.Open(loaded.Config, c.env.Deps, nil)
	if errors.Is(err, safepath.ErrLocked) {
		return resp, false, exitError{ExitBusy, fmt.Errorf("%w but is not answering on its socket; try again", err)}
	}
	if err != nil {
		return resp, false, err
	}
	defer core.Close()
	ops := daemon.Ops(core, func(ctx context.Context) (status.Report, error) { return offlineStatus(ctx, c, loaded) })
	return control.Execute(c.ctx, ops, req), false, nil
}

func exitCode(code string) int {
	switch code {
	case control.CodeBadRequest:
		return ExitUsage
	case control.CodeRefused:
		return ExitRefused
	case control.CodeNotFound:
		return ExitNotFound
	case control.CodeUnsafeFirewall:
		return ExitUnsafeFirewall
	case control.CodePermission:
		return ExitPermission
	}
	return ExitError
}

// change carries out a state change and prints its outcome.
func change(c *command, req control.Request) (viaDaemon bool, err error) {
	loaded, err := c.load()
	if err != nil {
		return false, err
	}
	resp, viaDaemon, err := dispatch(c, loaded, req)
	if err != nil {
		return viaDaemon, err
	}
	if *c.json {
		if err := c.emit(resp); err != nil {
			return viaDaemon, err
		}
		if !resp.OK {
			return viaDaemon, exitError{code: exitCode(resp.Code)}
		}
		return viaDaemon, nil
	}
	if r := resp.Result; r != nil {
		c.printf("%s\n", r.Message)
		for _, ended := range r.Removed {
			if req.Op == control.OpAllow {
				c.printf("  removed the ban on %s\n", ended)
			}
		}
		for _, n := range r.Notes {
			c.printf("  note: %s\n", n)
		}
	}
	if !resp.OK {
		return viaDaemon, exitError{exitCode(resp.Code), errors.New(resp.Error)}
	}
	return viaDaemon, nil
}

func (c *command) prefixArg() (netip.Prefix, error) {
	args, err := c.positional(1, "one IP address or CIDR")
	if err != nil {
		return netip.Prefix{}, err
	}
	p, err := netaddr.ParsePrefix(args[0])
	if err != nil {
		return netip.Prefix{}, usagef("%v", err)
	}
	return p, nil
}

// sshClient finds the address of the SSH session running this command.
func sshClient(env Env) (netip.AddrPort, bool) {
	values := append([]string{env.Getenv("SSH_CONNECTION")}, env.Ancestors("SSH_CONNECTION")...)
	var first netip.AddrPort
	for _, v := range values {
		fields := strings.Fields(v)
		if len(fields) != 4 {
			continue
		}
		a, aerr := netaddr.ParseAddr(fields[0])
		port, perr := netip.ParseAddrPort("0.0.0.0:" + fields[1])
		if aerr != nil || perr != nil {
			continue
		}
		ap := netip.AddrPortFrom(a, port.Port())
		if env.Connected(ap) {
			return ap, true
		}
		if !first.IsValid() {
			first = ap
		}
	}
	return first, false
}

func runBan(c *command) error {
	duration := c.flags.String("for", "", "ban `duration`, such as 30m, 6h or 7d")
	permanent := c.flags.Bool("permanent", false, "ban with no expiry")
	reason := c.flags.String("reason", "", "short `note` stored with the ban")
	force := c.flags.Bool("force", false, "ban even your own current SSH address")
	p, err := c.prefixArg()
	if err != nil {
		return err
	}
	if (*duration == "") != *permanent {
		return usagef("choose exactly one expiry: --for <duration> or --permanent")
	}
	req := control.Request{Op: control.OpBan, Prefix: p.String(), Permanent: *permanent, Reason: *reason}
	if *duration != "" {
		d, err := config.ParseDuration(*duration)
		if err != nil || d < time.Second {
			return usagef("--for needs a duration of at least 1s, such as 30m, 6h or 7d")
		}
		req.DurationSeconds = int64(d / time.Second)
	}
	// Any session address counts here, verified or not: refusing is the safe error.
	if client, _ := sshClient(c.env); client.IsValid() && p.Contains(client.Addr()) && !*force {
		return exitError{ExitRefused, fmt.Errorf("%s includes %s, your current SSH client; use --force if you mean it", netaddr.Format(p), client.Addr())}
	}
	_, err = change(c, req)
	return err
}

func runUnban(c *command) error {
	reset := c.flags.Bool("reset-history", false, "also forget the repeat-offense count")
	p, err := c.prefixArg()
	if err != nil {
		return err
	}
	_, err = change(c, control.Request{Op: control.OpUnban, Prefix: p.String(), ResetHistory: *reset})
	return err
}

func runAllow(c *command) error {
	remove := c.flags.Bool("remove", false, "remove the entry instead")
	note := c.flags.String("note", "", "short `note` stored with the entry")
	p, err := c.prefixArg()
	if err != nil {
		return err
	}
	req := control.Request{Op: control.OpAllow, Prefix: p.String(), Note: *note}
	if *remove {
		req = control.Request{Op: control.OpUnallow, Prefix: p.String()}
	}
	_, err = change(c, req)
	return err
}

const recovery = `
Recovery, from a console or an allowlisted address:
  ipfence unban <address>        remove one ban
  ipfence allow <address>        never block an address
  ipfence disable --yes          remove all ipfence firewall rules
  nft delete table inet ipfence  the same, without ipfence
`

func runEnable(c *command) error {
	if _, err := c.positional(0, ""); err != nil {
		return err
	}
	viaDaemon, err := change(c, control.Request{Op: control.OpEnable})
	if err != nil || *c.json {
		return err
	}
	loaded, err := c.load()
	if err != nil {
		return err
	}
	chains := "one input chain"
	if loaded.Config.ForwardContainers() {
		chains = "an input and a forward chain"
	}
	c.printf("\nipfence now owns the table inet ipfence: %s at priority %d, policy accept,\n"+
		"holding rules that only drop packets whose source is banned and not allowlisted.\n"+
		"No other table is changed.\n%s", chains, loaded.Config.Firewall.Priority, recovery)
	if !viaDaemon {
		c.printf("\nThe daemon is not running: existing bans apply, but nothing new is detected.\n" +
			"Start it with: systemctl enable --now ipfence\n")
	}
	return nil
}

func runDisable(c *command) error {
	yes := c.flags.Bool("yes", false, "confirm removing the firewall table")
	if _, err := c.positional(0, ""); err != nil {
		return err
	}
	if !*yes {
		return exitError{ExitRefused, errors.New("disable removes the table inet ipfence and stops all blocking; run \"ipfence disable --yes\" to confirm")}
	}
	_, err := change(c, control.Request{Op: control.OpDisable})
	return err
}

func runStatus(c *command) error {
	if _, err := c.positional(0, ""); err != nil {
		return err
	}
	loaded, err := c.load()
	if err != nil {
		return err
	}
	resp, _, err := dispatch(c, loaded, control.Request{Op: control.OpStatus})
	if err != nil {
		return err
	}
	if !resp.OK || resp.Status == nil {
		return exitError{exitCode(resp.Code), errors.New(resp.Error)}
	}
	if *c.json {
		return c.emit(resp.Status)
	}
	renderStatus(c.env.Stdout, *resp.Status)
	return nil
}
