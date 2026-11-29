package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"

	"ipfence/internal/config"
	"ipfence/internal/daemon"
	"ipfence/internal/discovery"
	"ipfence/internal/firewall"
	"ipfence/internal/netaddr"
)

func newFirewall(deps daemon.Deps, cfg *config.Config, installID string) firewall.Backend {
	factory := deps.Firewall
	if factory == nil {
		factory = firewall.New
	}
	return factory(daemon.FirewallOptions(cfg, installID))
}

type initClient struct {
	Address string `json:"address,omitempty"`
	Source  string `json:"source,omitempty"`
	Action  string `json:"action"`
}

type initConfig struct {
	Path    string `json:"path"`
	Found   bool   `json:"found"`
	Created bool   `json:"created"`
	Content string `json:"content,omitempty"`
}

type initReport struct {
	Discovery discovery.Report `json:"discovery"`
	Firewall  firewall.Report  `json:"firewall"`
	SSHClient initClient       `json:"ssh_client"`
	Config    initConfig       `json:"config"`
	Warnings  []string         `json:"warnings,omitempty"`
}

// initLoadError explains why init stopped at the existing configuration.
func initLoadError(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return err // reported as a permission problem
	}
	return fmt.Errorf("the existing configuration is invalid and was not modified: %w", err)
}

func runInit(c *command) error {
	explicit := c.flags.String("ssh-client", "", "allowlist this client `address` in the new config")
	dryRun := c.flags.Bool("dry-run", false, "report only; write nothing")
	if _, err := c.positional(0, ""); err != nil {
		return err
	}
	var chosen netip.Addr
	if *explicit != "" {
		a, err := netaddr.ParseAddr(*explicit)
		if err != nil {
			return usagef("--ssh-client takes one address: %v", err)
		}
		chosen = a
	}
	loaded, err := c.load()
	if err != nil {
		return initLoadError(err)
	}
	cfg := loaded.Config
	r := initReport{Config: initConfig{Path: loaded.Path, Found: loaded.Found}, Warnings: loaded.Warnings}
	r.Discovery = discover(c.ctx, c, cfg)
	fw := newFirewall(c.env.Deps, cfg, daemon.InstallID(cfg))
	// An unreadable firewall is part of the report, not a reason to stop.
	if report, err := fw.Inspect(c.ctx); err != nil {
		r.Firewall = firewall.Report{State: firewall.Unavailable, Problems: []string{err.Error()}}
	} else {
		r.Firewall = report
	}

	client := &r.SSHClient
	switch session, verified := sshClient(c.env); {
	case chosen.IsValid():
		client.Address, client.Source = chosen.String(), "--ssh-client"
	case verified:
		chosen = session.Addr()
		client.Address, client.Source = chosen.String(), "the open SSH session running this command"
	case session.IsValid():
		client.Address, client.Source = session.Addr().String(), "SSH_CONNECTION"
		client.Action = "not allowlisting " + client.Address + ": SSH_CONNECTION names it, but no such connection is open (an old tmux or screen session?). Use --ssh-client " + client.Address + " if it is correct"
	default:
		client.Action = "No SSH client could be identified. If you administer this machine remotely, use --ssh-client <your address> or \"ipfence allow <your address>\""
	}

	var allow []netip.Prefix
	if chosen.IsValid() {
		switch scope := netaddr.ScopeOf(chosen); {
		case scope == netaddr.ScopeLoopback || scope == netaddr.ScopeUnusable:
			chosen = netip.Addr{}
			client.Action = "nothing to allowlist: " + client.Address + " is already never banned or is not a client address"
		case cfg.AllowPrefixes.Contains(chosen):
			client.Action = client.Address + " is already allowlisted by the config file"
		case loaded.Found:
			client.Action = "the config file exists and was not changed; to allowlist this client run: ipfence allow " + client.Address
		default:
			allow = []netip.Prefix{netaddr.HostPrefix(chosen)}
			client.Action = "Allowlisting " + client.Address + " (that exact address only, from " + client.Source + ")"
		}
	}

	var writeErr error
	if !loaded.Found {
		data := config.Minimal(allow)
		r.Config.Content = string(data)
		if !*dryRun {
			r.Config.Created, writeErr = config.WriteNew(loaded.Path, data)
		}
	}

	if *c.json {
		if err := c.emit(r); err != nil {
			return err
		}
	} else {
		renderInit(c.env.Stdout, r, *dryRun, writeErr)
	}
	if writeErr != nil {
		if errors.Is(writeErr, fs.ErrPermission) {
			return exitError{ExitPermission, fmt.Errorf("cannot create %s (try sudo): %w", loaded.Path, writeErr)}
		}
		return fmt.Errorf("create %s: %w", loaded.Path, writeErr)
	}
	return nil
}
