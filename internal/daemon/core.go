// Package daemon assembles the program: it owns the writer lock, the sources,
// periodic reconciliation and the control socket.
//
// Stopping the daemon never touches the firewall. Rules and active bans stay in
// the kernel, and timed bans still expire there.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"path/filepath"
	"time"

	"ipfence/internal/config"
	"ipfence/internal/discovery"
	"ipfence/internal/engine"
	"ipfence/internal/firewall"
	"ipfence/internal/ingest"
	"ipfence/internal/product"
	"ipfence/internal/safepath"
	"ipfence/internal/status"
	"ipfence/internal/store"
)

// Loaded is a configuration and where it came from.
type Loaded struct {
	Config   *config.Config
	Path     string
	Found    bool
	Warnings []string
}

// Deps are the parts tests replace. Zero values select the real system.
type Deps struct {
	Firewall   func(firewall.Options) firewall.Backend
	System     func(*config.Config, firewall.Backend) discovery.System
	LocalAddrs func() ([]netip.Addr, error)
	Logger     *slog.Logger
	// Maintain is the interval between reconciliations.
	Maintain time.Duration
	// Rediscover is the interval between service discovery runs.
	Rediscover time.Duration
	// Ready is called once the daemon accepts commands.
	Ready func()
}

func (d Deps) withDefaults() Deps {
	if d.Firewall == nil {
		d.Firewall = firewall.New
	}
	if d.System == nil {
		d.System = func(c *config.Config, fw firewall.Backend) discovery.System {
			return discovery.NewLocal(c, fw)
		}
	}
	if d.LocalAddrs == nil {
		d.LocalAddrs = engine.LocalAddrs
	}
	if d.Logger == nil {
		d.Logger = slog.New(slog.DiscardHandler)
	}
	if d.Maintain == 0 {
		d.Maintain = 15 * time.Second
	}
	if d.Rediscover == 0 {
		d.Rediscover = time.Minute
	}
	return d
}

// DBPath, SocketPath and LockPath locate the runtime files.
func DBPath(c *config.Config) string { return filepath.Join(c.Paths.StateDir, product.DBFile) }

// SocketPath is the control socket.
func SocketPath(c *config.Config) string { return filepath.Join(c.Paths.RunDir, product.SocketFile) }

// LockPath is the single-writer lock.
func LockPath(c *config.Config) string { return filepath.Join(c.Paths.RunDir, product.LockFile) }

// FirewallOptions derives the firewall settings from the configuration.
func FirewallOptions(cfg *config.Config, installID string) firewall.Options {
	return firewall.Options{InstallID: installID, Priority: cfg.Firewall.Priority, Forward: cfg.ForwardContainers()}
}

// Core is the writer: the lock, the database, the firewall and the engine.
type Core struct {
	Store    *store.Store
	Firewall firewall.Backend
	Engine   *engine.Engine
	release  func()
}

// Open takes the writer lock and opens the state. It returns
// safepath.ErrLocked while another writer is active.
func Open(cfg *config.Config, deps Deps, notify func(engine.Notification)) (*Core, error) {
	deps = deps.withDefaults()
	for _, dir := range []string{cfg.Paths.RunDir, cfg.Paths.StateDir} {
		if err := safepath.EnsurePrivateDir(dir); err != nil {
			return nil, err
		}
	}
	release, err := safepath.Lock(LockPath(cfg))
	if err != nil {
		return nil, err
	}
	db, err := store.Open(DBPath(cfg))
	if err != nil {
		release()
		return nil, err
	}
	fw := deps.Firewall(FirewallOptions(cfg, db.InstallID()))
	return &Core{
		Store: db, Firewall: fw, release: release,
		Engine: engine.New(engine.Options{
			Store: db, Firewall: fw, Config: cfg, Logger: deps.Logger,
			LocalAddrs: deps.LocalAddrs, Notify: notify,
		}),
	}, nil
}

// Close releases the database and the lock. The firewall is left as it is.
func (c *Core) Close() error {
	err := c.Store.Close()
	c.release()
	return err
}

// InstallID reads the install identity without changing anything. It is empty
// when there is no readable database.
func InstallID(cfg *config.Config) string {
	db, err := store.OpenReadOnly(DBPath(cfg))
	if err != nil {
		return ""
	}
	defer db.Close()
	return db.InstallID()
}

// ReadSnapshot reads state without the writer lock, for status while the daemon
// is not running. An absent database yields an empty snapshot.
func ReadSnapshot(ctx context.Context, cfg *config.Config, deps Deps) (engine.Snapshot, error) {
	deps = deps.withDefaults()
	db, err := store.OpenReadOnly(DBPath(cfg))
	if errors.Is(err, fs.ErrNotExist) {
		fw := deps.Firewall(FirewallOptions(cfg, ""))
		s := engine.Snapshot{Bans: []engine.BanView{}, History: []engine.BanView{}, Allow: []engine.AllowView{}}
		var ferr error
		if s.Firewall, ferr = fw.Inspect(ctx); ferr != nil {
			s.FirewallError = ferr.Error()
			s.Degraded = append(s.Degraded, "firewall: "+ferr.Error())
		}
		s.Degraded = append(s.Degraded, "no database yet: ipfence has not been started on this machine")
		return s, nil
	}
	if err != nil {
		return engine.Snapshot{}, fmt.Errorf("read state: %w", err)
	}
	defer db.Close()
	fw := deps.Firewall(FirewallOptions(cfg, db.InstallID()))
	return engine.New(engine.Options{Store: db, Firewall: fw, Config: cfg, LocalAddrs: deps.LocalAddrs}).Snapshot(ctx)
}

// BuildReport combines state, discovery and reader health. readers is nil when
// the daemon is not running.
func BuildReport(loaded Loaded, snap engine.Snapshot, disc discovery.Report, info status.Daemon, readers map[string][]ingest.Health) status.Report {
	r := status.Report{
		SchemaVersion: status.SchemaVersion, GeneratedAt: time.Now().UTC().Truncate(time.Second),
		Daemon: info,
		Config: status.Config{Path: loaded.Path, Found: loaded.Found, Warnings: loaded.Warnings},
		VPN:    disc.VPN, Docker: disc.Docker, Notes: disc.Notes, Snapshot: snap,
		Detectors: []status.Detector{},
	}
	for _, s := range disc.Services {
		d := status.Detector{Service: s, State: status.Disabled}
		switch {
		case info.Running:
			d = status.Running(s, readers[s.Name])
		case s.Activate:
			d.State = status.Ready
		}
		if d.State == status.Degraded {
			r.Degraded = append(r.Degraded, s.Name+": a log reader is failing")
		}
		for _, h := range d.Readers {
			if h.Unparsed > 0 && h.Unparsed == h.Records {
				r.Degraded = append(r.Degraded, fmt.Sprintf("%s: no line from %s matched the configured format", s.Name, h.Source))
			}
		}
		r.Detectors = append(r.Detectors, d)
	}
	return r
}
