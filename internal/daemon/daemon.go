package daemon

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"ipfence/internal/control"
	"ipfence/internal/detect"
	"ipfence/internal/discovery"
	"ipfence/internal/engine"
	"ipfence/internal/hook"
	"ipfence/internal/ingest"
	"ipfence/internal/ingest/file"
	"ipfence/internal/ingest/journal"
	"ipfence/internal/product"
	"ipfence/internal/status"
	"ipfence/internal/store"
)

const stopTimeout = 10 * time.Second

type running struct {
	*Core
	loaded  Loaded
	deps    Deps
	started time.Time
	hook    *hook.Hook

	mu      sync.Mutex
	disc    discovery.Report
	sources map[string]*readers // by service
	wg      sync.WaitGroup
}

// readers are the running sources of one service.
type readers struct {
	sources []ingest.Source
	stop    context.CancelFunc
	done    sync.WaitGroup
}

// Status reports the running daemon.
func (r *running) Status(ctx context.Context) (status.Report, error) {
	snap, err := r.Engine.Snapshot(ctx)
	if err != nil {
		return status.Report{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	health := map[string][]ingest.Health{}
	for name, active := range r.sources {
		for _, s := range active.sources {
			health[name] = append(health[name], s.Health())
		}
	}
	report := BuildReport(r.loaded, snap, r.disc, status.Daemon{
		Running: true, PID: os.Getpid(), Version: product.Version, Started: r.started,
	}, health)
	if n := r.hook.Dropped(); n > 0 {
		report.Degraded = append(report.Degraded, fmt.Sprintf("hook: %d notifications dropped because the program is slow", n))
	}
	return report, nil
}

// newSources builds the readers for one activated service.
func (r *running) newSources(name string) ([]ingest.Source, error) {
	cfg := r.loaded.Config
	switch detect.Service(name) {
	case detect.SSH:
		return []ingest.Source{journal.New(journal.Options{
			Name: "journal:ssh", Journalctl: cfg.Paths.Journalctl, Matches: journal.SSHMatches(),
			Parse: journal.SSHParser(cfg.SSH.Units), Window: cfg.SSH.Window.D(), Sink: r.Engine,
		})}, nil
	case detect.Nginx:
		format, err := detect.CompileNginxFormat(cfg.Nginx.Format)
		if err != nil {
			return nil, err
		}
		var out []ingest.Source
		for _, path := range cfg.Nginx.AccessLogs {
			out = append(out, file.New(file.Options{
				Path: path, MaxLine: detect.MaxNginxLine, Sink: r.Engine,
				Parse: file.NginxParser(format, cfg.TrustedProxies),
			}))
		}
		return out, nil
	case detect.Caddy:
		if unit := cfg.Caddy.JournalUnit; unit != "" {
			return []ingest.Source{journal.New(journal.Options{
				Name: "journal:caddy", Journalctl: cfg.Paths.Journalctl, Matches: journal.UnitMatches(unit), All: true,
				Parse: journal.CaddyParser(unit, cfg.TrustedProxies), Window: cfg.Caddy.Window.D(), Sink: r.Engine,
			})}, nil
		}
		var out []ingest.Source
		for _, path := range cfg.Caddy.AccessLogs {
			out = append(out, file.New(file.Options{
				Path: path, MaxLine: detect.MaxCaddyLine, Sink: r.Engine,
				Parse: file.CaddyParser(cfg.TrustedProxies),
			}))
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown service %q", name)
}

// discover refreshes the report, starts services that became ready and stops
// any whose logged addresses can no longer be trusted. A reader is not stopped
// for transient problems.
func (r *running) discover(ctx context.Context) {
	report := discovery.Run(ctx, r.loaded.Config, r.deps.System(r.loaded.Config, r.Firewall))
	r.mu.Lock()
	r.disc = report
	r.mu.Unlock()
	for _, s := range report.Services {
		switch {
		case s.Unsafe:
			r.stop(ctx, s)
		case s.Activate:
			r.start(ctx, s)
		}
	}
}

func (r *running) start(ctx context.Context, s discovery.Service) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sources[s.Name] != nil {
		return
	}
	sources, err := r.newSources(s.Name)
	if err != nil {
		r.deps.Logger.Error("cannot start detector", "service", s.Name, "error", err)
		return
	}
	child, cancel := context.WithCancel(ctx)
	active := &readers{sources: sources, stop: cancel}
	r.sources[s.Name] = active
	r.deps.Logger.Info("detector active", "service", s.Name, "source", s.Source.Detail)
	for _, src := range sources {
		r.wg.Add(1)
		active.done.Add(1)
		go func() {
			defer r.wg.Done()
			defer active.done.Done()
			if err := src.Run(child); err != nil && child.Err() == nil {
				r.deps.Logger.Error("log reader stopped", "source", src.Health().Source, "error", err)
			}
		}()
	}
}

// stop halts a service's readers and forgets their file positions, so lines
// written while the addresses were untrustworthy are never acted on.
func (r *running) stop(ctx context.Context, s discovery.Service) {
	r.mu.Lock()
	active := r.sources[s.Name]
	delete(r.sources, s.Name)
	r.mu.Unlock()
	if active != nil {
		active.stop()
		active.done.Wait()
		r.deps.Logger.Warn("detector stopped: its log addresses cannot be trusted", "service", s.Name,
			"reason", s.Parser.Detail+"; "+s.Path.Detail)
	}
	if s.Name != string(detect.Nginx) {
		return
	}
	for _, path := range r.loaded.Config.Nginx.AccessLogs {
		err := r.Engine.Process(ctx, engine.Batch{Cursor: &store.Cursor{Source: file.SourceName(path)}})
		if err != nil && ctx.Err() == nil {
			r.deps.Logger.Error("cannot reset a log position", "path", path, "error", err)
		}
	}
}

// Run runs the daemon until the context ends.
func Run(ctx context.Context, loaded Loaded, deps Deps) error {
	deps = deps.withDefaults()
	log := deps.Logger
	h := hook.New(loaded.Config.Hook, log)
	core, err := Open(loaded.Config, deps, h.Notify)
	if err != nil {
		return err
	}
	defer core.Close()
	for _, w := range loaded.Warnings {
		log.Warn("configuration", "warning", w)
	}
	r := &running{
		Core: core, loaded: loaded, deps: deps, hook: h,
		started: time.Now().UTC().Truncate(time.Second), sources: map[string]*readers{},
	}
	server, err := control.Listen(SocketPath(loaded.Config), Ops(core, r.Status), log)
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	defer server.Close()

	// Restore bans before anything else: after a reboot the kernel is empty.
	if err := core.Engine.Maintain(ctx); err != nil {
		log.Error("firewall reconciliation failed; will retry", "error", err)
	}

	run, cancel := context.WithCancel(ctx)
	defer cancel()
	r.discover(run)
	r.wg.Add(2)
	go func() { defer r.wg.Done(); server.Serve(run) }()
	go func() { defer r.wg.Done(); h.Run(run) }()

	log.Info("ready", "version", product.Version)
	notifySystemd("READY=1")
	if deps.Ready != nil {
		deps.Ready()
	}

	maintain := time.NewTicker(deps.Maintain)
	defer maintain.Stop()
	again := time.NewTicker(deps.Rediscover)
	defer again.Stop()
	lastError := ""
	for {
		select {
		case <-ctx.Done():
			notifySystemd("STOPPING=1")
			cancel()
			done := make(chan struct{})
			go func() { r.wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(stopTimeout):
				log.Warn("some readers did not stop in time")
			}
			log.Info("stopped; firewall rules and active bans remain in place")
			return nil
		case <-maintain.C:
			msg := ""
			if err := core.Engine.Maintain(ctx); err != nil && ctx.Err() == nil {
				msg = err.Error()
			}
			// Report changes, not every repetition.
			if msg != lastError {
				if msg != "" {
					log.Error("maintenance failed; will retry", "error", msg)
				} else {
					log.Info("maintenance recovered")
				}
				lastError = msg
			}
		case <-again.C:
			r.discover(run)
		}
	}
}

// engineOps joins the engine's commands with a status builder.
type engineOps struct {
	*engine.Engine
	status func(context.Context) (status.Report, error)
}

func (o engineOps) Status(ctx context.Context) (status.Report, error) { return o.status(ctx) }

// Ops returns the operator commands for a Core. The daemon serves them over the
// socket; the command line calls them directly when no daemon is running.
func Ops(c *Core, statusFn func(context.Context) (status.Report, error)) control.Ops {
	return engineOps{Engine: c.Engine, status: statusFn}
}
