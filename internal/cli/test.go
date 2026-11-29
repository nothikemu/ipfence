package cli

import (
	"bufio"
	"errors"
	"io"
	"strings"

	"ipfence/internal/config"
	"ipfence/internal/detect"
	"ipfence/internal/engine"
	"ipfence/internal/ingest"
	"ipfence/internal/netaddr"
)

type testResult struct {
	Service        string `json:"service,omitempty"`
	Parsed         bool   `json:"parsed"`
	Matched        bool   `json:"matched"`
	Kind           string `json:"kind,omitempty"`
	Address        string `json:"address,omitempty"`
	Scope          string `json:"scope,omitempty"`
	HighConfidence bool   `json:"high_confidence"`
	WouldCount     bool   `json:"would_count"`
	Why            string `json:"why"`
}

var exemptions = map[string]string{
	"unusable_address": "the address is unspecified, multicast or broadcast",
	"loopback":         "loopback is never banned",
	"local_address":    "it is an address of this host",
	"allowlisted":      "allowlisted by the config file",
	"trusted_proxy":    "it is a trusted proxy, so the visitor cannot be blocked here",
	"private_address":  "private and link-local addresses are not banned automatically (policy.auto_ban_private)",
}

// parseLine tries the requested parser, or each in turn.
func parseLine(cfg *config.Config, service, format, line string) (testResult, detect.Event, error) {
	var r testResult
	var ev detect.Event
	try := func(s detect.Service) bool { return service == "" || service == string(s) }

	// A journal entry as printed by journalctl -o json.
	if try(detect.SSH) && strings.HasPrefix(line, "{") {
		if e, err := detect.DecodeJournal([]byte(line)); err == nil {
			r.Service, r.Parsed = string(detect.SSH), true
			ev, r.Matched = detect.SSHEvent(e)
			if trusted, why := detect.TrustSSH(e, cfg.SSH.Units); r.Matched && !trusted {
				r.Why = "the journal entry fails the sender trust checks: " + why
			}
			return r, ev, nil
		}
	}
	if try(detect.Caddy) {
		if rec, err := detect.ParseCaddy([]byte(line)); err == nil {
			r.Service, r.Parsed = string(detect.Caddy), true
			ev, r.Matched = detect.WebEvent(detect.Caddy, rec, cfg.TrustedProxies, "test")
			return r, ev, nil
		}
	}
	if try(detect.Nginx) {
		if format == "" {
			format = cfg.Nginx.Format
		}
		f, err := detect.CompileNginxFormat(format)
		if err != nil {
			return r, ev, usagef("--format: %v", err)
		}
		if rec, err := f.Parse(line); err == nil {
			r.Service, r.Parsed = string(detect.Nginx), true
			ev, r.Matched = detect.WebEvent(detect.Nginx, rec, cfg.TrustedProxies, "test")
			return r, ev, nil
		}
	}
	if try(detect.SSH) {
		if m, ok := detect.ParseSSH(detect.StripSyslogPrefix(line)); ok {
			r.Service, r.Parsed, r.Matched = string(detect.SSH), true, true
			ev = detect.Event{Service: detect.SSH, Kind: m.Kind, Addr: m.Addr, HighConfidence: m.HighConfidence}
			return r, ev, nil
		}
	}
	r.Service = service
	return r, ev, nil
}

func runTest(c *command) error {
	service := c.flags.String("service", "", "`name`: ssh, nginx or caddy (default: detect)")
	format := c.flags.String("format", "", "nginx log `format` (default from the config)")
	args, err := c.positional(1, "one log line (quote it), or - to read it from standard input")
	if err != nil {
		return err
	}
	switch detect.Service(*service) {
	case "", detect.SSH, detect.Nginx, detect.Caddy:
	default:
		return usagef("--service must be ssh, nginx or caddy")
	}
	line := args[0]
	if line == "-" {
		b, tooLong, err := ingest.ReadLine(bufio.NewReader(io.MultiReader(c.env.Stdin, strings.NewReader("\n"))), detect.MaxCaddyLine)
		if err != nil {
			return err
		}
		if tooLong {
			return errors.New("the line is longer than any parser accepts")
		}
		line = string(b)
	}
	loaded, err := c.load()
	if err != nil {
		return err
	}
	cfg := loaded.Config
	r, ev, err := parseLine(cfg, *service, *format, line)
	if err != nil {
		return err
	}
	switch {
	case !r.Parsed:
		r.Why = "no supported parser recognizes this line"
	case !r.Matched:
		r.Why = "the line was read but is not a failure ipfence counts"
	default:
		r.Kind, r.Address, r.HighConfidence = ev.Kind, ev.Addr.String(), ev.HighConfidence
		r.Scope = string(netaddr.ScopeOf(ev.Addr))
		var local netaddr.Set
		list := c.env.Deps.LocalAddrs
		if list == nil {
			list = engine.LocalAddrs
		}
		if addrs, err := list(); err == nil {
			for _, a := range addrs {
				local = append(local, netaddr.HostPrefix(a))
			}
		}
		exempt := engine.Exemption(ev.Addr, cfg, local, nil)
		switch {
		case r.Why != "": // failed a trust check
		case exempt != "":
			r.Why = exemptions[exempt]
		default:
			r.WouldCount = true
			rule := map[detect.Service]struct {
				n int
				w config.Duration
			}{
				detect.SSH:   {cfg.SSH.Threshold, cfg.SSH.Window},
				detect.Nginx: {cfg.Nginx.Threshold, cfg.Nginx.Window},
				detect.Caddy: {cfg.Caddy.Threshold, cfg.Caddy.Window},
			}[ev.Service]
			r.Why = "counts toward a ban at " + itoa(rule.n) + " within " + engine.Short(rule.w.D())
		}
	}
	if *c.json {
		if err := c.emit(r); err != nil {
			return err
		}
	} else {
		renderTest(c.env.Stdout, r)
	}
	if !r.Matched {
		return exitError{code: ExitNoMatch}
	}
	return nil
}
