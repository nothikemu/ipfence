package cli

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"ipfence/internal/engine"
	"ipfence/internal/status"
)

func itoa(n int) string { return strconv.Itoa(n) }

// printable strips control characters from text that came from the machine or
// an operator, so output cannot drive a terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n':
			return ' '
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return -1
		}
		return r
	}, s)
}

// table prints rows in aligned columns.
func table(w io.Writer, indent string, rows [][]string) {
	t := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, row := range rows {
		cells := make([]string, len(row))
		for i, c := range row {
			cells[i] = printable(c)
		}
		fmt.Fprintln(t, indent+strings.Join(cells, "\t"))
	}
	t.Flush()
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

func span(seconds int64) string {
	d := time.Duration(seconds) * time.Second
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd %dh", d/(24*time.Hour), d%(24*time.Hour)/time.Hour)
	case d >= time.Hour:
		return fmt.Sprintf("%dh %dm", d/time.Hour, d%time.Hour/time.Minute)
	case d >= time.Minute:
		return fmt.Sprintf("%dm %ds", d/time.Minute, d%time.Minute/time.Second)
	}
	return fmt.Sprintf("%ds", d/time.Second)
}

func section(w io.Writer, title string) { fmt.Fprintf(w, "\n%s\n", title) }

func bullets(w io.Writer, items []string) {
	for _, s := range items {
		fmt.Fprintf(w, "  - %s\n", printable(s))
	}
}

func linksTable(w io.Writer, detectors []status.Detector, last string, lastValue func(status.Detector) string) {
	rows := [][]string{{"SERVICE", "DETECTED", "SOURCE", "PARSER", "PACKET PATH", last}}
	for _, d := range detectors {
		rows = append(rows, []string{
			d.Name, string(d.Detected.State), string(d.Source.State), string(d.Parser.State),
			string(d.Path.State), lastValue(d),
		})
	}
	table(w, "  ", rows)
}

func evidence(w io.Writer, d status.Detector) {
	fmt.Fprintf(w, "  %s\n", d.Name)
	rows := [][]string{
		{"detected:", d.Detected.Detail}, {"source:", d.Source.Detail},
		{"parser:", d.Parser.Detail}, {"packet path:", d.Path.Detail},
	}
	rows = slices.DeleteFunc(rows, func(r []string) bool { return r[1] == "" })
	table(w, "    ", rows)
	for _, m := range d.Missing {
		// Link details are already shown above; this lists settings needed.
		if m != d.Detected.Detail && m != d.Source.Detail && m != d.Parser.Detail && m != d.Path.Detail {
			fmt.Fprintf(w, "    to activate: %s\n", printable(m))
		}
	}
}

func banRows(bans []engine.BanView) [][]string {
	rows := [][]string{{"ADDRESS", "ORIGIN", "SERVICE", "OFFENSE", "EXPIRES IN", "IN FIREWALL", "REASON"}}
	for _, b := range bans {
		expires := span(b.RemainingSeconds)
		if b.Permanent {
			expires = "never"
		}
		held := "yes"
		switch {
		case b.Observed:
			held = "no (observed)"
		case !b.Enforced:
			held = "NO"
		}
		offense := "-"
		if b.Offense > 0 {
			offense = itoa(b.Offense)
		}
		service := b.Service
		if service == "" {
			service = "-"
		}
		rows = append(rows, []string{b.Address, b.Origin, service, offense, expires, held, b.Reason})
	}
	return rows
}

func renderStatus(w io.Writer, r status.Report) {
	fmt.Fprintf(w, "ipfence status at %s (all times UTC)\n\n", stamp(r.GeneratedAt))
	daemon := "not running"
	if r.Daemon.Running {
		daemon = fmt.Sprintf("running (pid %d, version %s, since %s)", r.Daemon.PID, r.Daemon.Version, stamp(r.Daemon.Started))
		if len(r.Degraded) > 0 {
			daemon += ", DEGRADED (see below)"
		}
	}
	enforcement := "disabled: observing only, nothing is blocked"
	if r.Enforcement {
		enforcement = "ENABLED"
	}
	source := r.Config.Path
	if !r.Config.Found {
		source += " (not present; built-in defaults)"
	}
	table(w, "", [][]string{{"Daemon", daemon}, {"Enforcement", enforcement}, {"Config", source}})

	section(w, "Firewall (nftables table inet ipfence)")
	fmt.Fprintf(w, "  ownership: %s\n", r.Firewall.State)
	bullets(w, r.Firewall.Problems)
	for _, ch := range r.Firewall.Chains {
		fmt.Fprintf(w, "  chain %s: hook %s, priority %d, policy %s\n", printable(ch.Name), printable(ch.Hook), ch.Priority, ch.Policy)
	}
	if len(r.Firewall.Sets) > 0 {
		var sets []string
		for _, s := range r.Firewall.Sets {
			sets = append(sets, fmt.Sprintf("%s %d", s.Name, s.Entries))
		}
		fmt.Fprintf(w, "  sets (entries in the kernel): %s\n", strings.Join(sets, ", "))
	}
	fmt.Fprintln(w, "  kernel-live drop counters (reset when the table is rebuilt and at reboot):")
	if len(r.Firewall.Counters) == 0 {
		fmt.Fprintln(w, "    none")
	} else {
		rows := [][]string{{"CHAIN", "SET", "PACKETS", "BYTES"}}
		for _, c := range r.Firewall.Counters {
			rows = append(rows, []string{c.Chain, c.Set, strconv.FormatUint(c.Packets, 10), strconv.FormatUint(c.Bytes, 10)})
		}
		table(w, "    ", rows)
	}

	section(w, "Detectors")
	linksTable(w, r.Detectors, "STATE", func(d status.Detector) string { return d.State })
	for _, d := range r.Detectors {
		if d.State == status.Disabled && d.Detected.State != "yes" {
			continue // nothing installed, nothing to explain
		}
		evidence(w, d)
		for _, h := range d.Readers {
			fmt.Fprintf(w, "    reader %s: %s, %d records, %d failures matched, %d unreadable, %d oversized\n",
				printable(h.Source), h.State, h.Records, h.Matched, h.Unparsed, h.Dropped)
			if h.LastError != "" && h.State == "error" {
				fmt.Fprintf(w, "      error: %s\n", printable(h.LastError))
			}
			for _, n := range h.Notices {
				fmt.Fprintf(w, "      notice: %s\n", printable(n))
			}
		}
	}

	var live, observed []engine.BanView
	for _, b := range r.Bans {
		if b.Observed {
			observed = append(observed, b)
		} else {
			live = append(live, b)
		}
	}
	section(w, fmt.Sprintf("Active bans (%d)", len(live)))
	if len(live) == 0 {
		fmt.Fprintln(w, "  No active bans.")
	} else {
		table(w, "  ", banRows(live))
	}
	if len(observed) > 0 {
		section(w, fmt.Sprintf("Would have banned, observed only (%d)", len(observed)))
		table(w, "  ", banRows(observed))
	}
	if len(r.Proxied) > 0 {
		section(w, "Probes through a trusted proxy (this firewall cannot block these visitors)")
		rows := [][]string{{"SERVICE", "PROXY", "REPORTED VISITOR", "COUNT", "LAST SEEN"}}
		for _, p := range r.Proxied {
			rows = append(rows, []string{p.Service, p.Proxy, p.Visitor, itoa(p.Count), stamp(p.Last)})
		}
		table(w, "  ", rows)
	}

	section(w, "Allowlist (never banned)")
	if len(r.Allow) == 0 {
		fmt.Fprintln(w, "  Unknown until ipfence has run on this machine.")
	} else {
		rows := [][]string{{"ADDRESS", "SOURCE", "NOTE"}}
		for _, a := range r.Allow {
			rows = append(rows, []string{a.Address, a.Source, a.Note})
		}
		table(w, "  ", rows)
	}

	section(w, "Local counters (persisted in the database since it was created)")
	if len(r.Counters) == 0 {
		fmt.Fprintln(w, "  none yet")
	} else {
		names := make([]string, 0, len(r.Counters))
		for n := range r.Counters {
			names = append(names, n)
		}
		slices.Sort(names)
		var rows [][]string
		for _, n := range names {
			rows = append(rows, []string{n, strconv.FormatInt(r.Counters[n], 10)})
		}
		table(w, "  ", rows)
	}

	section(w, "Recent history")
	if len(r.History) == 0 {
		fmt.Fprintln(w, "  No ended bans.")
	} else {
		rows := [][]string{{"ENDED", "ADDRESS", "ORIGIN", "HOW", "REASON"}}
		for _, b := range r.History {
			how := b.EndReason
			if b.Observed {
				how += " (observed only)"
			}
			rows = append(rows, []string{stamp(b.EndedAt), b.Address, b.Origin, how, b.Reason})
		}
		table(w, "  ", rows)
	}
	if len(r.Degraded) > 0 {
		section(w, "Degraded")
		bullets(w, r.Degraded)
	}
	if len(r.Notes)+len(r.Config.Warnings) > 0 {
		section(w, "Notes and unsupported")
		bullets(w, r.Config.Warnings)
		bullets(w, r.Notes)
	}
}

func renderInit(w io.Writer, r initReport, dryRun bool, writeErr error) {
	fmt.Fprintln(w, "ipfence init: local discovery report (nothing in the firewall was changed)")
	if dryRun {
		fmt.Fprintln(w, "dry run: no file is written")
	}
	fmt.Fprintln(w)
	detectors := make([]status.Detector, len(r.Discovery.Services))
	for i, s := range r.Discovery.Services {
		detectors[i] = status.Detector{Service: s}
	}
	linksTable(w, detectors, "WILL ACTIVATE", func(d status.Detector) string {
		if d.Activate {
			return "yes"
		}
		return "no"
	})
	fmt.Fprintln(w)
	for _, d := range detectors {
		evidence(w, d)
	}
	section(w, "Firewall")
	switch r.Firewall.State {
	case "absent":
		fmt.Fprintln(w, "  nftables is readable; there is no inet ipfence table yet.")
	default:
		fmt.Fprintf(w, "  table inet ipfence: %s\n", r.Firewall.State)
	}
	bullets(w, r.Firewall.Problems)
	if len(r.Discovery.Notes)+len(r.Warnings) > 0 {
		section(w, "Notes and unsupported")
		bullets(w, r.Warnings)
		bullets(w, r.Discovery.Notes)
	}
	section(w, "Allowlist")
	fmt.Fprintf(w, "  %s\n", printable(r.SSHClient.Action))
	section(w, "Config")
	switch {
	case r.Config.Found:
		fmt.Fprintf(w, "  %s exists and was left unchanged.\n", r.Config.Path)
	case r.Config.Created:
		fmt.Fprintf(w, "  created %s:\n", r.Config.Path)
	case writeErr != nil:
		fmt.Fprintf(w, "  could not create %s.\n", r.Config.Path)
	case dryRun:
		fmt.Fprintf(w, "  would create %s:\n", r.Config.Path)
	default:
		fmt.Fprintf(w, "  %s appeared while running and was left unchanged.\n", r.Config.Path)
	}
	if !r.Config.Found && (r.Config.Created || dryRun) {
		for _, line := range strings.Split(strings.TrimRight(r.Config.Content, "\n"), "\n") {
			fmt.Fprintf(w, "    %s\n", line)
		}
	}
	fmt.Fprint(w, `
Next steps (nothing is blocked until step 3):
  1. systemctl enable --now ipfence     start observing
  2. ipfence status                     review what it detects and would ban
  3. ipfence enable                     start blocking
`)
}

func renderTest(w io.Writer, r testResult) {
	fmt.Fprintln(w, "dry run: the database and firewall were not touched")
	rows := [][]string{}
	if r.Service != "" {
		rows = append(rows, []string{"service:", r.Service})
	}
	if r.Matched {
		confidence := "normal"
		if r.HighConfidence {
			confidence = "high"
		}
		count := "no"
		if r.WouldCount {
			count = "yes"
		}
		rows = append(rows,
			[]string{"result:", "failure matched (" + r.Kind + ")"},
			[]string{"address:", r.Address + " (" + r.Scope + ")"},
			[]string{"confidence:", confidence},
			[]string{"would count:", count + ": " + r.Why})
	} else {
		rows = append(rows, []string{"result:", r.Why})
	}
	table(w, "", rows)
	fmt.Fprintln(w, "not checked here: allowlist entries added with \"ipfence allow\"; journal sender checks apply only to JSON entries")
}
