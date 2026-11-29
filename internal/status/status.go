// Package status defines the operator report. Its JSON form is a stable
// interface identified by schema_version.
package status

import (
	"fmt"
	"strings"
	"time"

	"ipfence/internal/discovery"
	"ipfence/internal/engine"
	"ipfence/internal/ingest"
)

// SchemaVersion changes only when fields change meaning or are removed.
const SchemaVersion = 1

// Daemon describes the running daemon, if any.
type Daemon struct {
	Running bool      `json:"running"`
	PID     int       `json:"pid,omitempty"`
	Version string    `json:"version,omitempty"`
	Started time.Time `json:"started,omitzero"`
}

// Config identifies the configuration in use.
type Config struct {
	Path     string   `json:"path"`
	Found    bool     `json:"found"`
	Warnings []string `json:"warnings,omitempty"`
}

// Detector states.
const (
	// Active detectors are reading verified events.
	Active = "active"
	// Unverified detectors are reading but have not yet parsed a line.
	Unverified = "unverified"
	// Waiting detectors have a source that does not exist yet.
	Waiting = "waiting"
	// Degraded detectors have a failing reader.
	Degraded = "degraded"
	// Disabled detectors are not reading.
	Disabled = "disabled"
	// Ready detectors would be activated by the daemon, which is not running.
	Ready = "ready (daemon not running)"
)

// Detector is a service's discovery result and reader health.
type Detector struct {
	discovery.Service
	State   string          `json:"state"`
	Readers []ingest.Health `json:"readers,omitempty"`
}

// Report is everything status shows. All times are UTC.
type Report struct {
	SchemaVersion int                   `json:"schema_version"`
	GeneratedAt   time.Time             `json:"generated_at"`
	Daemon        Daemon                `json:"daemon"`
	Config        Config                `json:"config"`
	Detectors     []Detector            `json:"detectors"`
	VPN           []discovery.Interface `json:"vpn_interfaces,omitempty"`
	Docker        *discovery.DockerInfo `json:"docker,omitempty"`
	Notes         []string              `json:"notes,omitempty"`
	engine.Snapshot
}

// verified counts the records that prove the format: parsed lines of a file,
// or matched entries of a journal, which also holds unrelated messages.
func verified(readers []ingest.Health) (n uint64) {
	for _, r := range readers {
		if strings.HasPrefix(r.Source, "journal:") {
			n += r.Matched
		} else {
			n += r.Records - min(r.Unparsed, r.Records)
		}
	}
	return n
}

// Running describes a detector of a running daemon, using what its readers have
// seen since discovery last looked.
func Running(s discovery.Service, readers []ingest.Health) Detector {
	d := Detector{Service: s, State: Disabled, Readers: readers}
	if len(readers) == 0 {
		return d
	}
	parsed := verified(readers)
	if d.Parser.State == discovery.Unknown && parsed > 0 {
		d.Parser = discovery.Link{
			State:  discovery.Yes,
			Detail: fmt.Sprintf("verified: %d records parsed since the daemon started", parsed),
		}
	}
	var failing, waiting bool
	for _, r := range readers {
		failing = failing || r.State == ingest.StateError || r.State == ingest.StateStopped
		waiting = waiting || r.State == ingest.StateWaiting
	}
	switch {
	case failing:
		d.State = Degraded
	case waiting:
		d.State = Waiting
	case d.Parser.State == discovery.Unknown:
		d.State = Unverified
	default:
		d.State = Active
	}
	return d
}
