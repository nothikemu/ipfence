package status

import (
	"strings"
	"testing"

	"ipfence/internal/discovery"
	"ipfence/internal/ingest"
)

func unverified() discovery.Service {
	return discovery.Service{
		Name:   "nginx",
		Parser: discovery.Link{State: discovery.Unknown, Detail: "no lines yet"},
	}
}

func reading(source string, records, matched, unparsed uint64) ingest.Health {
	return ingest.Health{Source: source, State: ingest.StateReading, Records: records, Matched: matched, Unparsed: unparsed}
}

func TestRunningDetector(t *testing.T) {
	d := Running(unverified(), []ingest.Health{reading("file:/a", 0, 0, 0)})
	if d.State != Unverified || d.Parser.State != discovery.Unknown {
		t.Fatalf("%+v", d)
	}
	d = Running(unverified(), []ingest.Health{reading("file:/a", 5, 0, 5)})
	if d.State != Unverified {
		t.Fatalf("only unreadable lines: %+v", d)
	}
	// Lines parsed since discovery ran update the stale parser link.
	d = Running(unverified(), []ingest.Health{reading("file:/a", 8, 6, 1)})
	if d.State != Active || d.Parser.State != discovery.Yes || !strings.Contains(d.Parser.Detail, "7") {
		t.Fatalf("%+v", d)
	}
	// A unit's journal holds unrelated messages, so only matches prove a format.
	d = Running(unverified(), []ingest.Health{reading("journal:caddy", 40, 0, 0)})
	if d.State != Unverified {
		t.Fatalf("journal: %+v", d)
	}
	d = Running(unverified(), []ingest.Health{reading("journal:caddy", 40, 1, 0)})
	if d.State != Active || d.Parser.State != discovery.Yes {
		t.Fatalf("journal match: %+v", d)
	}
}

func TestRunningDetectorProblems(t *testing.T) {
	if d := Running(unverified(), nil); d.State != Disabled {
		t.Fatalf("%+v", d)
	}
	bad := ingest.Health{Source: "file:/b", State: ingest.StateError}
	missing := ingest.Health{Source: "file:/c", State: ingest.StateWaiting}
	if d := Running(unverified(), []ingest.Health{reading("file:/a", 1, 0, 0), bad}); d.State != Degraded {
		t.Fatalf("%+v", d)
	}
	if d := Running(unverified(), []ingest.Health{missing}); d.State != Waiting {
		t.Fatalf("%+v", d)
	}
}
