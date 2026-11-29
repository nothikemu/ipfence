package detect

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// JournalEntry holds the journald fields ipfence reads. Fields starting with an
// underscore are set by journald itself and cannot be forged by the sender.
type JournalEntry struct {
	Message string
	Unit    string // _SYSTEMD_UNIT
	Exe     string // _EXE
	Comm    string // _COMM
	UID     string // _UID
	Cursor  string // __CURSOR
	Time    time.Time
}

// ErrNoMessage means the entry has no plain text message (binary, repeated or
// longer than journalctl's 4096 byte JSON limit).
var ErrNoMessage = errors.New("journal entry has no text message")

// DecodeJournal decodes one line of journalctl --output=json.
func DecodeJournal(line []byte) (JournalEntry, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil {
		return JournalEntry{}, fmt.Errorf("journal json: %w", err)
	}
	str := func(k string) string {
		var s string
		if v, ok := raw[k]; !ok || json.Unmarshal(v, &s) != nil {
			return ""
		}
		return s
	}
	e := JournalEntry{
		Message: str("MESSAGE"), Unit: str("_SYSTEMD_UNIT"), Exe: str("_EXE"),
		Comm: str("_COMM"), UID: str("_UID"), Cursor: str("__CURSOR"),
	}
	us, err := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil || e.Cursor == "" {
		return JournalEntry{}, errors.New("journal entry lacks a cursor or timestamp")
	}
	e.Time = time.UnixMicro(us).UTC()
	if e.Message == "" {
		// The cursor is still returned so the reader can advance past it.
		return e, ErrNoMessage
	}
	return e, nil
}

var (
	sshComms   = []string{"sshd", "sshd-session", "sshd-auth"}
	sshExeDirs = []string{
		"/usr/sbin", "/usr/bin", "/sbin", "/usr/lib/ssh", "/usr/lib/openssh",
		"/usr/libexec", "/usr/libexec/openssh", "/usr/libexec/ssh",
		"/usr/local/sbin", "/usr/local/libexec",
	}
)

// TrustSSH decides whether an entry really came from the system OpenSSH server.
// SYSLOG_IDENTIFIER is ignored because any local user can choose it.
func TrustSSH(e JournalEntry, units []string) (bool, string) {
	if !slices.Contains(sshComms, e.Comm) {
		return false, "process name is not an sshd binary"
	}
	if e.UID != "0" {
		return false, "sender is not root"
	}
	exeOK := false
	if e.Exe != "" {
		exe := strings.TrimSuffix(e.Exe, " (deleted)")
		if !slices.Contains(sshComms, path.Base(exe)) || !slices.Contains(sshExeDirs, path.Dir(exe)) {
			return false, "executable is not in a system directory"
		}
		exeOK = true
	}
	if !exeOK && !unitMatches(e.Unit, units) {
		return false, "neither the unit nor the executable identifies OpenSSH"
	}
	return true, ""
}

// unitMatches also accepts per-connection instances (ssh@...service) of a
// configured service, as used by socket activation.
func unitMatches(unit string, units []string) bool {
	if unit == "" {
		return false
	}
	for _, u := range units {
		if unit == u {
			return true
		}
		if base, ok := strings.CutSuffix(u, ".service"); ok &&
			strings.HasPrefix(unit, base+"@") && strings.HasSuffix(unit, ".service") {
			return true
		}
	}
	return false
}
