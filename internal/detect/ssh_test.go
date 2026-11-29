package detect

import (
	"bufio"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// Messages marked "captured" were produced by OpenSSH 10.0p2 on Debian 13.
func TestParseSSHMatches(t *testing.T) {
	cases := []struct {
		msg, kind, addr string
		high            bool
	}{
		// captured
		{"Failed password for tester from 10.200.0.2 port 45820 ssh2", "failed-password", "10.200.0.2", false},
		{"Invalid user nosuchuser from 10.200.0.2 port 45822", "invalid-user", "10.200.0.2", true},
		{"Failed password for invalid user nosuchuser from 10.200.0.2 port 45822 ssh2", "failed-password", "10.200.0.2", true},
		{"Failed password for invalid user nosuchuser6 from fd00:200::2 port 51934 ssh2", "failed-password", "fd00:200::2", true},
		{"error: PAM: Authentication failure for tester from 10.200.0.2", "pam-failure", "10.200.0.2", false},
		{"User root from 10.200.0.2 not allowed because not listed in AllowUsers", "user-not-allowed", "10.200.0.2", true},
		// username injection, captured: the real peer is the last address
		{"Invalid user evil from 6.6.6.6 port 22 ssh2 from 10.200.0.2 port 45838", "invalid-user", "10.200.0.2", true},
		{"Failed password for invalid user evil from 6.6.6.6 port 22 ssh2 from 10.200.0.2 port 45838 ssh2", "failed-password", "10.200.0.2", true},
		// other documented variants
		{"Failed keyboard-interactive/pam for root from 203.0.113.7 port 5000 ssh2", "", "", false},
		{"Invalid user admin from 203.0.113.7", "invalid-user", "203.0.113.7", true},
		{"error: PAM: Authentication failure for illegal user bob from 203.0.113.7", "pam-failure", "203.0.113.7", true},
		{"error: PAM: User not known to the underlying authentication module for illegal user bob from 203.0.113.7", "pam-failure", "203.0.113.7", true},
		{"User bob from 203.0.113.7 not allowed because listed in DenyUsers", "user-not-allowed", "203.0.113.7", true},
		{"User bob from 203.0.113.7 not allowed because none of user's groups are listed in AllowGroups", "user-not-allowed", "203.0.113.7", true},
		{"Failed password for root from ::ffff:203.0.113.8 port 22 ssh2", "failed-password", "203.0.113.8", false},
		// empty and space-containing user names
		{"Invalid user  from 203.0.113.7 port 9", "invalid-user", "203.0.113.7", true},
		{"User x from 6.6.6.6 not allowed because listed in DenyUsers from 203.0.113.7 not allowed because not listed in AllowUsers", "user-not-allowed", "203.0.113.7", true},
		{"error: PAM: Authentication failure for illegal user a from 6.6.6.6 from 203.0.113.7", "pam-failure", "203.0.113.7", true},
	}
	for _, c := range cases {
		m, ok := ParseSSH(c.msg)
		if c.kind == "" {
			if ok {
				t.Errorf("ParseSSH(%q) should not match (would double count), got %+v", c.msg, m)
			}
			continue
		}
		if !ok {
			t.Errorf("ParseSSH(%q) did not match", c.msg)
			continue
		}
		if m.Kind != c.kind || m.Addr != addr(c.addr) || m.HighConfidence != c.high {
			t.Errorf("ParseSSH(%q) = %+v, want kind=%s addr=%s high=%v", c.msg, m, c.kind, c.addr, c.high)
		}
	}
}

func TestParseSSHIgnores(t *testing.T) {
	for _, msg := range []string{
		"Accepted password for tester from 10.200.0.2 port 45820 ssh2",
		"Accepted publickey for tester from 10.200.0.2 port 45820 ssh2: ED25519 SHA256:abc",
		"Failed publickey for tester from 10.200.0.2 port 45820 ssh2: ED25519 SHA256:abc",
		"Failed none for invalid user x from 10.200.0.2 port 45820 ssh2",
		"Connection closed by authenticating user tester 10.200.0.2 port 45820 [preauth]",
		"Connection closed by invalid user nosuchuser 10.200.0.2 port 45822 [preauth]",
		"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.200.0.2  user=tester",
		"error: maximum authentication attempts exceeded for root from 203.0.113.7 port 5 ssh2 [preauth]",
		"Received signal 15; terminating.",
		"Failed password for root from badhost.example port 22 ssh2",
		"Failed password for root from 203.0.113.7 port 22 ssh2 extra",
		"prefix Failed password for root from 203.0.113.7 port 22 ssh2",
		"Failed password for root from 203.0.113.7 port 999999 ssh2",
		"Failed password for root from fe80::1%eth0 port 22 ssh2",
		"Invalid user a\nFailed password for root from 203.0.113.7 port 22 ssh2",
		"Invalid user " + strings.Repeat("a", 4000) + " from 203.0.113.7 port 22",
		"",
	} {
		if m, ok := ParseSSH(msg); ok {
			t.Errorf("ParseSSH(%.80q) matched: %+v", msg, m)
		}
	}
}

func TestJournalGolden(t *testing.T) {
	f, err := os.Open("testdata/journal_ssh.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		var want struct {
			Case    string `json:"case"`
			Trusted bool   `json:"trusted"`
			Match   string `json:"match"`
		}
		if err := json.Unmarshal(sc.Bytes(), &want); err != nil {
			t.Fatal(err)
		}
		e, err := DecodeJournal(sc.Bytes())
		if want.Match == "decode-error" {
			if err == nil {
				t.Errorf("%s: expected decode error", want.Case)
			}
			n++
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", want.Case, err)
			continue
		}
		trusted, reason := TrustSSH(e, []string{"ssh.service", "sshd.service"})
		if trusted != want.Trusted {
			t.Errorf("%s: trusted=%v (%s), want %v", want.Case, trusted, reason, want.Trusted)
		}
		m, ok := ParseSSH(e.Message)
		got := ""
		if ok {
			got = m.Kind
		}
		if got != want.Match {
			t.Errorf("%s: match=%q want %q", want.Case, got, want.Match)
		}
		if e.Time.IsZero() || e.Cursor == "" {
			t.Errorf("%s: time or cursor missing", want.Case)
		}
		n++
	}
	if n < 10 {
		t.Fatalf("only %d golden cases", n)
	}
}

func TestSSHEventCarriesNoUserName(t *testing.T) {
	e := JournalEntry{Message: "Failed password for hunter2secret from 203.0.113.7 port 22 ssh2", Cursor: "c1"}
	ev, ok := SSHEvent(e)
	if !ok || ev.Addr != addr("203.0.113.7") || ev.Service != SSH || ev.Detector != DetectorSSH || ev.Key != "c1" || ev.Weight != 1 {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), "hunter2secret") {
		t.Fatalf("user name leaked into event: %s", b)
	}
}

func TestStripSyslogPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"Jan  1 00:00:00 host sshd[123]: Failed password for a from 1.2.3.4 port 1 ssh2":       "Failed password for a from 1.2.3.4 port 1 ssh2",
		"2026-01-01T00:00:00.1+00:00 host sshd-session[9]: Invalid user a from 1.2.3.4 port 1": "Invalid user a from 1.2.3.4 port 1",
		"Invalid user a from 1.2.3.4 port 1":                                                   "Invalid user a from 1.2.3.4 port 1",
		"Jan  1 00:00:00 host sshd-auth[9]: Invalid user b sshd[1]: x from 1.2.3.4 port 1":     "Invalid user b sshd[1]: x from 1.2.3.4 port 1",
	} {
		if got := StripSyslogPrefix(in); got != want {
			t.Errorf("StripSyslogPrefix(%q) = %q want %q", in, got, want)
		}
	}
}
