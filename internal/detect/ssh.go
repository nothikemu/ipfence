package detect

import (
	"net/netip"
	"regexp"
	"strings"

	"ipfence/internal/netaddr"
)

// MaxSSHMessage bounds the sshd message length considered by the parser.
const MaxSSHMessage = 2048

// SSHMatch is a recognized OpenSSH authentication failure.
type SSHMatch struct {
	Kind           string
	Addr           netip.Addr
	HighConfidence bool
}

// The user name is attacker controlled and may contain " from <address>", so
// every pattern is anchored at both ends and the user name group is greedy: the
// address is always the last one, which sshd itself appended.
var sshPatterns = []struct {
	re    *regexp.Regexp
	match func(m []string) (kind string, addr string, high bool)
}{
	{
		regexp.MustCompile(`^Failed password for (invalid user )?.* from (\S+) port [0-9]{1,5} ssh2$`),
		func(m []string) (string, string, bool) { return "failed-password", m[2], m[1] != "" },
	},
	{
		regexp.MustCompile(`^Invalid user .* from (\S+)(?: port [0-9]{1,5})?$`),
		func(m []string) (string, string, bool) { return "invalid-user", m[1], true },
	},
	{
		regexp.MustCompile(`^User .* from (\S+) not allowed because (?:not listed in AllowUsers|listed in DenyUsers|not in any group|a group is listed in DenyGroups|none of user's groups are listed in AllowGroups)$`),
		func(m []string) (string, string, bool) { return "user-not-allowed", m[1], true },
	},
	{
		// Keyboard-interactive failures. The matching "Failed
		// keyboard-interactive/pam" line is ignored to avoid counting twice.
		regexp.MustCompile(`^error: PAM: (?:Authentication failure|User not known to the underlying authentication module) for (illegal user )?.* from (\S+)$`),
		func(m []string) (string, string, bool) { return "pam-failure", m[2], m[1] != "" },
	},
}

// ParseSSH recognizes a single sshd message. Successful logins, public-key
// failures and connection notices are deliberately not matched.
func ParseSSH(message string) (SSHMatch, bool) {
	if len(message) == 0 || len(message) > MaxSSHMessage || hasControl(message) {
		return SSHMatch{}, false
	}
	for _, p := range sshPatterns {
		m := p.re.FindStringSubmatch(message)
		if m == nil {
			continue
		}
		kind, text, high := p.match(m)
		a, err := netaddr.ParseAddr(text)
		if err != nil {
			return SSHMatch{}, false
		}
		return SSHMatch{Kind: kind, Addr: a, HighConfidence: high}, true
	}
	return SSHMatch{}, false
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

// SSHEvent builds an event from a journal entry that already passed TrustSSH.
func SSHEvent(e JournalEntry) (Event, bool) {
	m, ok := ParseSSH(e.Message)
	if !ok {
		return Event{}, false
	}
	return Event{
		Service: SSH, Detector: DetectorSSH, Kind: m.Kind, Addr: m.Addr,
		Time: e.Time, Weight: 1, HighConfidence: m.HighConfidence, Key: e.Cursor,
	}, true
}

var syslogPrefix = regexp.MustCompile(`^(?:[A-Z][a-z]{2} [ 0-9]?[0-9] [0-9:]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2}T\S+) \S+ sshd(?:-session|-auth)?(?:\[[0-9]+\])?: `)

// StripSyslogPrefix removes a pasted syslog header, for the dry-run command.
func StripSyslogPrefix(line string) string {
	if loc := syslogPrefix.FindStringIndex(line); loc != nil {
		return line[loc[1]:]
	}
	return line
}
