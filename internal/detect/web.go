package detect

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ipfence/internal/netaddr"
)

// Line length bounds. Longer records are dropped and counted by the reader.
const (
	MaxNginxLine = 16 << 10
	MaxCaddyLine = 64 << 10
)

// AccessRecord is the part of a web access log entry ipfence uses.
type AccessRecord struct {
	// Peer is the address that connected to this web server.
	Peer netip.Addr
	// Reported is a visitor address the server derived from a proxy header.
	Reported  netip.Addr
	Method    string
	Target    string
	UserAgent string
	Referer   string
	Status    int
	Time      time.Time
}

type formatPart struct {
	variable string // empty for a literal
	literal  string
}

// NginxFormat is a compiled nginx log_format.
type NginxFormat struct {
	parts []formatPart
	vars  []string
}

// nginxPresets are the formats that can be named. "combined" is nginx's built-in
// default; "main" is defined by the nginx.conf of nginx.org and RHEL-family
// packages.
var nginxPresets = map[string]string{
	"common":   `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent`,
	"combined": `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`,
	"main":     `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_x_forwarded_for"`,
}

// serverVariables hold only values nginx itself produces.
var serverVariables = []string{
	"remote_addr", "realip_remote_addr", "remote_port", "time_local", "time_iso8601",
	"msec", "status", "connection", "connection_requests", "request_time", "pid",
	"server_addr", "server_port",
}

var nginxVariable = regexp.MustCompile(`\$(?:\{[a-z0-9_]+\}|[a-z0-9_]+)`)

// CompileNginxFormat accepts "combined", "main", "common" or the text of a custom
// log_format written with the default escaping. A format is accepted only when
// its fields can be separated without guessing.
func CompileNginxFormat(spec string) (*NginxFormat, error) {
	if preset, ok := nginxPresets[spec]; ok {
		spec = preset
	}
	if len(spec) > 1024 {
		return nil, errors.New("log format is too long")
	}
	f := &NginxFormat{}
	pos := 0
	for _, loc := range nginxVariable.FindAllStringIndex(spec, -1) {
		if loc[0] > pos {
			f.parts = append(f.parts, formatPart{literal: spec[pos:loc[0]]})
		} else if loc[0] > 0 {
			return nil, errors.New("log format has two variables with no separator")
		}
		name := strings.Trim(spec[loc[0]:loc[1]], "${}")
		if slices.Contains(f.vars, name) {
			return nil, fmt.Errorf("log format repeats $%s", name)
		}
		f.vars = append(f.vars, name)
		f.parts = append(f.parts, formatPart{variable: name})
		pos = loc[1]
	}
	if pos < len(spec) {
		f.parts = append(f.parts, formatPart{literal: spec[pos:]})
	}
	for _, p := range f.parts {
		if strings.Contains(p.literal, "$") {
			return nil, errors.New("log format has a stray $")
		}
	}
	has := func(n string) bool { return slices.Contains(f.vars, n) }
	// Nothing a client can choose may come before the address, or crafted text
	// could shift or forge it.
	peer := "remote_addr"
	if has("realip_remote_addr") {
		peer = "realip_remote_addr"
	}
	for _, name := range f.vars {
		if name == peer {
			break
		}
		if !slices.Contains(serverVariables, name) {
			return nil, fmt.Errorf("log format must put $%s before client-controlled fields such as $%s", peer, name)
		}
	}
	switch {
	case !has("remote_addr") && !has("realip_remote_addr"):
		return nil, errors.New("log format must be combined, main, common or include $remote_addr")
	case !has("request"):
		return nil, errors.New("log format must include $request")
	case !has("status"):
		return nil, errors.New("log format must include $status")
	case !has("time_local") && !has("time_iso8601"):
		return nil, errors.New("log format must include $time_local or $time_iso8601")
	}
	return f, nil
}

// HasPeerVariable reports whether the format records the real TCP peer even
// when nginx's realip module rewrites $remote_addr.
func (f *NginxFormat) HasPeerVariable() bool {
	return slices.Contains(f.vars, "realip_remote_addr")
}

var errNoMatch = errors.New("line does not match the configured format")

// Parse reads one access log line. A partial match is an error.
func (f *NginxFormat) Parse(line string) (AccessRecord, error) {
	var rec AccessRecord
	if len(line) == 0 || len(line) > MaxNginxLine {
		return rec, errNoMatch
	}
	values := make(map[string]string, len(f.vars))
	pos := 0
	for i, p := range f.parts {
		rest := line[pos:]
		if p.variable == "" {
			if !strings.HasPrefix(rest, p.literal) {
				return rec, errNoMatch
			}
			pos += len(p.literal)
			continue
		}
		if i+1 == len(f.parts) {
			// An unquoted trailing value must be a single token, so a longer
			// format does not silently parse as a shorter one.
			if strings.ContainsAny(rest, ` "`) {
				return rec, errNoMatch
			}
			values[p.variable] = rest
			pos = len(line)
			continue
		}
		next := f.parts[i+1].literal
		var end int
		if p.variable == "remote_user" {
			// Spaces and brackets are not escaped in user names. Quotes are, so
			// the last separator before the first quote is nginx's own.
			bound := strings.IndexByte(rest, '"')
			if bound < 0 {
				bound = len(rest)
			}
			end = strings.LastIndex(rest[:bound], next)
		} else {
			end = strings.Index(rest, next)
		}
		if end < 0 {
			return rec, errNoMatch
		}
		values[p.variable] = rest[:end]
		pos += end
	}
	if pos != len(line) {
		return rec, errNoMatch
	}

	remote, hasRemote := values["remote_addr"]
	peer, hasPeer := values["realip_remote_addr"]
	if !hasPeer {
		peer = remote
	}
	a, err := netaddr.ParseAddr(peer)
	if err != nil {
		return rec, errNoMatch
	}
	rec.Peer = a
	if hasPeer && hasRemote && remote != peer {
		if v, err := netaddr.ParseAddr(remote); err == nil {
			rec.Reported = v
		}
	}
	status := values["status"]
	if rec.Status, err = strconv.Atoi(status); err != nil || len(status) != 3 || rec.Status < 100 || rec.Status > 599 {
		return rec, errNoMatch
	}
	if v, ok := values["time_local"]; ok {
		rec.Time, err = time.Parse("02/Jan/2006:15:04:05 -0700", v)
	} else {
		rec.Time, err = time.Parse(time.RFC3339, values["time_iso8601"])
	}
	if err != nil {
		return rec, errNoMatch
	}
	// A malformed request line (for example TLS bytes sent to a plain port) is
	// kept with an empty target.
	if fields := strings.Split(values["request"], " "); len(fields) == 3 {
		rec.Method, rec.Target = fields[0], unescapeNginx(fields[1])
	}
	rec.UserAgent = unescapeNginx(values["http_user_agent"])
	rec.Referer = unescapeNginx(values["http_referer"])
	return rec, nil
}

// unescapeNginx reverses the default \xHH escaping.
func unescapeNginx(s string) string {
	if !strings.Contains(s, `\x`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			if n, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

type caddyEntry struct {
	Logger  string          `json:"logger"`
	Time    json.RawMessage `json:"ts"`
	Status  *int            `json:"status"`
	Request *struct {
		RemoteIP string              `json:"remote_ip"`
		ClientIP string              `json:"client_ip"`
		Method   string              `json:"method"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
}

var errNotAccess = errors.New("not a Caddy access log entry")

// ParseCaddy reads one line of Caddy's JSON access log (Caddy 2.5 or later,
// which records remote_ip).
func ParseCaddy(line []byte) (AccessRecord, error) {
	var rec AccessRecord
	if len(line) > MaxCaddyLine {
		return rec, errNotAccess
	}
	var e caddyEntry
	if err := json.Unmarshal(line, &e); err != nil {
		return rec, errNotAccess
	}
	if e.Logger != "http.log.access" && !strings.HasPrefix(e.Logger, "http.log.access.") {
		return rec, errNotAccess
	}
	if e.Request == nil || e.Status == nil || *e.Status < 0 || *e.Status > 599 {
		return rec, errNotAccess
	}
	a, err := netaddr.ParseAddr(e.Request.RemoteIP)
	if err != nil {
		return rec, errNotAccess
	}
	rec.Peer = a
	if c, err := netaddr.ParseAddr(e.Request.ClientIP); err == nil && c != a {
		rec.Reported = c
	}
	rec.Method, rec.Target, rec.Status = e.Request.Method, e.Request.URI, *e.Status
	header := func(name string) string {
		if v := e.Request.Headers[name]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	rec.UserAgent, rec.Referer = header("User-Agent"), header("Referer")
	var secs float64
	var text string
	switch {
	case json.Unmarshal(e.Time, &secs) == nil && secs > 0 && secs < 1e11:
		rec.Time = time.Unix(0, int64(secs*1e9)).UTC()
	case json.Unmarshal(e.Time, &text) == nil:
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000Z0700"} {
			if t, err := time.Parse(layout, text); err == nil {
				rec.Time = t
				break
			}
		}
	}
	if rec.Time.IsZero() {
		return rec, errNotAccess
	}
	return rec, nil
}

// WebEvent turns a record into an event when it is a high-confidence probe.
// Forwarded addresses are used only when the peer is a trusted proxy, and even
// then only as information: the peer is never banned in their place.
func WebEvent(svc Service, rec AccessRecord, trusted netaddr.Set, key string) (Event, bool) {
	probe, ok := MatchProbe(rec)
	if !ok || !rec.Peer.IsValid() {
		return Event{}, false
	}
	detector := DetectorNginx
	if svc == Caddy {
		detector = DetectorCaddy
	}
	ev := Event{
		Service: svc, Detector: detector, Kind: "probe:" + probe, Addr: rec.Peer,
		Time: rec.Time, Weight: 1, HighConfidence: true, Key: key,
	}
	if trusted.Contains(rec.Peer) {
		ev.Proxied, ev.Reported = true, rec.Reported
	}
	return ev, true
}
