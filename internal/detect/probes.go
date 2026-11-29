package detect

import (
	"slices"
	"strconv"
	"strings"
)

// The probe list is deliberately short. Each entry is a request an ordinary
// visitor does not make. There are no generic "suspicious URL" rules.
var (
	envFiles = []string{
		".env", ".env.local", ".env.production", ".env.prod", ".env.backup",
		".env.bak", ".env.save", ".env.old",
	}
	gitFiles        = []string{"/.git/config", "/.git/head"}
	credentialFiles = []string{"/.aws/credentials", "/.ssh/id_rsa", "/.ssh/id_ed25519"}
	wpBackups       = []string{
		"wp-config.php.bak", "wp-config.php.old", "wp-config.php.save",
		"wp-config.php.swp", "wp-config.php.orig", "wp-config.php~",
	}
)

const phpunitPath = "/vendor/phpunit/phpunit/src/util/php/eval-stdin.php"

// MatchProbe names the probe a record represents.
//
// Requests for secret files count only when the server answered with a 4xx
// status, so a site that really serves such a path is never penalized.
// Exploit payloads count whatever the response was.
func MatchProbe(rec AccessRecord) (string, bool) {
	target := rec.Target
	for _, scheme := range []string{"http://", "https://"} {
		if rest, ok := strings.CutPrefix(target, scheme); ok {
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				target = rest[i:]
			}
		}
	}
	for _, s := range []string{target, rec.UserAgent, rec.Referer} {
		if strings.Contains(deepDecode(s), "${jndi:") {
			return "jndi-injection", true
		}
	}
	if full := strings.ReplaceAll(deepDecode(target), `\`, "/"); strings.Contains(full, "../") &&
		(strings.Contains(full, "etc/passwd") || strings.Contains(full, "etc/shadow")) {
		return "path-traversal", true
	}

	p, _, _ := strings.Cut(target, "?")
	p = strings.ToLower(percentDecode(p))
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if strings.HasSuffix(p, phpunitPath) {
		return "phpunit-eval", true
	}
	if rec.Status < 400 || rec.Status > 499 || !strings.HasPrefix(p, "/") {
		return "", false
	}
	base := p[strings.LastIndexByte(p, '/')+1:]
	switch {
	case slices.Contains(envFiles, base):
		return "env-file", true
	case slices.Contains(gitFiles, p):
		return "git-metadata", true
	case slices.Contains(credentialFiles, p):
		return "credential-file", true
	case slices.Contains(wpBackups, base):
		return "wp-config-backup", true
	}
	return "", false
}

func deepDecode(s string) string {
	return strings.ToLower(percentDecode(percentDecode(s)))
}

// percentDecode decodes valid %XX sequences and leaves anything else alone.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
