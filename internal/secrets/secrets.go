// Package secrets hides secret values (passwords, tokens, keys) in command
// lines. It is used on typed commands and on every process command line
// before anything is stored, shown or sent.
package secrets

import (
	"regexp"
	"strings"
)

// Mask is the replacement for secret values.
const Mask = "****"

type maskRule struct {
	re   *regexp.Regexp
	keep int // number of leading submatches to keep; the rest is masked
}

var maskRules = []maskRule{
	// URLs with credentials: https://user:pass@host
	{regexp.MustCompile(`(://[^/\s:@]+:)([^@\s]+)(@)`), -1},
	// Authorization headers.
	{regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic|token)\s+)([^\s'"]+)`), 1},
	{regexp.MustCompile(`(?i)(x-api-key:\s*)([^\s'"]+)`), 1},
	// key=value and --flag=value / --flag value for secret-looking names.
	{regexp.MustCompile(`(?i)((?:^|[\s;&|'"])(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?)[A-Z0-9_]*=)('[^']*'|"[^"]*"|\S+)`), 1},
	{regexp.MustCompile(`(?i)(--?(?:password|passwd|pass|secret|token|api-key|apikey|access-key|auth-token|client-secret)[= ])('[^']*'|"[^"]*"|\S+)`), 1},
	// mysql -pSECRET, sshpass -p SECRET
	{regexp.MustCompile(`((?:^|\s)(?:mysql|mysqldump|mariadb|mysqladmin)\b[^|;&]*?\s-p)(\S+)`), 1},
	{regexp.MustCompile(`(sshpass\s+-p\s*)(\S+)`), 1},
	// Well-known token formats.
	{regexp.MustCompile(`()\b(AKIA[0-9A-Z]{16})\b`), 1},
	{regexp.MustCompile(`()\b(gh[pousr]_[A-Za-z0-9]{30,})\b`), 1},
	{regexp.MustCompile(`()\b(glpat-[A-Za-z0-9_\-]{20,})\b`), 1},
	{regexp.MustCompile(`()\b(xox[abprs]-[A-Za-z0-9\-]{10,})`), 1},
	{regexp.MustCompile(`()\b(sk-[A-Za-z0-9_\-]{20,})\b`), 1},
	{regexp.MustCompile(`()\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})`), 1},
	{regexp.MustCompile(`(?s)(-----BEGIN [A-Z ]*PRIVATE KEY-----)(.*?)(-----END [A-Z ]*PRIVATE KEY-----|$)`), -1},
}

// Hide hides secret values in a command line. It reports whether
// anything was masked.
func Hide(cmd string) (string, bool) {
	out := cmd
	for _, r := range maskRules {
		out = r.re.ReplaceAllStringFunc(out, func(m string) string {
			sub := r.re.FindStringSubmatch(m)
			if r.keep == -1 {
				// pattern is (prefix)(secret)(suffix)
				return sub[1] + Mask + sub[3]
			}
			if strings.Trim(sub[2], `'"`) == Mask || strings.HasPrefix(sub[2], "$") {
				return m // already masked, or a variable reference
			}
			return strings.Join(sub[1:r.keep+1], "") + Mask
		})
	}
	return out, out != cmd
}
