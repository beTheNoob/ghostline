package capture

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

// MaskSecrets hides secret values in a command line. It reports whether
// anything was masked.
func MaskSecrets(cmd string) (string, bool) {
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

var noiseWords = map[string]bool{
	"ls": true, "ll": true, "la": true, "l": true, "cd": true, "pwd": true, "clear": true,
	"history": true, "exit": true, "logout": true, "whoami": true, "id": true, "date": true,
	"top": true, "htop": true, "btop": true, "less": true, "more": true, "man": true, "tree": true,
	"df": true, "du": true, "free": true, "uptime": true, "w": true, "who": true, "ps": true,
	"cat": true, "head": true, "tail": true, "grep": true, "which": true, "type": true,
	"file": true, "stat": true, "env": true, "printenv": true, "jobs": true, "fg": true,
	"bg": true, "true": true, "false": true, ":": true, "echo": true, "hostname": true,
	"uname": true, "watch": true, "sleep": true, "tldr": true, "reset": true, "tput": true,
}

var noisePairs = map[string]bool{
	"git status": true, "git log": true, "git diff": true, "git show": true, "git branch": true,
	"systemctl status": true, "docker ps": true, "docker logs": true, "docker images": true,
	"docker stats": true, "kubectl get": true, "kubectl describe": true, "kubectl logs": true,
	"journalctl": true, "ip a": true, "ip addr": true, "ip route": true, "ss -tlnp": true,
	"ghostline status": true, "ghostline alerts": true, "ghostline doctor": true,
}

// IsNoise reports whether a command is routine and read-only, so it is hidden
// by default. Anything with a pipe, redirect, chain or substitution counts.
func IsNoise(cmd string) bool {
	c := strings.TrimSpace(cmd)
	if c == "" {
		return true
	}
	if strings.ContainsAny(c, "|>;&`\n") || strings.Contains(c, "$(") {
		return false
	}
	fs := strings.Fields(c)
	for len(fs) > 0 && (fs[0] == "sudo" || fs[0] == "command" || fs[0] == "builtin" || fs[0] == "time") {
		fs = fs[1:]
	}
	if len(fs) == 0 {
		return true
	}
	if fs[0] == "journalctl" {
		return true
	}
	if len(fs) >= 2 && noisePairs[fs[0]+" "+fs[1]] {
		return true
	}
	// echo without redirect is harmless; but "echo" alone among others stays noise.
	return noiseWords[fs[0]]
}
