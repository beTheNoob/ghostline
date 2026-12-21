package capture

import (
	"strings"

	"github.com/DhruvP2205/ghostline/internal/secrets"
)

// Mask is the replacement for secret values.
const Mask = secrets.Mask

// MaskSecrets hides secret values in a command line. It reports whether
// anything was masked.
func MaskSecrets(cmd string) (string, bool) { return secrets.Hide(cmd) }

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
