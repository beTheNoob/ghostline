// Package fix suggests the command that undoes a rejected change. Ghostline
// only shows these; it never runs them.
package fix

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/DhruvP2205/ghostline/internal/model"
)

// Lookup finds another entity (for example the app that owns a listener).
type Lookup func(key string) (model.Entity, bool)

// Suggest returns a fix for an alert's entity, or nil when there is no safe
// generic undo.
func Suggest(rule string, e model.Entity, lookup Lookup) *model.Fix {
	switch e.Kind {
	case model.KindCron:
		return cronFix(e)
	case model.KindUser:
		name := e.Attrs["name"]
		return &model.Fix{
			Summary:  "Lock the account first, then delete it once you are sure",
			Commands: []string{"usermod -L -e 1 " + shq(name), "pkill -KILL -u " + shq(name), "userdel -r " + shq(name)},
			Warning:  "userdel -r also deletes the home directory. Copy anything you need for the investigation first.",
		}
	case model.KindSSHKey:
		fp := e.Attrs["fingerprint"]
		file := e.Attrs["file"]
		return &model.Fix{
			Summary: "Remove this key from " + file,
			Commands: []string{
				fmt.Sprintf("cp %s %s.bak", shq(file), shq(file)),
				fmt.Sprintf("ssh-keygen -lf %s   # confirm the fingerprint %s", shq(file), fp),
				fmt.Sprintf("grep -vF %s %s.bak > %s", shq(keyBlob(e.Attrs["line"])), shq(file), shq(file)),
			},
			Warning: "Also check who else may hold this key and rotate other credentials on the server.",
		}
	case model.KindService:
		unit := e.Attrs["unit"]
		if strings.HasPrefix(unit, "openrc:") {
			name := strings.TrimPrefix(unit, "openrc:")
			return &model.Fix{Summary: "Stop and disable the service", Commands: []string{"rc-service " + shq(name) + " stop", "rc-update del " + shq(name)}}
		}
		return &model.Fix{Summary: "Stop and disable the unit", Commands: []string{"systemctl disable --now " + shq(unit), "systemctl cat " + shq(unit) + "   # review where it came from"}}
	case model.KindOutbound:
		ip := e.Attrs["ip"]
		cmds := []string{}
		if strings.Contains(ip, ":") {
			cmds = append(cmds, "ip6tables -I OUTPUT -d "+ip+" -j REJECT")
		} else {
			cmds = append(cmds, "iptables -I OUTPUT -d "+ip+" -j REJECT", "# or with nftables: nft add rule inet filter output ip daddr "+ip+" reject")
		}
		f := &model.Fix{Summary: "Block traffic to " + ip, Commands: cmds}
		if app, ok := lookup(e.App); ok {
			if af := appFix(app); af != nil {
				f.Commands = append(f.Commands, "# and stop the program that made the connection:")
				f.Commands = append(f.Commands, af.Commands...)
			}
		}
		return f
	case model.KindListener:
		if app, ok := lookup(e.App); ok {
			f := appFix(app)
			if f != nil && e.Attrs["scope"] == "all" {
				f.Commands = append(f.Commands, fmt.Sprintf("# or only block the port: iptables -I INPUT -p %s --dport %s -j DROP", e.Attrs["proto"], e.Attrs["port"]))
			}
			return f
		}
		return &model.Fix{Summary: "Find and stop the process on this port", Commands: []string{"ss -lntup 'sport = :" + e.Attrs["port"] + "'"}}
	case model.KindEdge:
		return nil
	case model.KindApp, model.KindContainer:
		return appFix(e)
	}
	return nil
}

func appFix(e model.Entity) *model.Fix {
	if c := e.Attrs["container"]; c != "" {
		return &model.Fix{Summary: "Stop the container", Commands: []string{"docker stop " + shq(c), "docker inspect " + shq(c) + "   # review how it was started", "docker rm " + shq(c)}}
	}
	if u := e.Attrs["unit"]; u != "" {
		return &model.Fix{Summary: "Stop and disable the service", Commands: []string{"systemctl disable --now " + shq(u)}}
	}
	var cmds []string
	if len(e.PIDs) > 0 {
		pids := make([]string, len(e.PIDs))
		for i, p := range e.PIDs {
			pids[i] = strconv.Itoa(p)
		}
		cmds = append(cmds, "kill "+strings.Join(pids, " ")+"   # use kill -9 if it does not exit")
	}
	for _, exe := range strings.Split(e.Attrs["exe"], ",") {
		if exe == "" {
			continue
		}
		for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
			if strings.HasPrefix(exe, d) {
				cmds = append(cmds, "cp "+shq(exe)+" /root/ghostline-evidence-$(date +%s)   # keep a copy for analysis", "rm -f "+shq(exe))
			}
		}
	}
	if len(cmds) == 0 {
		return nil
	}
	return &model.Fix{Summary: "Stop the process", Commands: cmds, Warning: "If it comes back, look for what restarts it (cron, a service, or a parent process)."}
}

func cronFix(e model.Entity) *model.Fix {
	file, line, user := e.Attrs["file"], e.Attrs["line"], e.Attrs["user"]
	if strings.HasPrefix(file, "/var/spool/cron") || strings.HasPrefix(file, "/etc/crontabs/") {
		return &model.Fix{
			Summary: "Remove this line from " + user + "'s crontab",
			Commands: []string{
				fmt.Sprintf("crontab -u %s -l > /root/crontab-%s.bak", shq(user), user),
				fmt.Sprintf("crontab -u %s -l | grep -vxF %s | crontab -u %s -", shq(user), shq(line), shq(user)),
			},
		}
	}
	return &model.Fix{
		Summary: "Remove this line from " + file,
		Commands: []string{
			fmt.Sprintf("cp %s /root/%s.bak", shq(file), strings.ReplaceAll(strings.TrimPrefix(file, "/"), "/", "_")),
			fmt.Sprintf("grep -vxF %s /root/%s.bak > %s", shq(line), strings.ReplaceAll(strings.TrimPrefix(file, "/"), "/", "_"), shq(file)),
		},
	}
}

// keyBlob returns the base64 part of an authorized_keys line, which is unique.
func keyBlob(line string) string {
	fs := strings.Fields(line)
	for i := 0; i < len(fs)-1; i++ {
		if strings.HasPrefix(fs[i], "ssh-") || strings.HasPrefix(fs[i], "ecdsa-") || strings.HasPrefix(fs[i], "sk-") {
			return fs[i+1]
		}
	}
	return line
}

// shq single-quotes a string for a POSIX shell.
func shq(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:@=+,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
