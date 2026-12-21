#!/bin/bash
# Real install with OpenRC on Alpine, then uninstall --purge.
set -u
G=/opt/gl/ghostline   # the build under test, mounted read-only
ok() { echo "PASS  $*"; }; bad() { echo "FAIL  $*"; }
running() { rc-service ghostline status 2>&1 | grep -q started; }
sleep 3
$G install --learn 5s >/tmp/install.log 2>&1 && ok "install exit 0" || { bad "install"; cat /tmp/install.log; }
grep -q 'OpenRC service ghostline added and started' /tmp/install.log && ok "installer chose OpenRC" || bad "installer output: $(cat /tmp/install.log)"
running && ok "service started" || bad "service: $(rc-service ghostline status 2>&1)"
rc-update show default 2>/dev/null | grep -q ghostline && ok "service enabled at boot (default runlevel)" || bad "not in default runlevel"
for i in $(seq 20); do (echo > /dev/tcp/127.0.0.1/7717) 2>/dev/null && break; sleep 1; done
(echo > /dev/tcp/127.0.0.1/7717) 2>/dev/null && ok "dashboard listening on 127.0.0.1:7717" || bad "dashboard port"
sleep 8
ghostline status | grep -q running && ok "status says running" || bad "status: $(ghostline status 2>&1 | tail -2)"
ghostline doctor > /tmp/doctor.txt 2>&1; grep -q 'OpenRC' /tmp/doctor.txt && ok "doctor sees OpenRC" || bad "doctor"
printf 'echo installcheck-marker >/dev/null\nexit\n' | SSH_CONNECTION="10.9.9.9 5000 10.0.0.1 22" script -qfc "bash -il" /dev/null >/dev/null 2>&1
printf 'echo zshcheck-marker >/dev/null\nexit\n' | script -qfc "zsh -il" /dev/null >/dev/null 2>&1
sleep 4
ghostline commands --all | grep -q installcheck-marker && ok "bash login shell command captured" || bad "bash capture"
ghostline commands --all | grep -q zshcheck-marker && ok "zsh login shell command captured" || bad "zsh capture"
ghostline commands --all | grep installcheck | grep -q 'ssh:10.9.9.9' && ok "SSH source recorded" || bad "SSH source"
rc-service ghostline restart >/dev/null 2>&1; sleep 6
ghostline alerts --all | grep -qi 'stop\|down\|gap' && ok "stop/gap reported after restart" || bad "no stop/gap alert"
pid=$(for p in /proc/[0-9]*; do c=$(tr '\0' ' ' < $p/cmdline 2>/dev/null); case "$c" in "/usr/local/bin/ghostline agent"*) echo ${p#/proc/};; esac; done | head -1)
kill -KILL "$pid"; sleep 8
newpid=$(for p in /proc/[0-9]*; do c=$(tr '\0' ' ' < $p/cmdline 2>/dev/null); case "$c" in "/usr/local/bin/ghostline agent"*) echo ${p#/proc/};; esac; done | head -1)
[ -n "$newpid" ] && [ "$newpid" != "$pid" ] && ok "supervise-daemon restarted the killed agent" || bad "not restarted after kill"
$G uninstall --purge >/tmp/uninstall.log 2>&1 && ok "uninstall --purge exit 0" || { bad "uninstall"; cat /tmp/uninstall.log; }
[ ! -e /etc/init.d/ghostline ] && ok "init script removed" || bad "init script left"
[ ! -e /usr/local/bin/ghostline ] && ok "binary removed" || bad "binary left"
[ ! -e /etc/ghostline ] && [ ! -e /var/lib/ghostline ] && ok "config and data removed" || bad "data left"
grep -rl ghostline /etc/bash/bashrc /etc/bash.bashrc /etc/zsh/zshrc /etc/profile.d 2>/dev/null && bad "hook left" || ok "hooks removed from rc files"
sleep 2; left=$(for p in /proc/[0-9]*; do tr '\0' ' ' < $p/cmdline 2>/dev/null; echo; done | grep -c '^/usr/local/bin/ghostline agent')
[ "$left" = 0 ] && ok "no agent left running" || bad "$left agent process(es) left"
echo "--- doctor"; cat /tmp/doctor.txt
