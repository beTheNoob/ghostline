#!/bin/bash
# Real install with systemd as PID 1, then uninstall --purge.
set -u
G=/opt/gl/ghostline   # the build under test, mounted read-only
ok() { echo "PASS  $*"; }; bad() { echo "FAIL  $*"; }
sleep 3
# A real sshd and a real key, so one login below is a genuine SSH session.
mkdir -p /root/.ssh /run/sshd && chmod 700 /root/.ssh
ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_check
cat /root/.ssh/id_check.pub >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys
systemctl start ssh 2>/dev/null || systemctl start sshd
$G install --learn 5s >/tmp/install.log 2>&1 && ok "install exit 0" || { bad "install"; cat /tmp/install.log; }
[ "$(systemctl is-active ghostline)" = active ] && ok "service active" || bad "service $(systemctl is-active ghostline)"
[ "$(systemctl is-enabled ghostline)" = enabled ] && ok "service enabled at boot" || bad "not enabled"
for i in $(seq 20); do (echo > /dev/tcp/127.0.0.1/7717) 2>/dev/null && break; sleep 1; done
(echo > /dev/tcp/127.0.0.1/7717) 2>/dev/null && ok "dashboard listening on 127.0.0.1:7717" || bad "dashboard port"
sleep 8
ghostline status | grep -q running && ok "status says running" || bad "status"
ghostline doctor > /tmp/doctor.txt 2>&1; grep -q 'systemd' /tmp/doctor.txt && ok "doctor sees systemd" || bad "doctor"
# A login shell loads the hook, and its command is captured.
# Interactive login shells, as over SSH (the hook captures interactive shells only).
printf 'echo installcheck-marker >/dev/null\nexit\n' | SSH_CONNECTION="10.9.9.9 5000 10.0.0.1 22" script -qfc "bash -il" /dev/null >/dev/null 2>&1
printf 'echo zshcheck-marker >/dev/null\nexit\n' | script -qfc "zsh -il" /dev/null >/dev/null 2>&1
printf 'echo su-marker >/dev/null\nexit\n' | script -qfc "su - root" /dev/null >/dev/null 2>&1
sleep 4
ghostline commands --all | grep -q installcheck-marker && ok "bash login shell command captured" || bad "bash capture"
ghostline commands --all | grep -q zshcheck-marker && ok "zsh login shell command captured" || bad "zsh capture"
ghostline commands --all | grep -q su-marker && ok "su - root shell command captured" || bad "su capture"
ghostline commands --all | grep installcheck | grep -q 'ssh:10.9.9.9' && ok "SSH source recorded" || bad "SSH source"
# Real SSH login (sshd, key auth, a pty): a listener and a cron file.
ssh -tt -i /root/.ssh/id_check -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 >/tmp/ssh.log 2>&1 <<'S'
nohup python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1 &
sleep 4
echo '*/7 * * * * root /bin/true' > /etc/cron.d/sshcheck
sleep 4
exit
S
sleep 6
ghostline commands --all | grep 'http.server 8099' | grep -q 'ssh:127.0.0.1' && ok "real SSH login: command captured with its SSH source" || { bad "real SSH capture"; tail -5 /tmp/ssh.log; ghostline commands --all | tail -5; }
ghostline alerts --json | python3 -c '
import json, sys
a = [x for x in json.load(sys.stdin) if "8099" in x["title"]]
ok = a and all(x["attribution"].get("ssh_from") == "127.0.0.1" and "http.server 8099" in x["attribution"].get("command", "") for x in a)
sys.exit(0 if ok else 1)' && ok "real SSH login: new port traced to the SSH session and command" || { bad "real SSH port attribution"; ghostline alerts | grep -A1 8099; }
ghostline alerts --json | python3 -c '
import json, sys
a = [x for x in json.load(sys.stdin) if "sshcheck" in json.dumps(x) or "/bin/true" in x["title"]]
ok = a and all(x["attribution"].get("ssh_from") == "127.0.0.1" for x in a)
sys.exit(0 if ok else 1)' && ok "real SSH login: new cron file traced to the SSH session" || { bad "real SSH cron attribution"; ghostline alerts | grep -A1 -i cron; }
systemctl restart ghostline; sleep 6
ghostline alerts --all | grep -qi 'stop\|down\|gap\|restart' && ok "stop/gap reported after restart" || bad "no stop/gap alert"
systemctl kill -s KILL ghostline; sleep 8
[ "$(systemctl is-active ghostline)" = active ] && ok "systemd restarted the killed agent" || bad "not restarted after kill: $(systemctl is-active ghostline)"
$G uninstall --purge >/tmp/uninstall.log 2>&1 && ok "uninstall --purge exit 0" || { bad "uninstall"; cat /tmp/uninstall.log; }
[ ! -e /etc/systemd/system/ghostline.service ] && ok "unit removed" || bad "unit left"
[ ! -e /usr/local/bin/ghostline ] && ok "binary removed" || bad "binary left"
[ ! -e /etc/ghostline ] && [ ! -e /var/lib/ghostline ] && ok "config and data removed" || bad "data left: $(ls -d /etc/ghostline /var/lib/ghostline 2>/dev/null)"
grep -rl ghostline /etc/bash.bashrc /etc/zsh/zshrc /etc/profile.d 2>/dev/null && bad "hook left in rc files" || ok "hooks removed from rc files"
systemctl is-active ghostline >/dev/null 2>&1 && bad "service still running" || ok "service gone"
echo "--- doctor output"; cat /tmp/doctor.txt
