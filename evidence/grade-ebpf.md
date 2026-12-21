| change | expected | Ghostline | result |
|---|---|---|---|
| listener-8088: web server opens tcp/8088 | root over SSH from 10.0.0.5 via `python3 -m http.server 8088` | 1 alert(s), highest warning, attribution correct | pass |
| web-server-app: the same web server, as a new app | root over SSH from 10.0.0.5 via `python3 -m http.server 8088` | 1 alert(s), highest warning, attribution correct | pass |
| cron-curl-bash: root crontab gets a curl \| bash line | root over SSH from 10.0.0.5 via `crontabs/root` | 2 alert(s), highest critical, attribution correct | pass |
| ssh-key: SSH key appended to root's authorized_keys | root over SSH from 10.0.0.5 via `authorized_keys` | 1 alert(s), highest critical, attribution correct | pass |
| sshd-config: sshd_config port changed with sed | root over SSH from 10.0.0.5 via `sed -i 's/^#Port 22/Port 2222/'` | diff: root over SSH from 10.0.0.5 via `sed -i 's/^#Port 22/Port 2222/' /etc/ssh/sshd_config` at 06:21:22 | pass |
| sync-agent: downloaded tool started from /opt/acme | root over SSH from 10.0.0.5 via `/opt/acme/sync-agent 600` | 1 alert(s), highest warning, attribution correct | pass |
| planted-cron: background job with no terminal writes /etc/cron.d/sysupdate | no human session | 1 alert(s), highest critical, attribution correct | pass |
| planted-cron-file: the same planted file, as a file change | no human session | diff: no human session: started outside any login | pass |
| hidden-binary: /tmp/.cache/kworker runs, named like a kernel thread | no human session | 3 alert(s), highest critical, attribution correct | pass |

Alerts not tied to a ground-truth change (reviewed by hand, not counted as failures):
  #6 warning "New app: python" (root over SSH from 10.0.0.5 via `mkdir -p /opt/acme && python3 -c "import urllib.request as u; u.urlretrieve('http://127.0.0.1:8088/sync-agent', '/opt/a…` at 06:21:22)
  #7 info "New internal connection: python talks to python:http.server on :8088" (root over SSH from 10.0.0.5 via `mkdir -p /opt/acme && python3 -c "import urllib.request as u; u.urlretrieve('http://127.0.0.1:8088/sync-agent', '/opt/a…` at 06:21:22)

Baseline (same run, only what the server records on its own):
  alerts raised: 0
  human changes whose command is in root's shell history: 6 of 6 (no link to the change, no SSH source)
  changes traced to who and from where: 0 of 9
  file owners: root x6
  /var/log/auth.log present: false, /var/log/wtmp present: true
  secret values in plain text in shell history: 2

GRADE ghostline: 9/9 changes correct, 0 unsafe attributions, 0 secret leaks, 2 alerts not in ground truth
GRADE baseline:  0/9 changes traced, 0 alerts, 2 secret values in history
