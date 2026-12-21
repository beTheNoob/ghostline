package explain

// entry is what Ghostline knows about a well-known program.
type entry struct {
	What     string   // one or two plain sentences
	Category string   // see Categories
	Dirs     []string // where the real program lives; empty means anywhere
}

// Categories, in the words the dashboard shows.
var Categories = map[string]string{
	"system":     "Core system",
	"remote":     "Remote access",
	"web":        "Web server",
	"database":   "Database or cache",
	"container":  "Containers",
	"scheduler":  "Scheduled jobs",
	"logging":    "Logging and auditing",
	"network":    "Networking",
	"packages":   "Updates and packages",
	"runtime":    "Language runtime",
	"monitoring": "Monitoring",
	"mail":       "Mail",
	"security":   "Security",
	"shell":      "Shell or terminal",
	"devtool":    "Developer tool",
	"kernel":     "Kernel",
	"queue":      "Message queue",
	"unknown":    "Unknown program",
}

var sysDirs = []string{"/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/usr/lib/", "/lib/", "/usr/libexec/", "/usr/local/bin/", "/usr/local/sbin/", "/snap/", "/opt/"}

// known maps a program name (process name or file name) to what it is.
var known = map[string]entry{
	// core system
	"systemd":                 {"The first program Linux starts (PID 1). It starts, stops and restarts every other service.", "system", sysDirs},
	"init":                    {"The first program Linux starts. It starts every other service.", "system", sysDirs},
	"systemd-journald":        {"Collects logs from the kernel and every service. `journalctl` reads them.", "logging", sysDirs},
	"systemd-logind":          {"Tracks who is logged in and their sessions.", "system", sysDirs},
	"systemd-udevd":           {"Sets up hardware (disks, network cards, USB) as the kernel finds it.", "system", sysDirs},
	"systemd-resolved":        {"Answers DNS lookups for programs on this machine. It listens on 127.0.0.53, port 53.", "network", sysDirs},
	"systemd-networkd":        {"Configures network interfaces and IP addresses.", "network", sysDirs},
	"systemd-timesyncd":       {"Keeps the clock in sync with internet time servers (NTP).", "network", sysDirs},
	"systemd-oomd":            {"Kills programs when the machine runs out of memory, before it freezes.", "system", sysDirs},
	"systemd-userdbd":         {"Answers questions about users and groups for other programs.", "system", sysDirs},
	"systemd-machined":        {"Keeps track of virtual machines and containers started by systemd.", "container", sysDirs},
	"dbus-daemon":             {"The message bus that lets system services talk to each other.", "system", sysDirs},
	"dbus-broker":             {"The message bus that lets system services talk to each other.", "system", sysDirs},
	"polkitd":                 {"Decides whether a user may do an admin action (like rebooting) without sudo.", "security", sysDirs},
	"udisksd":                 {"Manages disks and mounting for desktop tools.", "system", sysDirs},
	"agetty":                  {"Shows the login prompt on the physical console or serial port.", "system", sysDirs},
	"login":                   {"Handles a login on the console.", "system", sysDirs},
	"irqbalance":              {"Spreads hardware interrupts across CPU cores for better performance.", "system", sysDirs},
	"acpid":                   {"Reacts to power button and lid events.", "system", sysDirs},
	"thermald":                {"Prevents the CPU from overheating.", "system", sysDirs},
	"multipathd":              {"Manages storage that is reachable over more than one path (SAN disks). Ubuntu runs it by default.", "system", sysDirs},
	"lvmetad":                 {"Caches information about LVM disk volumes.", "system", sysDirs},
	"iscsid":                  {"Connects to network storage over iSCSI.", "system", sysDirs},
	"haveged":                 {"Feeds the kernel's random number generator.", "system", sysDirs},
	"rngd":                    {"Feeds the kernel's random number generator from hardware.", "system", sysDirs},
	"chronyd":                 {"Keeps the clock in sync with internet time servers (NTP).", "network", sysDirs},
	"ntpd":                    {"Keeps the clock in sync with internet time servers (NTP).", "network", sysDirs},
	"qemu-ga":                 {"QEMU guest agent: lets the virtual machine host shut down or query this VM.", "system", sysDirs},
	"waagent":                 {"Azure's VM agent: handles provisioning, extensions and SSH keys from the Azure portal.", "system", sysDirs},
	"amazon-ssm-agent":        {"AWS Systems Manager agent: lets AWS run commands and sessions on this server.", "remote", sysDirs},
	"google_guest_agent":      {"Google Cloud's VM agent: manages SSH keys and accounts from the cloud console.", "system", sysDirs},
	"google_osconfig_agent":   {"Google Cloud's OS config agent: patching and inventory.", "packages", sysDirs},
	"cloud-init":              {"Configures a cloud server the first time it boots (users, SSH keys, packages).", "system", sysDirs},
	"open-vm-tools":           {"VMware guest tools.", "system", sysDirs},
	"vmtoolsd":                {"VMware guest tools: clock sync, clean shutdown and file sharing with the host.", "system", sysDirs},
	"ModemManager":            {"Manages mobile broadband modems. Safe to disable on servers.", "network", sysDirs},
	"NetworkManager":          {"Configures network connections.", "network", sysDirs},
	"wpa_supplicant":          {"Handles Wi-Fi authentication.", "network", sysDirs},
	"dhclient":                {"Gets an IP address from the network's DHCP server.", "network", sysDirs},
	"networkd-dispatcher":     {"Runs scripts when the network goes up or down.", "network", sysDirs},
	"avahi-daemon":            {"Announces this machine on the local network (name.local). Usually not needed on servers.", "network", sysDirs},
	"cupsd":                   {"The print server.", "system", sysDirs},
	"snapd":                   {"Installs and updates Snap packages.", "packages", sysDirs},
	"packagekitd":             {"Installs updates for desktop and admin tools.", "packages", sysDirs},
	"unattended-upgrade":      {"Installs security updates automatically.", "packages", sysDirs},
	"unattended-upgrades":     {"Installs security updates automatically.", "packages", sysDirs},
	"apt":                     {"The Debian/Ubuntu package manager, installing or updating software.", "packages", sysDirs},
	"apt-get":                 {"The Debian/Ubuntu package manager, installing or updating software.", "packages", sysDirs},
	"dpkg":                    {"Installs .deb packages; apt runs it.", "packages", sysDirs},
	"dnf":                     {"The Fedora/RHEL package manager.", "packages", sysDirs},
	"yum":                     {"The older RHEL/CentOS package manager.", "packages", sysDirs},
	"fwupd":                   {"Updates device firmware.", "packages", sysDirs},
	"upowerd":                 {"Reports battery and power state.", "system", sysDirs},
	"accounts-daemon":         {"Manages user account information for desktop tools.", "system", sysDirs},
	"gdm":                     {"The graphical login screen.", "system", sysDirs},
	"containerd-shim":         {"Keeps one container running and reports its exit to containerd.", "container", sysDirs},
	"containerd-shim-runc-v2": {"Keeps one container running and reports its exit to containerd.", "container", sysDirs},

	// remote access and security
	"sshd":            {"The SSH server. Every remote login to this server goes through it. It listens on port 22 by default.", "remote", sysDirs},
	"sshd-session":    {"One SSH login session (newer OpenSSH splits sshd per session).", "remote", sysDirs},
	"dropbear":        {"A small SSH server, common on routers and minimal images.", "remote", sysDirs},
	"tailscaled":      {"Tailscale VPN: connects this server to your private Tailscale network.", "remote", sysDirs},
	"wireguard":       {"WireGuard VPN.", "remote", sysDirs},
	"openvpn":         {"OpenVPN: a VPN client or server.", "remote", sysDirs},
	"teleport":        {"Teleport: an access proxy for SSH and Kubernetes.", "remote", sysDirs},
	"fail2ban-server": {"Watches logs for repeated failed logins and blocks those IPs.", "security", sysDirs},
	"auditd":          {"The Linux audit daemon: records security events (logins, file access) for later review.", "logging", sysDirs},
	"apparmor":        {"AppArmor: limits what each program may access.", "security", sysDirs},
	"clamd":           {"ClamAV antivirus scanner.", "security", sysDirs},
	"falco":           {"Falco: runtime security monitoring.", "security", sysDirs},
	"osqueryd":        {"osquery: lets you query the system like a database, used for security monitoring.", "security", sysDirs},
	"wazuh-agentd":    {"Wazuh security monitoring agent.", "security", sysDirs},
	"ghostline":       {"Ghostline itself: watches this server and traces every change to who made it.", "monitoring", sysDirs},
	"sudo":            {"Runs one command as another user (usually root) after checking permissions.", "security", sysDirs},
	"su":              {"Switches to another user account.", "security", sysDirs},

	// scheduling and logging
	"cron":      {"Runs scheduled jobs from crontab files at set times.", "scheduler", sysDirs},
	"crond":     {"Runs scheduled jobs from crontab files at set times.", "scheduler", sysDirs},
	"atd":       {"Runs one-off jobs scheduled with the `at` command.", "scheduler", sysDirs},
	"anacron":   {"Runs daily, weekly and monthly jobs even if the machine was off at the scheduled time.", "scheduler", sysDirs},
	"rsyslogd":  {"Writes system logs to files in /var/log (syslog, auth.log).", "logging", sysDirs},
	"syslog-ng": {"Writes and forwards system logs.", "logging", sysDirs},
	"logrotate": {"Compresses and deletes old log files so the disk does not fill up.", "logging", sysDirs},

	// web
	"nginx":       {"Nginx web server and reverse proxy. Usually serves websites on ports 80 and 443 and forwards requests to apps.", "web", sysDirs},
	"apache2":     {"Apache web server. Usually serves websites on ports 80 and 443.", "web", sysDirs},
	"httpd":       {"Apache web server (Red Hat name). Usually serves websites on ports 80 and 443.", "web", sysDirs},
	"caddy":       {"Caddy web server with automatic HTTPS.", "web", sysDirs},
	"traefik":     {"Traefik reverse proxy, often in front of containers.", "web", sysDirs},
	"haproxy":     {"HAProxy load balancer.", "web", sysDirs},
	"envoy":       {"Envoy proxy, often part of a service mesh.", "web", sysDirs},
	"lighttpd":    {"Lighttpd, a small web server.", "web", sysDirs},
	"php-fpm":     {"Runs PHP code for the web server.", "web", sysDirs},
	"gunicorn":    {"Runs a Python web app (Django, Flask) behind a web server.", "web", nil},
	"uwsgi":       {"Runs a Python web app behind a web server.", "web", nil},
	"uvicorn":     {"Runs a Python web app (FastAPI) behind a web server.", "web", nil},
	"puma":        {"Runs a Ruby on Rails web app.", "web", nil},
	"varnishd":    {"Varnish HTTP cache in front of a web server.", "web", sysDirs},
	"squid":       {"Squid proxy server.", "web", sysDirs},
	"certbot":     {"Gets and renews free HTTPS certificates from Let's Encrypt.", "web", sysDirs},
	"tomcat":      {"Apache Tomcat, runs Java web apps.", "web", nil},
	"http.server": {"Python's built-in test web server (`python3 -m http.server`). It serves every file in the folder it was started from, with no login. Not meant for production.", "web", nil},

	// databases and queues
	"mysqld":            {"MySQL database server (port 3306).", "database", sysDirs},
	"mariadbd":          {"MariaDB database server (port 3306).", "database", sysDirs},
	"postgres":          {"PostgreSQL database server (port 5432). It runs one process per connection.", "database", sysDirs},
	"redis-server":      {"Redis in-memory database and cache (port 6379).", "database", sysDirs},
	"memcached":         {"Memcached in-memory cache (port 11211).", "database", sysDirs},
	"mongod":            {"MongoDB database server (port 27017).", "database", sysDirs},
	"etcd":              {"etcd key-value store, used by Kubernetes.", "database", sysDirs},
	"elasticsearch":     {"Elasticsearch search engine (port 9200).", "database", nil},
	"clickhouse-server": {"ClickHouse analytics database.", "database", sysDirs},
	"influxd":           {"InfluxDB time-series database.", "database", sysDirs},
	"rabbitmq-server":   {"RabbitMQ message queue.", "queue", nil},
	"beam.smp":          {"The Erlang runtime, usually running RabbitMQ.", "queue", nil},
	"kafka":             {"Apache Kafka event streaming.", "queue", nil},
	"nats-server":       {"NATS messaging server.", "queue", nil},
	"mosquitto":         {"Mosquitto MQTT broker for IoT messages.", "queue", sysDirs},

	// containers
	"dockerd":      {"The Docker engine. It runs and manages containers.", "container", sysDirs},
	"containerd":   {"Runs containers for Docker and Kubernetes.", "container", sysDirs},
	"docker-proxy": {"Forwards a port on this server into a Docker container (a `-p` mapping).", "container", sysDirs},
	"runc":         {"Starts a container process.", "container", sysDirs},
	"kubelet":      {"The Kubernetes node agent. It starts and watches the pods scheduled on this server.", "container", sysDirs},
	"kube-proxy":   {"Routes Kubernetes service traffic on this node.", "container", nil},
	"k3s":          {"K3s, a small Kubernetes distribution.", "container", sysDirs},
	"podman":       {"Podman: runs containers without a central daemon.", "container", sysDirs},
	"conmon":       {"Watches one Podman/CRI-O container.", "container", sysDirs},
	"crio":         {"CRI-O, a container runtime for Kubernetes.", "container", sysDirs},
	"pause":        {"A placeholder process that holds a Kubernetes pod's network.", "container", nil},

	// monitoring
	"node_exporter":  {"Prometheus Node Exporter: publishes CPU, memory and disk metrics (port 9100).", "monitoring", nil},
	"prometheus":     {"Prometheus metrics server (port 9090).", "monitoring", nil},
	"grafana":        {"Grafana dashboards (port 3000).", "monitoring", nil},
	"grafana-server": {"Grafana dashboards (port 3000).", "monitoring", nil},
	"telegraf":       {"Telegraf metrics agent.", "monitoring", nil},
	"datadog-agent":  {"Datadog monitoring agent.", "monitoring", nil},
	"agent":          {"A monitoring or management agent (the name is generic; check the program path).", "monitoring", nil},
	"zabbix_agentd":  {"Zabbix monitoring agent.", "monitoring", nil},
	"netdata":        {"Netdata real-time monitoring (port 19999).", "monitoring", nil},
	"fluent-bit":     {"Fluent Bit: ships logs to a central place.", "logging", nil},
	"filebeat":       {"Filebeat: ships logs to Elasticsearch.", "logging", nil},
	"vector":         {"Vector: collects and ships logs and metrics.", "logging", nil},
	"promtail":       {"Promtail: ships logs to Grafana Loki.", "logging", nil},
	"snmpd":          {"SNMP agent for network monitoring tools.", "monitoring", sysDirs},

	// mail
	"master":   {"Postfix mail server (the main process).", "mail", sysDirs},
	"postfix":  {"Postfix mail server.", "mail", sysDirs},
	"exim4":    {"Exim mail server.", "mail", sysDirs},
	"dovecot":  {"Dovecot: lets mail apps read mailboxes (IMAP/POP3).", "mail", sysDirs},
	"sendmail": {"Sendmail mail server.", "mail", sysDirs},

	// runtimes and tools (what they run depends on their arguments)
	"python":      {"The Python interpreter. What it does depends on the script it runs.", "runtime", nil},
	"python3":     {"The Python interpreter. What it does depends on the script it runs.", "runtime", nil},
	"node":        {"Node.js, runs a JavaScript program. What it does depends on the script.", "runtime", nil},
	"java":        {"The Java runtime. What it does depends on the .jar or class it runs.", "runtime", nil},
	"ruby":        {"The Ruby interpreter.", "runtime", nil},
	"php":         {"The PHP interpreter.", "runtime", nil},
	"perl":        {"The Perl interpreter.", "runtime", nil},
	"deno":        {"Deno, a JavaScript and TypeScript runtime.", "runtime", nil},
	"bun":         {"Bun, a JavaScript runtime.", "runtime", nil},
	"dotnet":      {"The .NET runtime.", "runtime", nil},
	"bash":        {"A command shell. Someone (or a script) is running commands in it.", "shell", nil},
	"sh":          {"A command shell, often running a script.", "shell", nil},
	"dash":        {"A small command shell, usually running a system script.", "shell", nil},
	"zsh":         {"A command shell.", "shell", nil},
	"fish":        {"A command shell.", "shell", nil},
	"tmux":        {"Terminal multiplexer: keeps shell sessions running after you disconnect.", "shell", nil},
	"screen":      {"Terminal multiplexer: keeps shell sessions running after you disconnect.", "shell", nil},
	"sleep":       {"Waits for a number of seconds. Usually part of a script loop.", "shell", nil},
	"socat":       {"Relays data between two network sockets or files. Admins use it for port forwarding; attackers use it for backdoors.", "network", nil},
	"nc":          {"Netcat: reads and writes raw network connections. Useful for testing, also a common backdoor tool.", "network", nil},
	"ncat":        {"Ncat (from nmap): reads and writes raw network connections.", "network", nil},
	"curl":        {"Downloads or uploads data over HTTP.", "network", nil},
	"wget":        {"Downloads files over HTTP.", "network", nil},
	"rsync":       {"Copies files, often for backups, sometimes over SSH.", "network", nil},
	"code-server": {"VS Code running in the browser.", "devtool", nil},
	"git":         {"Git version control.", "devtool", nil},
	"vim":         {"A text editor.", "devtool", nil},
	"nano":        {"A text editor.", "devtool", nil},
}

// interpreters run a script; the script, not the interpreter, says what it does.
var interpreters = map[string]bool{"python": true, "python3": true, "node": true, "java": true, "ruby": true, "php": true, "perl": true, "deno": true, "bun": true, "dotnet": true}

// kernelThreads are names the Linux kernel uses for its own internal threads.
// They have no program file, and `ps` shows them in [brackets].
var kernelThreads = []string{
	"kworker", "kthreadd", "ksoftirqd", "migration", "rcu_", "kswapd", "khugepaged", "kcompactd", "jbd2",
	"kdevtmpfs", "kauditd", "khungtaskd", "oom_reaper", "writeback", "kblockd", "kintegrityd", "kthrotld",
	"watchdog", "cpuhp", "idle_inject", "ksmd", "netns", "kstrp", "ipv6_addrconf", "edac-poller",
	"scsi_eh", "scsi_tmf", "ata_sff", "md", "xfsaild", "ext4-rsv-conver", "irq/", "card0-crtc",
	"kpsmoused", "devfreq_wq", "mm_percpu_wq", "inet_frag_wq", "zswap", "kverityd", "blkcg_punt_bio",
	"tpm_dev_wq", "charger_manager", "kaluad", "kmpath", "acpi_thermal_pm", "ttm_swap", "nvme",
	"ecryptfs", "hwrng", "kipmi", "kmemleak", "khubd", "pool_workqueue",
}

// trustedDirs are where installed programs live.
var trustedDirs = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/snap/", "/opt/", "/nix/store/"}

// dropDirs are world-writable places malware likes to run from.
var dropDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/var/run/shm/", "/run/user/"}
