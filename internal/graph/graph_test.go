package graph

import (
	"testing"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
)

const ctrWeb = "aaaa000000000000000000000000000000000000000000000000000000000001"
const ctrAPI = "aaaa000000000000000000000000000000000000000000000000000000000002"

// fixture: nginx (systemd) -> shop api container -> external 93.184.216.34:443,
// plus a compose stack, a docker-proxy published port and a local postgres.
func fixture() *model.Raw {
	now := time.Now()
	old := now.Add(-time.Hour)
	return &model.Raw{
		Time:     now,
		LocalIPs: []string{"127.0.0.1", "10.0.0.10"},
		Containers: []model.Container{
			{ID: ctrWeb, Name: "shop-web-1", Image: "nginx:1", Stack: "shop", IPs: []string{"172.18.0.2"}},
			{ID: ctrAPI, Name: "shop-api-1", Image: "api:2", Stack: "shop", IPs: []string{"172.18.0.3"}},
		},
		Processes: []model.Process{
			{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd", NetNS: 1, Start: old},
			{PID: 100, PPID: 1, Comm: "nginx", Exe: "/usr/sbin/nginx", Unit: "nginx.service", NetNS: 1, Start: old},
			{PID: 101, PPID: 100, Comm: "nginx", Exe: "/usr/sbin/nginx", Unit: "nginx.service", NetNS: 1, Start: old},
			{PID: 200, PPID: 1, Comm: "postgres", Exe: "/usr/lib/postgresql/16/bin/postgres", Unit: "postgresql@16-main.service", NetNS: 1, Start: old},
			{PID: 300, PPID: 1, Comm: "docker-proxy", Exe: "/usr/bin/docker-proxy", Unit: "docker.service", NetNS: 1, Start: old,
				Cmdline: "/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 8080 -container-ip 172.18.0.2 -container-port 80"},
			{PID: 400, PPID: 1, Comm: "nginx", Exe: "/usr/sbin/nginx", Container: ctrWeb, NetNS: 2, Start: old},
			{PID: 500, PPID: 1, Comm: "node", Exe: "/usr/local/bin/node", Cmdline: "node server.js", Container: ctrAPI, NetNS: 3, Start: old},
			{PID: 600, PPID: 1, Comm: "bash", Exe: "/bin/bash", TTY: 34816, NetNS: 1, Start: old},
			{PID: 601, PPID: 600, Comm: "python3", Exe: "/usr/bin/python3.12", Cmdline: "python3 -m http.server 8088", TTY: 34816, NetNS: 1, Start: now},
			{PID: 700, PPID: 1, Comm: "vim", Exe: "/usr/bin/vim", TTY: 34817, NetNS: 1, Start: old}, // interactive, no network: hidden
			{PID: 800, PPID: 1, Comm: "miner", Exe: "/tmp/.x/miner", NetNS: 1, Start: old},          // daemon, no network: shown
		},
		Sockets: []model.Socket{
			{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 443, State: "LISTEN", PID: 100, NetNS: 1},
			{Proto: "tcp6", LocalIP: "::1", LocalPort: 443, State: "LISTEN", PID: 101, NetNS: 1},
			{Proto: "tcp", LocalIP: "127.0.0.1", LocalPort: 5432, State: "LISTEN", PID: 200, NetNS: 1},
			{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 8080, State: "LISTEN", PID: 300, NetNS: 1},
			{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 80, State: "LISTEN", PID: 400, NetNS: 2},
			{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 3000, State: "LISTEN", PID: 500, NetNS: 3},
			{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 8088, State: "LISTEN", PID: 601, NetNS: 1},
			{Proto: "udp", LocalIP: "0.0.0.0", LocalPort: 45000, State: "LISTEN", PID: 100, NetNS: 1}, // ephemeral udp: ignored
			// inbound client to nginx
			{Proto: "tcp", LocalIP: "10.0.0.10", LocalPort: 443, RemoteIP: "203.0.113.9", RemotePort: 51000, State: "ESTABLISHED", PID: 101, NetNS: 1},
			// nginx -> postgres over loopback (both ends visible)
			{Proto: "tcp", LocalIP: "127.0.0.1", LocalPort: 40000, RemoteIP: "127.0.0.1", RemotePort: 5432, State: "ESTABLISHED", PID: 101, NetNS: 1},
			{Proto: "tcp", LocalIP: "127.0.0.1", LocalPort: 5432, RemoteIP: "127.0.0.1", RemotePort: 40000, State: "ESTABLISHED", PID: 200, NetNS: 1},
			// web container -> api container
			{Proto: "tcp", LocalIP: "172.18.0.2", LocalPort: 41000, RemoteIP: "172.18.0.3", RemotePort: 3000, State: "ESTABLISHED", PID: 400, NetNS: 2},
			// api container -> internet
			{Proto: "tcp", LocalIP: "172.18.0.3", LocalPort: 42000, RemoteIP: "93.184.216.34", RemotePort: 443, State: "ESTABLISHED", PID: 500, NetNS: 3},
			{Proto: "tcp", LocalIP: "172.18.0.3", LocalPort: 42001, RemoteIP: "93.184.216.34", RemotePort: 443, State: "ESTABLISHED", PID: 500, NetNS: 3},
		},
	}
}

func TestBuild(t *testing.T) {
	res := Build(fixture(), Options{MinAge: 10 * time.Second})
	ents := res.Entities
	mustHave := []string{
		"app:nginx", "app:postgresql@16-main", "app:docker/shop-web-1", "app:docker/shop-api-1", "app:python:http.server", "app:miner",
		"listen:nginx:tcp:443", "listen:postgresql@16-main:tcp:5432", "listen:docker/shop-web-1:tcp:80",
		"listen:python:http.server:tcp:8088",
		"edge:nginx->postgresql@16-main:5432", "edge:docker/shop-web-1->docker/shop-api-1:3000",
		"out:docker/shop-api-1->93.184.216.34:443",
	}
	for _, k := range mustHave {
		if _, ok := ents[k]; !ok {
			t.Errorf("missing entity %s", k)
		}
	}
	for _, k := range []string{"app:vim", "listen:nginx:udp:45000", "app:docker-proxy", "listen:docker:tcp:8080"} {
		if _, ok := ents[k]; ok {
			t.Errorf("unexpected entity %s", k)
		}
	}
	// v4 0.0.0.0 and v6 ::1 on the same port merge into one listener on all interfaces.
	if s := ents["listen:nginx:tcp:443"].Attrs["scope"]; s != "all" {
		t.Errorf("nginx 443 scope = %q, want all", s)
	}
	if s := ents["listen:postgresql@16-main:tcp:5432"].Attrs["scope"]; s != "local" {
		t.Errorf("postgres scope = %q", s)
	}
	// The docker-proxy host port is credited to the container it publishes.
	var web *Node
	for _, n := range res.Map.Nodes {
		if n.ID == "app:docker/shop-web-1" {
			web = n
		}
	}
	if web == nil || web.Group != "shop" || len(web.Ports) != 1 || web.Ports[0].Public != 8080 {
		t.Fatalf("shop-web-1 node: %+v", web)
	}
	// Two sockets to the same destination are one edge with a count.
	for _, e := range res.Map.Edges {
		if e.Key == "out:docker/shop-api-1->93.184.216.34:443" && e.Count != 2 {
			t.Errorf("outbound count = %d", e.Count)
		}
	}
	if _, ok := findEdge(res.Map, "in:nginx:443"); !ok {
		t.Errorf("inbound clients edge missing")
	}
	if len(res.Map.Groups) != 1 || res.Map.Groups[0] != "shop" {
		t.Errorf("groups = %v", res.Map.Groups)
	}
}

func findEdge(m *Map, key string) (*Edge, bool) {
	for _, e := range m.Edges {
		if e.Key == key {
			return e, true
		}
	}
	return nil, false
}

func TestAppName(t *testing.T) {
	cases := map[string]model.Process{
		"python:http.server": {Exe: "/usr/bin/python3.12", Cmdline: "python3 -m http.server 8000"},
		"node:server.js":     {Exe: "/usr/local/bin/node", Cmdline: "node --max-old-space-size=512 /app/server.js"},
		"java:app.jar":       {Exe: "/usr/bin/java", Cmdline: "java -Xmx1g -jar /opt/app.jar"},
		"python":             {Exe: "/usr/bin/python3", Cmdline: "python3 -c print(1)"},
		"nginx":              {Exe: "/usr/sbin/nginx", Cmdline: "nginx: worker process"},
		"kworker":            {Comm: "kworker"},
	}
	for want, p := range cases {
		if got := AppName(p); got != want {
			t.Errorf("AppName(%s) = %q, want %q", p.Cmdline, got, want)
		}
	}
}
