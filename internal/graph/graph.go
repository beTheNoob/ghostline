// Package graph turns a raw scan into apps, stacks and connections, and into
// the flat list of entities that the baseline tracks.
package graph

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
)

// Port is one listening port of an app.
type Port struct {
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Scope  string `json:"scope"` // local, all, or a specific IP
	Key    string `json:"key"`
	Status string `json:"status,omitempty"`
	Public int    `json:"public,omitempty"` // host port published by docker
}

// Node is a box on the map.
type Node struct {
	ID     string   `json:"id"`
	Key    string   `json:"key"`
	Kind   string   `json:"kind"` // app, container, external, clients
	Label  string   `json:"label"`
	Group  string   `json:"group,omitempty"`
	Ports  []Port   `json:"ports,omitempty"`
	User   string   `json:"user,omitempty"`
	Unit   string   `json:"unit,omitempty"`
	Image  string   `json:"image,omitempty"`
	Exe    []string `json:"exe,omitempty"`
	PIDs   []int    `json:"pids,omitempty"`
	Status string   `json:"status,omitempty"` // known, ghost, missing, changed, rejected, learning
	Risks  []string `json:"risks,omitempty"`
}

// Edge is a labeled connection between two nodes.
type Edge struct {
	Key    string `json:"key"`
	From   string `json:"from"`
	To     string `json:"to"`
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Count  int    `json:"count"`
	Status string `json:"status,omitempty"`
	Kind   string `json:"kind"` // outbound, edge, inbound
}

// Item is a row in a side list (cron jobs, users, keys, services).
type Item struct {
	Key    string            `json:"key"`
	Kind   string            `json:"kind"`
	Label  string            `json:"label"`
	Attrs  map[string]string `json:"attrs,omitempty"`
	Status string            `json:"status,omitempty"`
}

// Map is what the dashboard draws.
type Map struct {
	Time   time.Time `json:"time"`
	Nodes  []*Node   `json:"nodes"`
	Groups []string  `json:"groups"`
	Edges  []*Edge   `json:"edges"`
	Items  []*Item   `json:"items"`
}

// Options tunes grouping.
type Options struct {
	SelfPID    int           // the agent's own pid, hidden from the map
	MinAge     time.Duration // non-network daemons younger than this are ignored
	IgnoreApps []string
}

// boundary processes end the walk up the process tree: the app is the
// highest ancestor below one of these.
var boundary = map[string]bool{
	"systemd": true, "init": true, "sshd": true, "sshd-session": true, "login": true,
	"bash": true, "zsh": true, "sh": true, "dash": true, "ash": true, "fish": true,
	"su": true, "sudo": true, "tmux: server": true, "screen": true, "SCREEN": true,
	"containerd-shim": true, "containerd-shim-runc-v2": true, "runc": true, "tini": true,
	"docker-init": true, "dumb-init": true, "s6-svscan": true, "runsv": true, "supervisord": true,
	"cron": true, "crond": true, "busybox": true, "openrc-run.sh": true, "openrc": true,
}

// Result is the output of Build.
type Result struct {
	Map      *Map
	Entities map[string]model.Entity
	AppOf    map[int]string // pid -> app key
}

// Build groups a raw scan.
func Build(r *model.Raw, opt Options) *Result {
	b := &builder{raw: r, opt: opt, res: &Result{
		Map:      &Map{Time: r.Time},
		Entities: map[string]model.Entity{},
		AppOf:    map[int]string{},
	}, procs: map[int]*model.Process{}, nodes: map[string]*Node{}, edges: map[string]*Edge{}}
	b.build()
	return b.res
}

type builder struct {
	raw     *model.Raw
	opt     Options
	res     *Result
	procs   map[int]*model.Process
	nodes   map[string]*Node
	edges   map[string]*Edge
	ctrByID map[string]model.Container
	ctrByIP map[string]model.Container
	nsIPs   map[uint64][]string
	pending []pub
}

func (b *builder) build() {
	r := b.raw
	for i := range r.Processes {
		b.procs[r.Processes[i].PID] = &r.Processes[i]
	}
	b.ctrByID = map[string]model.Container{}
	b.ctrByIP = map[string]model.Container{}
	for _, c := range r.Containers {
		b.ctrByID[c.ID] = c
		for _, ip := range c.IPs {
			b.ctrByIP[ip] = c
		}
	}
	b.appsAndSockets()
	b.files()
	b.finish()
}

// appFor returns the app key, label and node kind for a process.
func (b *builder) appFor(p *model.Process) (key, label, kind string) {
	if p.Container != "" {
		if c, ok := b.ctrByID[p.Container]; ok {
			return "app:docker/" + c.Name, c.Name, model.KindContainer
		}
		return "app:docker/" + p.Container[:12], p.Container[:12], model.KindContainer
	}
	if p.Unit != "" && !strings.HasPrefix(p.Unit, "user@") {
		name := strings.TrimSuffix(p.Unit, ".service")
		return "app:" + name, name, model.KindApp
	}
	cur := p
	for depth := 0; depth < 64; depth++ {
		parent, ok := b.procs[cur.PPID]
		if !ok || cur.PPID <= 1 || boundary[parent.Comm] || parent.Container != cur.Container {
			break
		}
		cur = parent
	}
	name := AppName(*cur)
	return "app:" + name, name, model.KindApp
}

var interpreters = regexp.MustCompile(`^(python[0-9.]*|node|nodejs|ruby[0-9.]*|perl[0-9.]*|php[0-9.]*|java|bun|deno|dotnet|lua[0-9.]*)$`)

// AppName names an app after its program, or after the script or module an
// interpreter runs ("python3 -m http.server" -> "python3:http.server").
func AppName(p model.Process) string {
	name := p.Comm
	if p.Exe != "" {
		name = filepath.Base(p.Exe)
	}
	if !interpreters.MatchString(name) {
		return name
	}
	short := strings.TrimRight(name, "0123456789.")
	if short == "" {
		short = name
	}
	args := strings.Fields(p.Cmdline)
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-m" && i+1 < len(args):
			return short + ":" + args[i+1]
		case a == "-jar" && i+1 < len(args):
			return short + ":" + filepath.Base(args[i+1])
		case a == "-c" || a == "-e":
			return short
		case strings.HasPrefix(a, "-"):
			continue
		default:
			return short + ":" + filepath.Base(a)
		}
	}
	return short
}

func (b *builder) node(key, label, kind string) *Node {
	if n, ok := b.nodes[key]; ok {
		return n
	}
	n := &Node{ID: key, Key: key, Kind: kind, Label: label}
	b.nodes[key] = n
	return n
}

func (b *builder) ignored(label string) bool {
	for _, a := range b.opt.IgnoreApps {
		if a == label {
			return true
		}
	}
	return false
}

func scopeOf(ip string) string {
	switch ip {
	case "0.0.0.0", "::":
		return "all"
	case "127.0.0.1", "::1":
		return "local"
	}
	if pip := net.ParseIP(ip); pip != nil && pip.IsLoopback() {
		return "local"
	}
	return ip
}

func family(proto string) string { return strings.TrimSuffix(proto, "6") }

func (b *builder) appsAndSockets() {
	r := b.raw
	// IPs that belong to each network namespace.
	b.nsIPs = map[uint64][]string{}
	hostNS := uint64(0)
	if self, ok := b.procs[1]; ok {
		hostNS = self.NetNS
	}
	b.nsIPs[hostNS] = append(b.nsIPs[hostNS], r.LocalIPs...)
	for _, p := range r.Processes {
		if p.Container != "" {
			if c, ok := b.ctrByID[p.Container]; ok {
				if _, done := b.nsIPs[p.NetNS]; !done {
					b.nsIPs[p.NetNS] = c.IPs
				}
			}
		}
	}

	netPIDs := map[int]bool{}
	for _, s := range r.Sockets {
		if s.PID != 0 {
			netPIDs[s.PID] = true
		}
	}

	// App membership for every process we keep.
	for i := range r.Processes {
		p := &r.Processes[i]
		if p.PID == b.opt.SelfPID || p.PPID == b.opt.SelfPID {
			continue
		}
		key, label, _ := b.appFor(p)
		if b.ignored(label) {
			continue
		}
		b.res.AppOf[p.PID] = key
	}

	// Listeners, indexed by (netns, port) so connections can find their target.
	type lkey struct {
		ns   uint64
		fam  string
		port int
	}
	listenOwner := map[lkey]string{}
	hostPorts := map[int]string{} // docker-proxy published port -> container app
	for _, s := range r.Sockets {
		if s.State != "LISTEN" || s.PID == 0 {
			continue
		}
		app, ok := b.res.AppOf[s.PID]
		if !ok {
			continue
		}
		if strings.HasPrefix(s.Proto, "udp") && s.LocalPort >= 32768 {
			continue // ephemeral client sockets
		}
		p := b.procs[s.PID]
		// docker-proxy publishes a container port on the host; credit the container.
		if p != nil && p.Comm == "docker-proxy" {
			if c, cport := dockerProxyTarget(p.Cmdline); c != "" {
				if ct, ok := b.ctrByIP[c]; ok {
					hostPorts[s.LocalPort] = "app:docker/" + ct.Name
					listenOwner[lkey{hostNS, family(s.Proto), s.LocalPort}] = "app:docker/" + ct.Name
					b.publish("app:docker/"+ct.Name, cport, s.LocalPort)
					continue
				}
			}
		}
		listenOwner[lkey{s.NetNS, family(s.Proto), s.LocalPort}] = app
	}

	for _, s := range r.Sockets {
		if s.State != "LISTEN" || s.PID == 0 {
			continue
		}
		app, ok := b.res.AppOf[s.PID]
		if !ok || listenOwner[lkey{s.NetNS, family(s.Proto), s.LocalPort}] != app {
			continue
		}
		if strings.HasPrefix(s.Proto, "udp") && s.LocalPort >= 32768 {
			continue
		}
		b.addListener(app, s)
	}

	// Connections.
	for _, s := range r.Sockets {
		if s.State != "ESTABLISHED" && s.State != "SYN_SENT" {
			continue
		}
		app, ok := b.res.AppOf[s.PID]
		if !ok {
			continue
		}
		fam := family(s.Proto)
		// Inbound: our side is a listening port.
		if _, isListen := listenOwner[lkey{s.NetNS, fam, s.LocalPort}]; isListen {
			if b.isLocal(s.RemoteIP) {
				continue // the client side is another local process; it adds the edge
			}
			b.addEdge("clients", app, s.LocalPort, fam, "inbound", s.PID)
			continue
		}
		// Outbound to a local app?
		var target string
		rip := strings.TrimPrefix(s.RemoteIP, "::ffff:")
		if ip := net.ParseIP(rip); ip != nil && ip.IsLoopback() {
			target = listenOwner[lkey{s.NetNS, fam, s.RemotePort}]
		} else if c, ok := b.ctrByIP[rip]; ok {
			target = "app:docker/" + c.Name
		} else if b.isHostIP(rip) {
			target = listenOwner[lkey{hostNS, fam, s.RemotePort}]
			if t, ok := hostPorts[s.RemotePort]; ok {
				target = t
			}
		}
		if target != "" {
			if target != app {
				b.addEdge(app, target, s.RemotePort, fam, "edge", s.PID)
			}
			continue
		}
		if b.isLocal(rip) {
			continue
		}
		b.addOutbound(app, rip, s.RemotePort, fam, s.PID)
	}

	// Apps: every app with sockets, plus long-running daemons without them.
	appProcs := map[string][]*model.Process{}
	for pid, key := range b.res.AppOf {
		appProcs[key] = append(appProcs[key], b.procs[pid])
	}
	for key, ps := range appProcs {
		_, hasNode := b.nodes[key]
		hasNet := hasNode
		for _, p := range ps {
			if netPIDs[p.PID] {
				hasNet = true
			}
		}
		if !hasNet {
			daemon := false
			for _, p := range ps {
				if p.TTY == 0 && (b.opt.MinAge == 0 || r.Time.Sub(p.Start) >= b.opt.MinAge) {
					daemon = true
				}
			}
			if !daemon {
				continue
			}
		}
		b.addApp(key, ps)
	}
}

func (b *builder) isHostIP(ip string) bool {
	for _, l := range b.raw.LocalIPs {
		if l == ip {
			return true
		}
	}
	return false
}

func (b *builder) isLocal(ip string) bool {
	ip = strings.TrimPrefix(ip, "::ffff:")
	if p := net.ParseIP(ip); p != nil && (p.IsLoopback() || p.IsUnspecified()) {
		return true
	}
	if b.isHostIP(ip) {
		return true
	}
	_, ok := b.ctrByIP[ip]
	return ok
}

// dockerProxyTarget parses "-container-ip 172.17.0.2 -container-port 80".
func dockerProxyTarget(cmdline string) (string, int) {
	fs := strings.Fields(cmdline)
	ip, port := "", 0
	for i := 0; i < len(fs)-1; i++ {
		switch fs[i] {
		case "-container-ip":
			ip = fs[i+1]
		case "-container-port":
			port, _ = strconv.Atoi(fs[i+1])
		}
	}
	return ip, port
}

func (b *builder) publish(app string, cport, hport int) {
	b.pending = append(b.pending, pub{app, cport, hport})
}

func (b *builder) addListener(app string, s model.Socket) {
	label := strings.TrimPrefix(strings.TrimPrefix(app, "app:"), "docker/")
	kind := model.KindApp
	if strings.HasPrefix(app, "app:docker/") {
		kind = model.KindContainer
	}
	n := b.node(app, label, kind)
	fam := family(s.Proto)
	key := fmt.Sprintf("listen:%s:%s:%d", strings.TrimPrefix(app, "app:"), fam, s.LocalPort)
	scope := scopeOf(s.LocalIP)
	for i := range n.Ports {
		if n.Ports[i].Key == key {
			n.Ports[i].Scope = widerScope(n.Ports[i].Scope, scope)
			pids := b.res.Entities[key].PIDs
			b.setListenerEntity(app, n.Ports[i])
			e := b.res.Entities[key]
			e.PIDs = pids
			b.res.Entities[key] = e
			return
		}
	}
	pt := Port{Port: s.LocalPort, Proto: fam, Scope: scope, Key: key}
	n.Ports = append(n.Ports, pt)
	b.setListenerEntity(app, pt)
	if e, ok := b.res.Entities[key]; ok {
		e.PIDs = []int{s.PID}
		b.res.Entities[key] = e
	}
}

func widerScope(a, b string) string {
	if a == "all" || b == "all" {
		return "all"
	}
	if a == "local" {
		return b
	}
	return a
}

func (b *builder) setListenerEntity(app string, pt Port) {
	label := strings.TrimPrefix(strings.TrimPrefix(app, "app:"), "docker/")
	b.res.Entities[pt.Key] = model.Entity{
		Key: pt.Key, Kind: model.KindListener, App: app,
		Label:       fmt.Sprintf("%s listening on %s/%d (%s)", label, pt.Proto, pt.Port, scopeLabel(pt.Scope)),
		Attrs:       map[string]string{"port": strconv.Itoa(pt.Port), "proto": pt.Proto, "scope": pt.Scope},
		Fingerprint: pt.Scope,
	}
}

func scopeLabel(s string) string {
	switch s {
	case "all":
		return "all interfaces"
	case "local":
		return "localhost only"
	}
	return s
}

func (b *builder) addEdge(from, to string, port int, proto, kind string, pid int) {
	if from == "clients" {
		b.node("clients", "Clients", "clients")
	}
	key := fmt.Sprintf("edge:%s->%s:%d", strings.TrimPrefix(from, "app:"), strings.TrimPrefix(to, "app:"), port)
	if kind == "inbound" {
		key = fmt.Sprintf("in:%s:%d", strings.TrimPrefix(to, "app:"), port)
	}
	if e, ok := b.edges[key]; ok {
		e.Count++
		return
	}
	b.edges[key] = &Edge{Key: key, From: from, To: to, Port: port, Proto: proto, Count: 1, Kind: kind}
	if kind == "edge" {
		fl := strings.TrimPrefix(strings.TrimPrefix(from, "app:"), "docker/")
		tl := strings.TrimPrefix(strings.TrimPrefix(to, "app:"), "docker/")
		b.res.Entities[key] = model.Entity{
			Key: key, Kind: model.KindEdge, App: from,
			Label:       fmt.Sprintf("%s talks to %s on :%d", fl, tl, port),
			Attrs:       map[string]string{"from": from, "to": to, "port": strconv.Itoa(port)},
			Fingerprint: "1",
			PIDs:        []int{pid},
		}
	}
}

func (b *builder) addOutbound(app, ip string, port int, proto string, pid int) {
	ext := "ext:" + ip
	b.node(ext, ip, "external")
	key := fmt.Sprintf("out:%s->%s:%d", strings.TrimPrefix(app, "app:"), ip, port)
	if e, ok := b.edges[key]; ok {
		e.Count++
		return
	}
	b.edges[key] = &Edge{Key: key, From: app, To: ext, Port: port, Proto: proto, Count: 1, Kind: "outbound"}
	label := strings.TrimPrefix(strings.TrimPrefix(app, "app:"), "docker/")
	b.res.Entities[key] = model.Entity{
		Key: key, Kind: model.KindOutbound, App: app,
		Label:       fmt.Sprintf("%s connects out to %s:%d", label, ip, port),
		Attrs:       map[string]string{"ip": ip, "port": strconv.Itoa(port), "proto": proto},
		Fingerprint: "1",
		PIDs:        []int{pid},
	}
}

func (b *builder) addApp(key string, ps []*model.Process) {
	label := strings.TrimPrefix(strings.TrimPrefix(key, "app:"), "docker/")
	kind := model.KindApp
	if strings.HasPrefix(key, "app:docker/") {
		kind = model.KindContainer
	}
	n := b.node(key, label, kind)
	exes := map[string]bool{}
	users := map[int]bool{}
	attrs := map[string]string{}
	var pids []int
	var deleted []string
	for _, p := range ps {
		pids = append(pids, p.PID)
		if p.Exe != "" {
			exes[p.Exe] = true
		}
		if p.Deleted {
			deleted = append(deleted, p.Exe)
		}
		users[p.UID] = true
		if p.Unit != "" {
			n.Unit = p.Unit
			attrs["unit"] = p.Unit
		}
		if p.Container != "" {
			if c, ok := b.ctrByID[p.Container]; ok {
				n.Image = c.Image
				n.Group = c.Stack
				attrs["image"] = c.Image
				attrs["container"] = c.Name
				attrs["container_id"] = c.ID
				if c.Stack != "" {
					attrs["stack"] = c.Stack
				}
			}
		}
	}
	sort.Ints(pids)
	n.PIDs = pids
	exeList := make([]string, 0, len(exes))
	for e := range exes {
		exeList = append(exeList, e)
	}
	sort.Strings(exeList)
	n.Exe = exeList
	uidList := make([]string, 0, len(users))
	for u := range users {
		uidList = append(uidList, strconv.Itoa(u))
	}
	sort.Strings(uidList)
	attrs["uids"] = strings.Join(uidList, ",")
	attrs["exe"] = strings.Join(exeList, ",")
	if len(deleted) > 0 {
		attrs["deleted_exe"] = strings.Join(deleted, ",")
	}
	fp := attrs["exe"]
	if kind == model.KindContainer {
		fp = attrs["image"] // container exes are under overlay paths that change on recreate
	}
	b.res.Entities[key] = model.Entity{
		Key: key, Kind: kind, App: key, Label: label, Attrs: attrs, Fingerprint: fp, PIDs: pids,
	}
}

func shortHash(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:6])
}

// CronKey returns the entity key for a cron line.
func CronKey(c model.CronJob) string { return "cron:" + c.File + ":" + shortHash(c.Line) }

func (b *builder) files() {
	r := b.raw
	for _, c := range r.Cron {
		key := CronKey(c)
		b.res.Entities[key] = model.Entity{
			Key: key, Kind: model.KindCron,
			Label:       fmt.Sprintf("cron (%s): %s %s", c.User, c.Schedule, c.Command),
			Attrs:       map[string]string{"file": c.File, "user": c.User, "schedule": c.Schedule, "command": c.Command, "line": c.Line},
			Fingerprint: "1",
		}
	}
	for _, u := range r.Users {
		key := "user:" + u.Name
		b.res.Entities[key] = model.Entity{
			Key: key, Kind: model.KindUser, Label: fmt.Sprintf("user %s (uid %d)", u.Name, u.UID),
			Attrs: map[string]string{"name": u.Name, "uid": strconv.Itoa(u.UID), "gid": strconv.Itoa(u.GID),
				"home": u.Home, "shell": u.Shell},
			Fingerprint: fmt.Sprintf("%d:%d:%s:%s", u.UID, u.GID, u.Home, u.Shell),
		}
	}
	for _, k := range r.SSHKeys {
		key := "sshkey:" + k.User + ":" + k.Fingerprint
		label := fmt.Sprintf("SSH key for %s (%s %s)", k.User, k.Type, k.Comment)
		b.res.Entities[key] = model.Entity{
			Key: key, Kind: model.KindSSHKey, Label: strings.TrimSpace(label),
			Attrs: map[string]string{"user": k.User, "file": k.File, "type": k.Type,
				"fingerprint": k.Fingerprint, "comment": k.Comment, "line": k.Line},
			Fingerprint: "1",
		}
	}
	for _, s := range r.Services {
		key := "service:" + s
		b.res.Entities[key] = model.Entity{
			Key: key, Kind: model.KindService, Label: "enabled service " + strings.TrimPrefix(s, "openrc:"),
			Attrs: map[string]string{"unit": s}, Fingerprint: "1",
		}
	}
}

type pub struct {
	app          string
	cport, hport int
}

func (b *builder) finish() {
	for _, p := range b.pending {
		if n, ok := b.nodes[p.app]; ok {
			for i := range n.Ports {
				if n.Ports[i].Port == p.cport {
					n.Ports[i].Public = p.hport
				}
			}
		}
	}
	m := b.res.Map
	groups := map[string]bool{}
	for _, n := range b.nodes {
		sort.Slice(n.Ports, func(i, j int) bool { return n.Ports[i].Port < n.Ports[j].Port })
		m.Nodes = append(m.Nodes, n)
		if n.Group != "" {
			groups[n.Group] = true
		}
	}
	sort.Slice(m.Nodes, func(i, j int) bool { return m.Nodes[i].ID < m.Nodes[j].ID })
	for g := range groups {
		m.Groups = append(m.Groups, g)
	}
	sort.Strings(m.Groups)
	for _, e := range b.edges {
		m.Edges = append(m.Edges, e)
	}
	sort.Slice(m.Edges, func(i, j int) bool { return m.Edges[i].Key < m.Edges[j].Key })
	for _, e := range b.res.Entities {
		switch e.Kind {
		case model.KindCron, model.KindUser, model.KindSSHKey, model.KindService:
			m.Items = append(m.Items, &Item{Key: e.Key, Kind: e.Kind, Label: e.Label, Attrs: e.Attrs})
		}
	}
	sort.Slice(m.Items, func(i, j int) bool { return m.Items[i].Key < m.Items[j].Key })
}
