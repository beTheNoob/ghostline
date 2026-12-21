// Package ebpf loads Ghostline's kernel probes: one on process exec and one
// on outbound TCP connects. They catch processes and connections that live
// for less than one polling interval. Without them, Ghostline polls /proc.
package ebpf

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/secrets"
)

// The object is built from bpf/ghostline.bpf.c by `make bpf` and committed,
// so a normal `go build` needs no clang.
//
//go:embed bpf/ghostline.bpf.o
var object []byte

const (
	evExec    = 1
	evConnect = 2
	eventSize = 512
)

// Handlers receive decoded events.
type Handlers struct {
	Exec    func(model.Process)
	Connect func(model.Socket)
}

// Probe is a loaded set of probes.
type Probe struct {
	coll   *ebpf.Collection
	links  []link.Link
	reader *ringbuf.Reader
	done   chan struct{}
	Events uint64
}

// Supported reports whether this kernel can run the probes, and why not.
func Supported() (bool, string) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return false, "kernel has no BTF (/sys/kernel/btf/vmlinux missing); needs CONFIG_DEBUG_INFO_BTF, kernel 5.8+"
	}
	var u syscallUtsname
	if maj, min, ok := kernelVersion(&u); ok && (maj < 5 || (maj == 5 && min < 8)) {
		return false, fmt.Sprintf("kernel %d.%d is older than 5.8 (ring buffer support)", maj, min)
	}
	if os.Geteuid() != 0 {
		return false, "needs root (CAP_BPF and CAP_PERFMON)"
	}
	return true, ""
}

// Start loads and attaches the probes and delivers events until Close.
func Start(h Handlers) (*Probe, error) {
	if ok, why := Supported(); !ok {
		return nil, errors.New(why)
	}
	_ = rlimit.RemoveMemlock()
	ensureTracefs()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("parse object: %w", err)
	}
	if ino, ok := pidNamespace(); ok {
		if v, found := spec.Variables["target_pidns"]; found {
			if err := v.Set(ino); err != nil {
				return nil, fmt.Errorf("set pid namespace: %w", err)
			}
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier rejected the probes: %v", ve)
		}
		return nil, fmt.Errorf("load: %w", err)
	}
	p := &Probe{coll: coll, done: make(chan struct{})}
	attach := func(group, name, prog string) error {
		l, err := link.Tracepoint(group, name, coll.Programs[prog], nil)
		if err != nil {
			return fmt.Errorf("attach %s/%s: %w", group, name, err)
		}
		p.links = append(p.links, l)
		return nil
	}
	if err := attach("sched", "sched_process_exec", "handle_exec"); err != nil {
		p.Close()
		return nil, err
	}
	if err := attach("sock", "inet_sock_set_state", "handle_set_state"); err != nil {
		p.Close()
		return nil, err
	}
	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		p.Close()
		return nil, err
	}
	p.reader = rd
	go p.loop(h)
	return p, nil
}

// Close detaches everything.
func (p *Probe) Close() {
	if p.reader != nil {
		p.reader.Close()
	}
	for _, l := range p.links {
		l.Close()
	}
	if p.coll != nil {
		p.coll.Close()
	}
}

func (p *Probe) loop(h Handlers) {
	for {
		rec, err := p.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		p.Events++
		Decode(rec.RawSample, h)
	}
}

// pidNamespace returns the inode of this process's pid namespace, so the
// probes report pids as /proc shows them here, also inside a container.
func pidNamespace() (uint32, bool) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &st); err != nil {
		return 0, false
	}
	return uint32(st.Ino), true
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func auditID(v uint32) int64 {
	if v == 0xFFFFFFFF {
		return -1
	}
	return int64(v)
}

// Decode parses one ring buffer record. Exported for tests.
func Decode(b []byte, h Handlers) {
	if len(b) < eventSize-4 {
		return
	}
	le := binary.LittleEndian
	typ := le.Uint32(b[0:])
	pid := int(le.Uint32(b[4:]))
	ppid := int(le.Uint32(b[8:]))
	uid := int(le.Uint32(b[12:]))
	login := auditID(le.Uint32(b[16:]))
	sess := auditID(le.Uint32(b[20:]))
	comm := cstr(b[32:48])
	if pid == 0 {
		return // outside the agent's pid namespace
	}
	switch typ {
	case evExec:
		if h.Exec == nil {
			return
		}
		argsLen := int(le.Uint32(b[464:]))
		if argsLen > 256 {
			argsLen = 256
		}
		args := strings.TrimSpace(strings.ReplaceAll(string(bytes.TrimRight(b[208:208+argsLen], "\x00")), "\x00", " "))
		args, _ = secrets.Hide(args) // never let a token in argv reach storage or the screen
		h.Exec(model.Process{PID: pid, PPID: ppid, Comm: comm, Exe: cstr(b[48:208]), Cmdline: args, UID: uid,
			LoginUID: login, SessionID: sess, Start: time.Now()})
	case evConnect:
		if h.Connect == nil {
			return
		}
		family := le.Uint16(b[468:])
		dport := int(le.Uint16(b[470:]))
		sport := int(le.Uint16(b[472:]))
		var dip, sip net.IP
		proto := "tcp"
		if family == 2 {
			dip, sip = net.IP(append([]byte{}, b[476:480]...)), net.IP(append([]byte{}, b[492:496]...))
		} else {
			proto = "tcp6"
			dip, sip = net.IP(append([]byte{}, b[476:492]...)), net.IP(append([]byte{}, b[492:508]...))
		}
		h.Connect(model.Socket{Proto: proto, LocalIP: sip.String(), LocalPort: sport, RemoteIP: dip.String(), RemotePort: dport, State: "SYN_SENT", PID: pid})
	}
}

// ensureTracefs mounts tracefs when nothing has (some minimal images and
// containers skip it). Tracepoints cannot be attached without it.
func ensureTracefs() {
	for _, p := range []string{"/sys/kernel/tracing/events", "/sys/kernel/debug/tracing/events"} {
		if _, err := os.Stat(p); err == nil {
			return
		}
	}
	_ = unix.Mount("tracefs", "/sys/kernel/tracing", "tracefs", 0, "")
}
