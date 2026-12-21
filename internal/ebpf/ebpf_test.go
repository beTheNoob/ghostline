package ebpf

import (
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
)

func TestDecode(t *testing.T) {
	b := make([]byte, eventSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], evExec)
	le.PutUint32(b[4:], 4242)
	le.PutUint32(b[8:], 1)
	le.PutUint32(b[16:], 1000)
	le.PutUint32(b[20:], 0xFFFFFFFF)
	copy(b[32:], "curl\x00")
	copy(b[48:], "/usr/bin/curl\x00")
	args := "curl\x00-s\x00http://x\x00"
	copy(b[208:], args)
	le.PutUint32(b[464:], uint32(len(args)))
	var got model.Process
	Decode(b, Handlers{Exec: func(p model.Process) { got = p }})
	if got.PID != 4242 || got.Comm != "curl" || got.Exe != "/usr/bin/curl" || got.Cmdline != "curl -s http://x" || got.LoginUID != 1000 || got.SessionID != -1 {
		t.Fatalf("exec decode: %+v", got)
	}
	// A token in argv never leaves the decoder.
	secret := "curl\x00-H\x00Authorization: Bearer abcdef123456\x00http://x\x00"
	copy(b[208:], secret)
	le.PutUint32(b[464:], uint32(len(secret)))
	Decode(b, Handlers{Exec: func(p model.Process) { got = p }})
	if strings.Contains(got.Cmdline, "abcdef123456") || !strings.Contains(got.Cmdline, "****") {
		t.Fatalf("token not masked in exec cmdline: %q", got.Cmdline)
	}

	c := make([]byte, eventSize)
	le.PutUint32(c[0:], evConnect)
	le.PutUint32(c[4:], 77)
	le.PutUint16(c[468:], 2)
	le.PutUint16(c[470:], 4444)
	le.PutUint16(c[472:], 50000)
	copy(c[476:], net.ParseIP("198.51.100.66").To4())
	copy(c[492:], net.ParseIP("10.0.0.10").To4())
	var s model.Socket
	Decode(c, Handlers{Connect: func(x model.Socket) { s = x }})
	if s.PID != 77 || s.RemoteIP != "198.51.100.66" || s.RemotePort != 4444 || s.LocalIP != "10.0.0.10" || s.Proto != "tcp" {
		t.Fatalf("connect decode: %+v", s)
	}
}

func TestParseKernel(t *testing.T) {
	for in, want := range map[string][2]int{"6.8.0-45-generic": {6, 8}, "5.10.0": {5, 10}, "4.19.0-25-amd64": {4, 19}, "6.18.44-fc": {6, 18}} {
		a, b, ok := ParseKernel(in)
		if !ok || a != want[0] || b != want[1] {
			t.Errorf("ParseKernel(%q) = %d.%d %v", in, a, b, ok)
		}
	}
}

// TestLiveProbes loads the real probes. It needs root and a 5.8+ kernel
// with BTF, so it only runs with GHOSTLINE_E2E=1 (CI runs it with sudo).
func TestLiveProbes(t *testing.T) {
	if os.Getenv("GHOSTLINE_E2E") == "" {
		t.Skip("set GHOSTLINE_E2E=1 and run as root")
	}
	if ok, why := Supported(); !ok {
		t.Skip(why)
	}
	execs := make(chan model.Process, 256)
	conns := make(chan model.Socket, 256)
	p, err := Start(Handlers{
		Exec: func(x model.Process) {
			select {
			case execs <- x:
			default:
			}
		},
		Connect: func(x model.Socket) {
			select {
			case conns <- x:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cmd := exec.Command("/bin/sh", "-c", "true ghostline-probe-marker")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	go func() {
		c, err := net.DialTimeout("tcp", "127.0.0.1:1", 200*time.Millisecond)
		if err == nil {
			c.Close()
		}
	}()
	deadline := time.After(5 * time.Second)
	sawExec, sawConn := false, false
	for !(sawExec && sawConn) {
		select {
		case x := <-execs:
			if x.Comm == "sh" && x.Cmdline == "/bin/sh -c true ghostline-probe-marker" {
				// pids must be the ones /proc shows here, also in a container
				if x.PID != cmd.Process.Pid || x.PPID != os.Getpid() {
					t.Fatalf("exec pid/ppid = %d/%d, want %d/%d", x.PID, x.PPID, cmd.Process.Pid, os.Getpid())
				}
				sawExec = true
			}
		case s := <-conns:
			if s.RemotePort == 1 && s.PID == os.Getpid() {
				sawConn = true
			}
		case <-deadline:
			t.Fatalf("timeout: exec seen=%v connect seen=%v", sawExec, sawConn)
		}
	}
}
