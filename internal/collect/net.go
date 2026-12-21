package collect

import (
	"encoding/hex"
	"net"
	"strconv"
	"strings"

	"github.com/DhruvP2205/ghostline/internal/model"
)

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

// Sockets reads TCP and UDP sockets from every network namespace that has a
// process in it, so sockets inside containers are seen from the host.
func (f FS) Sockets(procs []model.Process) []model.Socket {
	pids := make([]int, len(procs))
	nsPID := map[uint64]int{}
	for i, p := range procs {
		pids[i] = p.PID
		if _, ok := nsPID[p.NetNS]; !ok {
			nsPID[p.NetNS] = p.PID
		}
	}
	inodes := f.SocketInodes(pids)
	var out []model.Socket
	if len(nsPID) == 0 {
		nsPID[0] = 0 // fixture trees or no permission: read /proc/net directly
	}
	for ns, pid := range nsPID {
		base := "/proc/net"
		if pid != 0 {
			base = "/proc/" + strconv.Itoa(pid) + "/net"
		}
		for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
			lines, err := readLines(f.P(base, proto))
			if err != nil {
				continue
			}
			for _, s := range ParseProcNet(proto, lines) {
				s.NetNS = ns
				s.PID = inodes[s.Inode]
				out = append(out, s)
			}
		}
	}
	return out
}

// ParseProcNet parses the body of /proc/net/{tcp,tcp6,udp,udp6}.
func ParseProcNet(proto string, lines []string) []model.Socket {
	var out []model.Socket
	for i, line := range lines {
		if i == 0 {
			continue // header
		}
		fs := strings.Fields(line)
		if len(fs) < 10 {
			continue
		}
		lip, lport, ok1 := parseAddr(fs[1])
		rip, rport, ok2 := parseAddr(fs[2])
		if !ok1 || !ok2 {
			continue
		}
		state := tcpStates[strings.ToUpper(fs[3])]
		if strings.HasPrefix(proto, "udp") {
			// UDP has no real states; an unconnected bound socket acts as a listener.
			if rport == 0 {
				state = "LISTEN"
			} else {
				state = "ESTABLISHED"
			}
		}
		ino, _ := strconv.ParseUint(fs[9], 10, 64)
		out = append(out, model.Socket{
			Proto: proto, LocalIP: lip, LocalPort: lport,
			RemoteIP: rip, RemotePort: rport, State: state, Inode: ino,
		})
	}
	return out
}

// parseAddr decodes "0100007F:1F90" (little-endian per 32-bit word).
func parseAddr(s string) (string, int, bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	raw, err := hex.DecodeString(s[:i])
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, false
	}
	port, err := strconv.ParseUint(s[i+1:], 16, 16)
	if err != nil {
		return "", 0, false
	}
	ip := make(net.IP, len(raw))
	for w := 0; w < len(raw); w += 4 {
		ip[w], ip[w+1], ip[w+2], ip[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), int(port), true
	}
	return ip.String(), int(port), true
}

// LocalIPs returns the addresses of this host's interfaces.
func LocalIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			out = append(out, ipn.IP.String())
		}
	}
	return out
}
