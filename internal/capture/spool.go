package capture

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/store"
)

// Session is what we know about one shell.
type Session struct {
	UID       int
	ShellPID  int
	Shell     string
	TTY       string
	SSHFrom   string
	SudoUser  string
	User      string
	LoginUser string
	SessionID int64
}

// ProcInfo returns the audit login uid and session id of a pid (-1 when unknown).
type ProcInfo func(pid int) (loginUID, sessionID int64)

// Ingester tails the spool directory into the store.
type Ingester struct {
	Dir      string
	Store    *store.Store
	UserName func(uid int) string
	Proc     ProcInfo
	// OnCommand is called for each stored command (used to wake attribution).
	OnCommand func(*model.Command)

	mu       sync.Mutex
	sessions map[string]*Session // by file name
	offsets  map[string]int64
}

// NewIngester creates an ingester for dir.
func NewIngester(dir string, st *store.Store, userName func(int) string, proc ProcInfo) *Ingester {
	return &Ingester{Dir: dir, Store: st, UserName: userName, Proc: proc,
		sessions: map[string]*Session{}, offsets: map[string]int64{}}
}

// Poll reads new lines from every spool file. Files of shells that have
// exited are removed once fully read.
func (in *Ingester) Poll() (int, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	ents, err := os.ReadDir(in.Dir)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		path := filepath.Join(in.Dir, name)
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		owner := int(st.Uid)
		// The name starts with the uid the shell claimed; it must match the owner.
		parts := strings.SplitN(name, ".", 3)
		if len(parts) != 3 || parts[0] != strconv.Itoa(owner) {
			_ = os.Remove(path) // not written by our hook, or forged
			continue
		}
		off, seen := in.offsets[name]
		if !seen {
			if v := in.Store.Meta("spool:" + name); v != "" {
				off, _ = strconv.ParseInt(v, 10, 64)
			}
		}
		n, newOff, err := in.readFile(path, name, owner, off)
		total += n
		if err == nil && newOff != off {
			in.offsets[name] = newOff
			_ = in.Store.SetMeta("spool:"+name, strconv.FormatInt(newOff, 10))
		} else {
			in.offsets[name] = off
		}
		shellPID, _ := strconv.Atoi(parts[1])
		if newOff >= fi.Size() && !alive(shellPID) && time.Since(fi.ModTime()) > 10*time.Second {
			_ = os.Remove(path)
			delete(in.offsets, name)
			delete(in.sessions, name)
			_, _ = in.Store.DB.Exec(`DELETE FROM meta WHERE k=?`, "spool:"+name)
		}
	}
	return total, nil
}

func alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err == nil
}

func (in *Ingester) readFile(path, name string, owner int, off int64) (int, int64, error) {
	fh, err := os.Open(path)
	if err != nil {
		return 0, off, err
	}
	defer fh.Close()
	if _, err := fh.Seek(off, io.SeekStart); err != nil {
		return 0, off, err
	}
	data, err := io.ReadAll(io.LimitReader(fh, 4<<20))
	if err != nil {
		return 0, off, err
	}
	// Only consume complete lines.
	last := bytes.LastIndexByte(data, '\n')
	if last < 0 {
		return 0, off, nil
	}
	data = data[:last+1]
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		if in.handleLine(name, owner, sc.Text()) {
			n++
		}
	}
	return n, off + int64(len(data)), nil
}

// ParseTime parses Unix seconds, with or without a fractional part.
func ParseTime(s string) time.Time {
	s = strings.Replace(s, ",", ".", 1)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 {
		return time.Now()
	}
	sec := int64(f)
	return time.Unix(sec, int64((f-float64(sec))*1e9)).Round(time.Microsecond)
}

// Unescape reverses the hook's escaping of \\, \n, \t and \r.
func Unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'n':
				b.WriteByte('\n')
				i++
				continue
			case 't':
				b.WriteByte('\t')
				i++
				continue
			case 'r':
				b.WriteByte('\r')
				i++
				continue
			case '\\':
				b.WriteByte('\\')
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (in *Ingester) session(name string, owner, pid int) *Session {
	s, ok := in.sessions[name]
	if !ok {
		s = &Session{UID: owner, ShellPID: pid, SessionID: -1}
		in.sessions[name] = s
	}
	if s.User == "" && in.UserName != nil {
		s.User = in.UserName(owner)
	}
	if s.SessionID < 0 && in.Proc != nil {
		luid, sid := in.Proc(pid)
		s.SessionID = sid
		if luid >= 0 && in.UserName != nil {
			s.LoginUser = in.UserName(int(luid))
		}
	}
	if s.LoginUser == "" {
		if s.SudoUser != "" {
			s.LoginUser = s.SudoUser
		} else {
			s.LoginUser = s.User
		}
	}
	return s
}

func (in *Ingester) handleLine(name string, owner int, line string) bool {
	f := strings.Split(line, "\t")
	if len(f) < 3 {
		return false
	}
	pid, _ := strconv.Atoi(f[2])
	t := ParseTime(f[1])
	switch f[0] {
	case "H":
		if len(f) < 8 {
			return false
		}
		s := in.session(name, owner, pid)
		s.Shell, s.TTY, s.SudoUser = f[3], f[4], f[6]
		if conn := strings.Fields(Unescape(f[5])); len(conn) > 0 {
			s.SSHFrom = conn[0]
		}
		if s.SudoUser != "" && (s.LoginUser == "" || s.LoginUser == s.User) {
			s.LoginUser = s.SudoUser
		}
		return false
	case "S":
		if len(f) < 5 {
			return false
		}
		s := in.session(name, owner, pid)
		raw := Unescape(strings.Join(f[4:], "\t"))
		masked, didMask := MaskSecrets(raw)
		c := &model.Command{
			Start: t, UID: owner, User: s.User, LoginUser: s.LoginUser, SessionID: s.SessionID,
			ShellPID: pid, TTY: s.TTY, SSHFrom: s.SSHFrom, Cwd: Unescape(f[3]), Cmd: masked,
			Noise: IsNoise(raw), Masked: didMask, Shell: s.Shell,
		}
		if err := in.Store.AddCommand(c); err != nil {
			return false
		}
		if in.OnCommand != nil {
			in.OnCommand(c)
		}
		return true
	case "E":
		if len(f) < 4 {
			return false
		}
		code, _ := strconv.Atoi(f[3])
		_, _ = in.Store.FinishCommand(owner, pid, t, code)
		return false
	}
	return false
}
