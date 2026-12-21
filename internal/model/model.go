// Package model holds the data types shared by every part of Ghostline.
package model

import (
	"fmt"
	"time"
)

// Severity of a finding.
type Severity int

const (
	SevInfo Severity = iota
	SevWarning
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevCritical:
		return "critical"
	case SevWarning:
		return "warning"
	default:
		return "info"
	}
}

// ParseSeverity converts "info", "warning" or "critical" to a Severity.
func ParseSeverity(s string) (Severity, error) {
	switch s {
	case "info", "":
		return SevInfo, nil
	case "warning", "warn":
		return SevWarning, nil
	case "critical", "crit":
		return SevCritical, nil
	}
	return SevInfo, fmt.Errorf("unknown severity %q", s)
}

// Bump raises a severity by one level, capped at critical.
func (s Severity) Bump() Severity {
	if s < SevCritical {
		return s + 1
	}
	return s
}

// MarshalText makes severities readable in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText parses a severity from JSON.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	*s = v
	return err
}

// Entity kinds. An entity is anything Ghostline tracks in the baseline.
const (
	KindApp       = "app"
	KindListener  = "listener"
	KindOutbound  = "outbound"
	KindEdge      = "edge" // local app -> local app
	KindCron      = "cron"
	KindUser      = "user"
	KindSSHKey    = "sshkey"
	KindService   = "service"
	KindContainer = "container"
	KindFile      = "file"
)

// Entity is one trackable thing on the server. Key is stable across scans;
// Fingerprint changes when the thing changes in a meaningful way.
type Entity struct {
	Key         string            `json:"key"`
	Kind        string            `json:"kind"`
	Label       string            `json:"label"`
	App         string            `json:"app,omitempty"` // owning app, if any
	Attrs       map[string]string `json:"attrs,omitempty"`
	Fingerprint string            `json:"fp"`
	PIDs        []int             `json:"pids,omitempty"`
}

// Process is one live process as read from /proc (or from eBPF exec events).
type Process struct {
	PID       int       `json:"pid"`
	PPID      int       `json:"ppid"`
	Comm      string    `json:"comm"`
	Exe       string    `json:"exe"`
	Cmdline   string    `json:"cmdline"`
	UID       int       `json:"uid"`
	LoginUID  int64     `json:"loginuid"`  // -1 when unset (no login session)
	SessionID int64     `json:"sessionid"` // audit session, -1 when unset
	Start     time.Time `json:"start"`
	TTY       int       `json:"tty"` // tty_nr, 0 when none
	Cgroup    string    `json:"cgroup"`
	Unit      string    `json:"unit,omitempty"`      // systemd unit
	Container string    `json:"container,omitempty"` // container id
	NetNS     uint64    `json:"netns"`
	Deleted   bool      `json:"deleted,omitempty"` // exe was deleted from disk
}

// Socket is one TCP/UDP socket.
type Socket struct {
	Proto      string `json:"proto"` // tcp, tcp6, udp, udp6
	LocalIP    string `json:"lip"`
	LocalPort  int    `json:"lport"`
	RemoteIP   string `json:"rip"`
	RemotePort int    `json:"rport"`
	State      string `json:"state"`
	Inode      uint64 `json:"inode"`
	PID        int    `json:"pid"`
	NetNS      uint64 `json:"netns"`
}

// CronJob is one line of a crontab.
type CronJob struct {
	File     string `json:"file"`
	User     string `json:"user"`
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
	Line     string `json:"line"`
}

// User is an /etc/passwd entry.
type User struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

// SSHKey is one line of an authorized_keys file.
type SSHKey struct {
	User        string `json:"user"`
	File        string `json:"file"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment"`
	Line        string `json:"line"`
}

// Container is a Docker container.
type Container struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Image  string            `json:"image"`
	State  string            `json:"state"`
	Stack  string            `json:"stack,omitempty"`
	IPs    []string          `json:"ips,omitempty"`
	Labels map[string]string `json:"-"`
}

// Raw is everything collected in one scan.
type Raw struct {
	Time       time.Time   `json:"time"`
	Processes  []Process   `json:"processes"`
	Sockets    []Socket    `json:"sockets"`
	Cron       []CronJob   `json:"cron"`
	Users      []User      `json:"users"`
	SSHKeys    []SSHKey    `json:"sshkeys"`
	Services   []string    `json:"services"` // enabled systemd units
	Containers []Container `json:"containers"`
	LocalIPs   []string    `json:"local_ips"`
	Errors     []string    `json:"errors,omitempty"`
}

// Attribution says who or what caused a change.
type Attribution struct {
	Kind       string    `json:"kind"` // command, session, service, cron, container, none, unknown
	Summary    string    `json:"summary"`
	User       string    `json:"user,omitempty"`
	LoginUser  string    `json:"login_user,omitempty"`
	SSHFrom    string    `json:"ssh_from,omitempty"`
	SessionID  int64     `json:"session_id,omitempty"`
	CommandID  int64     `json:"command_id,omitempty"`
	Command    string    `json:"command,omitempty"`
	PID        int       `json:"pid,omitempty"`
	Process    string    `json:"process,omitempty"`
	Time       time.Time `json:"time,omitempty"`
	Confidence string    `json:"confidence,omitempty"` // exact, likely, guess
}

// HumanCaused reports whether a human session was found behind the change.
func (a *Attribution) HumanCaused() bool {
	return a != nil && (a.Kind == "command" || a.Kind == "session")
}

// Change is one difference between two scans.
type Change struct {
	Type   string       `json:"type"` // added, removed, changed
	Entity Entity       `json:"entity"`
	Before *Entity      `json:"before,omitempty"`
	Attr   *Attribution `json:"attribution,omitempty"`
	Time   time.Time    `json:"time"`
}

// Event is a stored change, as shown on the timeline.
type Event struct {
	ID    int64             `json:"id"`
	Time  time.Time         `json:"time"`
	Type  string            `json:"type"`
	Key   string            `json:"key"`
	Kind  string            `json:"kind"`
	Label string            `json:"label"`
	Attrs map[string]string `json:"attrs,omitempty"`
	Attr  *Attribution      `json:"attribution,omitempty"`
}

// Finding is produced by the engine: a new entity or a risk signal.
type Finding struct {
	Key      string       `json:"key"`  // dedupe key
	Rule     string       `json:"rule"` // "new", "changed", "missing", or a risk rule id
	Severity Severity     `json:"severity"`
	Title    string       `json:"title"`
	Detail   string       `json:"detail"`
	Entity   Entity       `json:"entity"`
	Attr     *Attribution `json:"attribution,omitempty"`
}

// Alert statuses.
const (
	StatusOpen     = "open"
	StatusApproved = "approved"
	StatusRejected = "rejected"
	StatusSnoozed  = "snoozed"
)

// Alert is a finding in the inbox.
type Alert struct {
	ID          int64        `json:"id"`
	Key         string       `json:"key"`
	Rule        string       `json:"rule"`
	Severity    Severity     `json:"severity"`
	Title       string       `json:"title"`
	Detail      string       `json:"detail"`
	Entity      Entity       `json:"entity"`
	Attr        *Attribution `json:"attribution,omitempty"`
	Fix         *Fix         `json:"fix,omitempty"`
	Status      string       `json:"status"`
	Note        string       `json:"note,omitempty"`
	DecidedBy   string       `json:"decided_by,omitempty"`
	FirstSeen   time.Time    `json:"first_seen"`
	LastSeen    time.Time    `json:"last_seen"`
	Count       int          `json:"count"`
	SnoozeUntil *time.Time   `json:"snooze_until,omitempty"`
}

// Fix is a suggested undo command. Ghostline never runs it.
type Fix struct {
	Summary  string   `json:"summary"`
	Commands []string `json:"commands"`
	Warning  string   `json:"warning,omitempty"`
}

// Command is one captured terminal command.
type Command struct {
	ID        int64      `json:"id"`
	Start     time.Time  `json:"start"`
	End       *time.Time `json:"end,omitempty"`
	UID       int        `json:"uid"`
	User      string     `json:"user"`
	LoginUser string     `json:"login_user"`
	SessionID int64      `json:"session_id"`
	ShellPID  int        `json:"shell_pid"`
	TTY       string     `json:"tty"`
	SSHFrom   string     `json:"ssh_from,omitempty"`
	Cwd       string     `json:"cwd"`
	Cmd       string     `json:"cmd"`
	Exit      *int       `json:"exit,omitempty"`
	Noise     bool       `json:"noise"`
	Masked    bool       `json:"masked"`
	Shell     string     `json:"shell"`
}

// FileDiff is a before/after record of a watched file.
type FileDiff struct {
	ID     int64        `json:"id"`
	Time   time.Time    `json:"time"`
	Path   string       `json:"path"`
	Before string       `json:"before"`
	After  string       `json:"after"`
	Diff   string       `json:"diff"`
	Attr   *Attribution `json:"attribution,omitempty"`
}

// Runbook is a saved, ordered list of commands with notes.
type Runbook struct {
	ID      int64         `json:"id"`
	Title   string        `json:"title"`
	Summary string        `json:"summary"`
	Created time.Time     `json:"created"`
	Steps   []RunbookStep `json:"steps"`
}

// RunbookStep is one step of a runbook.
type RunbookStep struct {
	Title string `json:"title"`
	Note  string `json:"note,omitempty"`
	Cmd   string `json:"cmd"`
	Cwd   string `json:"cwd,omitempty"`
	User  string `json:"user,omitempty"`
}
