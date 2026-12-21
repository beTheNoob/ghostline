// Package config loads /etc/ghostline/config.json. Every field is optional.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Default paths.
const (
	DefaultPath = "/etc/ghostline/config.json"
	DefaultDB   = "/var/lib/ghostline/ghostline.db"
)

// Duration is a time.Duration that reads "24h" or "10m" from JSON.
type Duration struct{ time.Duration }

// MarshalJSON writes "24h0m0s".
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// UnmarshalJSON accepts a string or a number of seconds.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v, err := time.ParseDuration(s)
		d.Duration = v
		return err
	}
	var n float64
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	d.Duration = time.Duration(n * float64(time.Second))
	return nil
}

// SMTP configures email alerts.
type SMTP struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
	// TLS is "starttls" (default when the server offers it), "tls" (port 465) or "none".
	TLS string `json:"tls,omitempty"`
}

// Webhook configures one HTTP endpoint.
type Webhook struct {
	Name    string            `json:"name,omitempty"`
	URL     string            `json:"url"`
	Format  string            `json:"format,omitempty"` // json (default), slack, discord
	Secret  string            `json:"secret,omitempty"` // HMAC-SHA256 signing key
	Headers map[string]string `json:"headers,omitempty"`
}

// Config is the whole file.
type Config struct {
	DB           string    `json:"db"`
	Listen       string    `json:"listen"` // dashboard address
	Token        string    `json:"token"`  // dashboard access token
	PollInterval Duration  `json:"poll_interval"`
	LearnFor     Duration  `json:"learn_for"`
	History      Duration  `json:"history"` // how long to keep snapshots and commands
	WatchFiles   []string  `json:"watch_files"`
	IgnoreApps   []string  `json:"ignore_apps,omitempty"`
	BadIPs       []string  `json:"bad_ips,omitempty"` // IPs or CIDRs
	BadIPsFile   string    `json:"bad_ips_file,omitempty"`
	EBPF         string    `json:"ebpf"` // auto, on, off
	NotifyMin    string    `json:"notify_min_severity"`
	SMTP         *SMTP     `json:"smtp,omitempty"`
	Webhooks     []Webhook `json:"webhooks,omitempty"`
	DashboardURL string    `json:"dashboard_url,omitempty"` // used in notification links
	// Descriptions are your team's words for programs Ghostline cannot know,
	// keyed by app name ("backup-agent") or file path ("/opt/acme/sync.py").
	Descriptions map[string]string `json:"descriptions,omitempty"`
	// HeartbeatURL is fetched every HeartbeatEvery while the agent runs
	// (healthchecks.io, Uptime Kuma "push", Better Stack heartbeats...).
	// If the pings stop, that service alerts you, even when the agent was
	// killed with no chance to say so.
	HeartbeatURL   string   `json:"heartbeat_url,omitempty"`
	HeartbeatEvery Duration `json:"heartbeat_every,omitempty"`
}

// Default returns the built-in defaults.
func Default() *Config {
	return &Config{
		DB:           DefaultDB,
		Listen:       "127.0.0.1:7717",
		PollInterval: Duration{2 * time.Second},
		LearnFor:     Duration{24 * time.Hour},
		History:      Duration{7 * 24 * time.Hour},
		EBPF:         "auto",
		NotifyMin:    "warning",
		WatchFiles: []string{
			"/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh/sshd_config",
			"/etc/crontab", "/etc/cron.d", "/var/spool/cron/crontabs", "/etc/crontabs",
			"/etc/nginx", "/etc/systemd/system", "/etc/hosts", "/etc/ld.so.preload",
		},
	}
}

// Load reads path over the defaults. A missing file is not an error.
func Load(path string) (*Config, error) {
	c := Default()
	if path == "" {
		path = DefaultPath
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.PollInterval.Duration < 500*time.Millisecond {
		c.PollInterval.Duration = 500 * time.Millisecond
	}
	return c, nil
}

// Save writes the config with mode 0600 (it may hold SMTP passwords).
func (c *Config) Save(path string) error {
	if path == "" {
		path = DefaultPath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
