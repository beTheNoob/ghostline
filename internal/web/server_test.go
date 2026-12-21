package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DhruvP2205/ghostline/internal/engine"
	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/store"
)

type staticCollector struct{ raw model.Raw }

func (c staticCollector) Collect() *model.Raw { r := c.raw; r.Time = time.Now(); return &r }

func setup(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "gl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.SetLearnUntil(time.Now().Add(-time.Second)) // not learning: everything is new
	col := staticCollector{raw: model.Raw{
		Processes: []model.Process{{PID: 1, Comm: "systemd", NetNS: 1}, {PID: 50, PPID: 1, Comm: "redis-server", Exe: "/usr/bin/redis-server", NetNS: 1, LoginUID: -1, SessionID: -1}},
		Sockets:   []model.Socket{{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 6379, State: "LISTEN", PID: 50, NetNS: 1}},
	}}
	e := engine.New(st, col, nil)
	e.Graph.MinAge = 0
	if err := e.Scan(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&Server{Engine: e, Store: st, Token: "tok", Host: "h"}).Handler())
	t.Cleanup(srv.Close)
	return srv, st
}

func do(t *testing.T, method, url, token string, body any) (*http.Response, []byte) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, url, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("X-Ghostline", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func TestAPI(t *testing.T) {
	srv, st := setup(t)
	// The page itself is public; the API needs the token.
	if r, b := do(t, "GET", srv.URL+"/", "", nil); r.StatusCode != 200 || !strings.Contains(string(b), "Ghostline") {
		t.Fatalf("index: %d", r.StatusCode)
	}
	if r, _ := do(t, "GET", srv.URL+"/api/alerts", "", nil); r.StatusCode != 401 {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r, _ := do(t, "GET", srv.URL+"/api/alerts", "wrong", nil); r.StatusCode != 401 {
		t.Fatalf("wrong token: %d", r.StatusCode)
	}
	r, b := do(t, "GET", srv.URL+"/api/map", "tok", nil)
	if r.StatusCode != 200 || !strings.Contains(string(b), "redis-server") {
		t.Fatalf("map: %d %s", r.StatusCode, b)
	}
	if !strings.Contains(string(b), `"hints"`) || !strings.Contains(string(b), "Database or cache") {
		t.Errorf("map hints missing: %s", b)
	}
	r, b = do(t, "GET", srv.URL+"/api/explain?key=app:redis-server", "tok", nil)
	if r.StatusCode != 200 || !strings.Contains(string(b), "Redis in-memory database") {
		t.Errorf("explain: %d %s", r.StatusCode, b)
	}
	if r, _ := do(t, "GET", srv.URL+"/api/explain?key=app:nope", "tok", nil); r.StatusCode != 404 {
		t.Errorf("explain of a missing app: %d", r.StatusCode)
	}
	var alerts []model.Alert
	_, b = do(t, "GET", srv.URL+"/api/alerts?status=open", "tok", nil)
	json.Unmarshal(b, &alerts)
	var port *model.Alert
	for i := range alerts {
		if alerts[i].Entity.Kind == model.KindListener && alerts[i].Rule == "new" {
			port = &alerts[i]
		}
	}
	if port == nil {
		t.Fatalf("no new-port alert in %s", b)
	}
	// Writes without our header are refused (CSRF guard).
	req, _ := http.NewRequest("POST", srv.URL+"/api/alerts/1/approve", nil)
	req.Header.Set("Authorization", "Bearer tok")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Errorf("POST without X-Ghostline: %d", resp.StatusCode)
	}
	r, b = do(t, "POST", srv.URL+"/api/alerts/"+itoa(port.ID)+"/approve", "tok", map[string]string{"scope": "app", "for": "7d", "note": "cache"})
	if r.StatusCode != 200 {
		t.Fatalf("approve: %d %s", r.StatusCode, b)
	}
	base, _ := st.Baseline()
	if e, ok := base["listen:redis-server:*"]; !ok || e.Note != "cache" || e.Expires == nil || time.Until(*e.Expires) < 6*24*time.Hour {
		t.Errorf("approval not stored with scope and expiry: %+v", e)
	}
	if r, _ := do(t, "POST", srv.URL+"/api/alerts/"+itoa(port.ID)+"/explode", "tok", nil); r.StatusCode != 400 {
		t.Errorf("unknown action: %d", r.StatusCode)
	}
	// Runbooks round trip.
	c := &model.Command{Start: time.Now(), User: "root", Cmd: "systemctl restart redis", Cwd: "/"}
	st.AddCommand(c)
	r, b = do(t, "POST", srv.URL+"/api/runbooks", "tok", map[string]any{"title": "Restart cache", "command_ids": []int64{c.ID}})
	var rb model.Runbook
	json.Unmarshal(b, &rb)
	if r.StatusCode != 200 || len(rb.Steps) != 1 {
		t.Fatalf("create runbook: %d %s", r.StatusCode, b)
	}
	_, b = do(t, "GET", srv.URL+"/api/runbooks/"+itoa(rb.ID)+"/export?format=sh", "tok", nil)
	if !strings.Contains(string(b), "systemctl restart redis") {
		t.Errorf("export: %s", b)
	}
	for _, p := range []string{"/api/status", "/api/timeline?since=1h", "/api/snapshots", "/api/rules", "/api/node?key=app:redis-server", "/api/baseline"} {
		if r, b := do(t, "GET", srv.URL+p, "tok", nil); r.StatusCode != 200 {
			t.Errorf("%s: %d %s", p, r.StatusCode, b)
		}
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestParseFor(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "90m": 90 * time.Minute, "": 0} {
		if got, err := ParseFor(in); err != nil || got != want {
			t.Errorf("ParseFor(%q) = %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"soon", "-5h", "0", "0s", "-1d", "99999999h", "99999d", "d", "1.5d"} {
		if _, err := ParseFor(bad); err == nil {
			t.Errorf("ParseFor(%q) should fail", bad)
		}
	}
}

// TestHostileInput checks that malformed requests are refused with a 4xx and
// change nothing, instead of being read as "no options".
func TestHostileInput(t *testing.T) {
	srv, _ := setup(t)
	raw := func(method, path, body string) int {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok")
		req.Header.Set("X-Ghostline", "1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	cases := []struct {
		method, path, body string
		want               int
	}{
		{"GET", "/api/map?at=banana", "", 400},
		{"GET", "/api/timeline?since=banana", "", 400},
		{"GET", "/api/timeline?until=-5h", "", 400},
		{"GET", "/api/commands?since=banana", "", 400},
		{"GET", "/api/commands?session=abc", "", 400},
		{"GET", "/api/diffs?since=banana", "", 400},
		{"GET", "/api/alerts/abc", "", 400},
		{"GET", "/api/diffs/abc", "", 400},
		{"GET", "/api/runbooks/99999", "", 404},
		{"POST", "/api/alerts/99999/approve", "", 404},
		{"POST", "/api/alerts/1/approve", "{not json", 400},
		{"POST", "/api/alerts/1/approve", `{"scope":"nonsense"}`, 400},
		{"POST", "/api/alerts/1/snooze", `{"for":"-5h"}`, 400},
		{"POST", "/api/alerts/1/approve", strings.Repeat("a", 1<<17), 400},
		{"POST", "/api/runbooks", `{"title":"empty"}`, 400},
		{"POST", "/api/runbooks", `{bad`, 400},
		{"PUT", "/api/runbooks/99999", `{"title":"t"}`, 404},
		{"DELETE", "/api/runbooks/99999", "", 404},
	}
	for _, c := range cases {
		if got := raw(c.method, c.path, c.body); got != c.want {
			t.Errorf("%s %s %.30q: got %d, want %d", c.method, c.path, c.body, got, c.want)
		}
	}
	// Nothing above may have decided an alert.
	_, b := do(t, "GET", srv.URL+"/api/alerts?status=approved", "tok", nil)
	if strings.Contains(string(b), `"status":"approved"`) {
		t.Errorf("a refused request approved an alert: %s", b)
	}
	// The client cannot choose who the decision is recorded as.
	if got := raw("POST", "/api/alerts/1/approve", `{"by":"alice","for":"forever"}`); got != 400 {
		t.Errorf("approve with bad for: got %d, want 400", got)
	}
	if got := raw("POST", "/api/alerts/1/approve", `{"by":"alice","note":"ok"}`); got != 200 {
		t.Fatalf("approve: got %d, want 200", got)
	}
	_, b = do(t, "GET", srv.URL+"/api/alerts/1", "tok", nil)
	if strings.Contains(string(b), "alice") || !strings.Contains(string(b), "dashboard (") {
		t.Errorf("decider should be set by the server, got %s", b)
	}
}
