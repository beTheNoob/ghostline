package notify

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DhruvP2205/ghostline/internal/config"
	"github.com/DhruvP2205/ghostline/internal/model"
)

func payload() Payload {
	return Payload{Event: "alert.new", Host: "web-1", Time: time.Now(), Alert: SampleAlert(), Dashboard: "http://127.0.0.1:7717"}
}

func TestWebhookSignedAndVerified(t *testing.T) {
	r := &Receiver{Secret: "s3cret"}
	srv := httptest.NewServer(r)
	defer srv.Close()
	w := &Webhook{Cfg: config.Webhook{URL: srv.URL + "/hook", Secret: "s3cret"}}
	if err := w.Send(context.Background(), payload()); err != nil {
		t.Fatal(err)
	}
	msgs := r.Messages()
	if len(msgs) != 1 || msgs[0].Valid == nil || !*msgs[0].Valid {
		t.Fatalf("receiver did not verify the signature: %+v", msgs)
	}
	var p Payload
	if err := json.Unmarshal([]byte(msgs[0].Body), &p); err != nil || p.Alert.Title != SampleAlert().Title || p.Host != "web-1" {
		t.Fatalf("payload: %v %+v", err, p)
	}
	// A wrong secret is rejected and not retried (4xx is permanent).
	bad := &Webhook{Cfg: config.Webhook{URL: srv.URL, Secret: "wrong"}}
	d := &Dispatcher{Retries: 3, Backoff: time.Millisecond}
	err := d.SendWithRetry(context.Background(), bad, payload())
	var perm *PermanentError
	if err == nil || !asPermanent(err, &perm) {
		t.Fatalf("bad signature should fail permanently, got %v", err)
	}
	if n := len(r.Messages()); n != 2 {
		t.Errorf("permanent failure was retried: %d deliveries", n)
	}
}

func TestWebhookRetriesThenSucceeds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	d := &Dispatcher{Retries: 3, Backoff: time.Millisecond}
	if err := d.SendWithRetry(context.Background(), &Webhook{Cfg: config.Webhook{URL: srv.URL}}, payload()); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Errorf("calls = %d, want 3", calls)
	}
	// Gives up after the last retry.
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }))
	defer down.Close()
	if err := d.SendWithRetry(context.Background(), &Webhook{Cfg: config.Webhook{URL: down.URL}}, payload()); err == nil || !strings.Contains(err.Error(), "after 4 attempts") {
		t.Errorf("err = %v", err)
	}
}

func TestSlackAndDiscordFormats(t *testing.T) {
	for _, f := range []string{"slack", "discord"} {
		w := &Webhook{Cfg: config.Webhook{URL: "http://x", Format: f}}
		b, err := w.Body(payload())
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatalf("%s body is not JSON: %v", f, err)
		}
		s := string(b)
		if f == "slack" && (v["text"] == nil || !strings.Contains(s, "crontab -e")) {
			t.Errorf("slack body: %s", s)
		}
		if f == "discord" && (v["embeds"] == nil || !strings.Contains(s, "Suggested fix")) {
			t.Errorf("discord body: %s", s)
		}
	}
}

func TestSMTPToReceiver(t *testing.T) {
	r := &Receiver{}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.ServeSMTP(ctx, l)
	host, port, _ := net.SplitHostPort(l.Addr().String())
	p, _ := strconv.Atoi(port)
	s := &SMTP{Cfg: config.SMTP{Host: host, Port: p, From: "ghostline@web-1", To: []string{"ops@example.com", "dj@example.com"}, TLS: "none"}}
	pl := payload()
	pl.Alert.Severity = model.SevCritical
	if err := s.Send(context.Background(), pl); err != nil {
		t.Fatal(err)
	}
	msgs := r.Messages()
	if len(msgs) != 1 {
		t.Fatalf("got %d emails", len(msgs))
	}
	m := msgs[0]
	if m.From != "ghostline@web-1" || len(m.To) != 2 {
		t.Errorf("envelope: %+v", m)
	}
	for _, want := range []string{"Subject: [Ghostline] CRITICAL on web-1", "Who:", "Suggested fix", "ghostline approve 0"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("email body missing %q:\n%s", want, m.Body)
		}
	}
}

func TestDispatcherFiltersBySeverity(t *testing.T) {
	r := &Receiver{}
	srv := httptest.NewServer(r)
	defer srv.Close()
	d := New(&config.Config{NotifyMin: "warning", Webhooks: []config.Webhook{{URL: srv.URL}}}, "h")
	d.Logf = nil
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)
	info := SampleAlert()
	info.Severity = model.SevInfo
	d.Notify("alert.new", info)
	d.Notify("alert.new", SampleAlert()) // warning
	d.Stop()
	if n := len(r.Messages()); n != 1 {
		t.Errorf("delivered %d alerts, want only the warning", n)
	}
}

type memChannel struct{ got []Payload }

func (m *memChannel) Name() string { return "mem" }
func (m *memChannel) Send(_ context.Context, p Payload) error {
	m.got = append(m.got, p)
	return nil
}

func TestDecisionNotices(t *testing.T) {
	a := SampleAlert()
	a.Status, a.DecidedBy, a.Note = "approved", "mallory over SSH from 203.0.113.9 (cli)", "backup tool"
	p := Payload{Event: DecisionEvent("approve"), Host: "web1", Time: time.Now(), Alert: a}
	if s := Subject(p); !strings.Contains(s, "APPROVED by mallory over SSH from 203.0.113.9 (cli) on web1") {
		t.Errorf("subject: %s", s)
	}
	if s := Text(p); !strings.Contains(s, "Decision: approved by mallory") || !strings.Contains(s, "Note:     backup tool") || !strings.Contains(s, "hiding activity") {
		t.Errorf("text: %s", s)
	}
	b, _ := (&Webhook{Cfg: config.Webhook{Format: "slack"}}).Body(p)
	if !strings.Contains(string(b), "Approved by mallory") {
		t.Errorf("slack: %s", b)
	}

	m := &memChannel{}
	d := &Dispatcher{Channels: []Channel{m}, MinSev: model.SevWarning, Host: "web1"}
	d.SendNow(context.Background(), "alert.rejected", a)
	low := *a
	low.Severity = model.SevInfo
	d.SendNow(context.Background(), "alert.approved", &low)
	if len(m.got) != 1 || m.got[0].Event != "alert.rejected" {
		t.Errorf("SendNow sent %+v", m.got)
	}
}

func TestReceiverHeartbeat(t *testing.T) {
	r := &Receiver{}
	srv := httptest.NewServer(r)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/hb")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	msgs := r.Messages()
	if len(msgs) != 1 || msgs[0].Kind != "heartbeat" || msgs[0].Body != "/hb" {
		t.Fatalf("got %+v", msgs)
	}
}

// Every channel carries the audit log head, so copies of it live off the box.
func TestAuditHeadTravelsWithAlerts(t *testing.T) {
	r := &Receiver{}
	srv := httptest.NewServer(r)
	defer srv.Close()
	head := "42:" + strings.Repeat("ab", 32)
	d := &Dispatcher{Retries: 1, Backoff: time.Millisecond, Host: "web-1", AuditHead: func() string { return head },
		Channels: []Channel{&Webhook{Cfg: config.Webhook{URL: srv.URL + "/hook"}}}}
	for ch, err := range d.SendNow(context.Background(), "alert.new", SampleAlert()) {
		if err != nil {
			t.Fatalf("%s: %v", ch, err)
		}
	}
	m := r.Messages()
	if len(m) != 1 || m[0].Headers["X-Ghostline-Audit-Head"] != head || !strings.Contains(m[0].Body, `"audit_head":"`+head+`"`) {
		t.Fatalf("webhook without the audit head: %+v", m)
	}
	p := Payload{Event: "alert.new", Host: "web-1", Time: time.Now(), Alert: SampleAlert(), AuditHead: head}
	if !strings.Contains(Text(p), head) || !strings.Contains(string(BuildEmail("a@x", []string{"b@x"}, p)), "X-Ghostline-Audit-Head: "+head) {
		t.Errorf("email without the audit head")
	}
	for _, f := range []string{"slack", "discord"} {
		b, _ := (&Webhook{Cfg: config.Webhook{Format: f}}).Body(p)
		if !strings.Contains(string(b), head) {
			t.Errorf("%s message without the audit head: %s", f, b)
		}
	}
}
