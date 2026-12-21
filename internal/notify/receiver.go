package notify

import (
	"bufio"
	"context"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Received is one message captured by the test receiver.
type Received struct {
	Kind    string            `json:"kind"` // webhook, email or heartbeat
	Time    time.Time         `json:"time"`
	From    string            `json:"from,omitempty"`
	To      []string          `json:"to,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body"`
	Valid   *bool             `json:"signature_valid,omitempty"`
}

// Receiver is a tiny webhook endpoint and SMTP sink for testing alert
// delivery without Slack or a mail server.
type Receiver struct {
	Secret string
	OnMsg  func(Received)

	mu   sync.Mutex
	msgs []Received
}

// Messages returns everything received so far.
func (r *Receiver) Messages() []Received {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Received(nil), r.msgs...)
}

func (r *Receiver) add(m Received) {
	r.mu.Lock()
	r.msgs = append(r.msgs, m)
	r.mu.Unlock()
	if r.OnMsg != nil {
		r.OnMsg(m)
	}
}

// ServeHTTP accepts webhook posts. GET / lists received messages as JSON;
// a GET on any other path is recorded as a heartbeat ping.
func (r *Receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodGet && req.URL.Path != "/" {
		r.add(Received{Kind: "heartbeat", Time: time.Now(), Body: req.URL.Path})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Messages())
		return
	}
	body, _ := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	m := Received{Kind: "webhook", Time: time.Now(), Body: string(body), Headers: map[string]string{}}
	for _, h := range []string{"Content-Type", "User-Agent", "X-Ghostline-Event", "X-Ghostline-Timestamp", "X-Ghostline-Signature", "X-Ghostline-Audit-Head"} {
		if v := req.Header.Get(h); v != "" {
			m.Headers[h] = v
		}
	}
	if r.Secret != "" {
		want := "sha256=" + Sign(r.Secret, req.Header.Get("X-Ghostline-Timestamp"), body)
		ok := hmac.Equal([]byte(want), []byte(req.Header.Get("X-Ghostline-Signature")))
		m.Valid = &ok
		if !ok {
			r.add(m)
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
	}
	r.add(m)
	w.WriteHeader(http.StatusNoContent)
}

// ServeSMTP runs a minimal SMTP server on l until ctx is done.
func (r *Receiver) ServeSMTP(ctx context.Context, l net.Listener) error {
	go func() { <-ctx.Done(); l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go r.smtpConn(c)
	}
}

func (r *Receiver) smtpConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	rd := bufio.NewReader(c)
	say := func(s string) { fmt.Fprintf(c, "%s\r\n", s) }
	say("220 ghostline-test-receiver ESMTP")
	var from string
	var to []string
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			say("250-ghostline-test-receiver")
			say("250-8BITMIME")
			say("250 AUTH PLAIN LOGIN")
		case strings.HasPrefix(cmd, "HELO"):
			say("250 ghostline-test-receiver")
		case strings.HasPrefix(cmd, "AUTH"):
			say("235 2.7.0 Authentication successful")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			from = addrOf(line[10:])
			to = nil
			say("250 OK")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			to = append(to, addrOf(line[8:]))
			say("250 OK")
		case cmd == "DATA":
			say("354 End data with <CR><LF>.<CR><LF>")
			var body strings.Builder
			for {
				l, err := rd.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" || l == ".\n" {
					break
				}
				l = strings.TrimPrefix(l, ".")
				body.WriteString(strings.TrimRight(l, "\r\n") + "\n")
			}
			r.add(Received{Kind: "email", Time: time.Now(), From: from, To: to, Body: body.String()})
			say("250 OK: queued")
		case cmd == "RSET" || cmd == "NOOP":
			say("250 OK")
		case cmd == "QUIT":
			say("221 Bye")
			return
		default:
			say("502 Command not implemented")
		}
	}
}

// addrOf extracts the address from "<a@b> BODY=8BITMIME".
func addrOf(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '<'); i >= 0 {
		if j := strings.IndexByte(s[i:], '>'); j > 0 {
			return s[i+1 : i+j]
		}
	}
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}
