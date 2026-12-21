package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The audit log is an append-only, hash-chained record of everything a
// person or an attacker would want to change afterwards: each alert as it is
// raised or changes state, every approve, reject, snooze and reopen (with who
// decided), every baseline change and every team description.
//
// Each entry's hash covers the previous entry's hash, so editing, deleting or
// reordering any entry breaks every hash after it. Root can still rewrite the
// whole chain, which is why the latest "seq:hash" (the head) goes out with
// every email and webhook: a head that was sent off the box earlier must
// still be in the chain, unchanged, at the same position.

// genesis is the "previous hash" of the first entry.
const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

const auditSchema = `
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL,
  data TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
`

// AuditEntry is one link of the chain.
type AuditEntry struct {
	Seq     int64     `json:"seq"`
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"`    // alert, baseline.put, baseline.delete, description
	Subject string    `json:"subject"` // alert key, baseline key or description key
	Data    string    `json:"data"`    // JSON of the recorded state
	Prev    string    `json:"prev"`
	Hash    string    `json:"hash"`
}

// entryHash is the hash of one entry. The fields are length-prefixed so no
// two different entries can produce the same input.
func entryHash(prev string, seq, ts int64, kind, subject, data string) string {
	h := sha256.New()
	for _, f := range []string{prev, strconv.FormatInt(seq, 10), strconv.FormatInt(ts, 10), kind, subject, data} {
		fmt.Fprintf(h, "%d:%s\n", len(f), f)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Audit appends one entry. The read of the last link and the insert happen
// in one write transaction, so the agent and the CLI cannot fork the chain.
func (s *Store) Audit(kind, subject string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx := context.Background()
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	seq, prev := int64(0), genesis
	err = conn.QueryRowContext(ctx, `SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	seq++
	ts := time.Now().UnixMilli()
	hash := entryHash(prev, seq, ts, kind, subject, string(b))
	if _, err := conn.ExecContext(ctx, `INSERT INTO audit(seq,ts,kind,subject,data,prev,hash) VALUES(?,?,?,?,?,?,?)`,
		seq, ts, kind, subject, string(b), prev, hash); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	done = true
	return nil
}

// AuditHead returns the latest link as "seq:hash", or "" for an empty log.
func (s *Store) AuditHead() string {
	var seq int64
	var hash string
	if err := s.DB.QueryRow(`SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&seq, &hash); err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%s", seq, hash)
}

// AuditEntries lists entries in chain order, from seq onwards.
func (s *Store) AuditEntries(from int64, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 1 << 30
	}
	rows, err := s.DB.Query(`SELECT seq,ts,kind,subject,data,prev,hash FROM audit WHERE seq>=? ORDER BY seq LIMIT ?`, from, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.Seq, &ts, &e.Kind, &e.Subject, &e.Data, &e.Prev, &e.Hash); err != nil {
			return nil, err
		}
		e.Time = fromMS(ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditReport is the result of checking the chain.
type AuditReport struct {
	Entries  int64  `json:"entries"`
	Head     string `json:"head"`
	OK       bool   `json:"ok"`
	BrokenAt int64  `json:"broken_at,omitempty"`
	Problem  string `json:"problem,omitempty"`
}

// VerifyAudit recomputes every hash. Each anchor ("seq:hash", as sent with
// a notification) must still be in the chain, so a chain that was cut short
// or rewritten from an earlier point is caught too.
func (s *Store) VerifyAudit(anchors ...string) (AuditReport, error) {
	es, err := s.AuditEntries(1, 0)
	if err != nil {
		return AuditReport{}, err
	}
	r := AuditReport{Entries: int64(len(es)), OK: true}
	fail := func(seq int64, why string) (AuditReport, error) {
		r.OK, r.BrokenAt, r.Problem = false, seq, why
		return r, nil
	}
	prev := genesis
	for i, e := range es {
		want := int64(i + 1)
		if e.Seq != want {
			return fail(want, fmt.Sprintf("entry %d is missing (next entry is %d)", want, e.Seq))
		}
		if e.Prev != prev {
			return fail(e.Seq, "entry does not point to the entry before it")
		}
		if got := entryHash(e.Prev, e.Seq, e.Time.UnixMilli(), e.Kind, e.Subject, e.Data); got != e.Hash {
			return fail(e.Seq, "entry was changed after it was written (hash does not match)")
		}
		prev = e.Hash
	}
	if n := len(es); n > 0 {
		r.Head = fmt.Sprintf("%d:%s", es[n-1].Seq, es[n-1].Hash)
	}
	for _, a := range anchors {
		seqS, hash, ok := strings.Cut(strings.TrimSpace(a), ":")
		seq, err := strconv.ParseInt(seqS, 10, 64)
		if !ok || err != nil || seq < 1 || len(hash) != 64 {
			return r, fmt.Errorf("bad anchor %q (want seq:hash, as in the X-Ghostline-Audit-Head header)", a)
		}
		if seq > int64(len(es)) {
			return fail(seq, fmt.Sprintf("anchor %d is past the end of the log (%d entries): entries were removed", seq, len(es)))
		}
		if es[seq-1].Hash != hash {
			return fail(seq, fmt.Sprintf("anchor %d does not match: the log was rewritten from entry %d or earlier", seq, seq))
		}
	}
	return r, nil
}
