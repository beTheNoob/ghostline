// Package store persists Ghostline state in a single SQLite file (pure Go
// driver, so the binary stays static).
package store

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
	_ "modernc.org/sqlite"
)

// Store wraps the database.
type Store struct {
	DB *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS baseline (
  key TEXT PRIMARY KEY, kind TEXT, label TEXT, status TEXT NOT NULL,
  pattern INTEGER NOT NULL DEFAULT 0, fp TEXT, note TEXT, by TEXT,
  expires INTEGER, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, rule TEXT, severity INTEGER,
  title TEXT, detail TEXT, entity TEXT, attr TEXT, fix TEXT, status TEXT, note TEXT, by TEXT,
  first_seen INTEGER, last_seen INTEGER, count INTEGER, snooze_until INTEGER);
CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status, last_seen);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, type TEXT, key TEXT, kind TEXT,
  label TEXT, attrs TEXT, attr TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS snapshots (ts INTEGER PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS commands (
  id INTEGER PRIMARY KEY AUTOINCREMENT, start INTEGER NOT NULL, end INTEGER, uid INTEGER,
  user TEXT, login_user TEXT, session_id INTEGER, shell_pid INTEGER, tty TEXT, ssh_from TEXT,
  cwd TEXT, cmd TEXT, exit INTEGER, noise INTEGER, masked INTEGER, shell TEXT);
CREATE INDEX IF NOT EXISTS commands_start ON commands(start);
CREATE INDEX IF NOT EXISTS commands_shell ON commands(shell_pid, start);
CREATE TABLE IF NOT EXISTS filediffs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, path TEXT, before TEXT, after TEXT,
  diff TEXT, attr TEXT);
CREATE TABLE IF NOT EXISTS filecache (path TEXT PRIMARY KEY, content BLOB, ts INTEGER);
CREATE TABLE IF NOT EXISTS runbooks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, summary TEXT, created INTEGER, steps TEXT);
CREATE TABLE IF NOT EXISTS descriptions (key TEXT PRIMARY KEY, text TEXT NOT NULL, author TEXT, ts INTEGER);
`

// Open opens or creates the database.
func Open(path string) (*Store, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
	}
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	if path == ":memory:" {
		dsn = "file::memory:?cache=shared&_pragma=busy_timeout(5000)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if path == ":memory:" {
		db.SetMaxOpenConns(1)
	}
	if _, err := db.Exec(schema + auditSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	if path != ":memory:" {
		_ = os.Chmod(path, 0o600)
	}
	return &Store{DB: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.DB.Close() }

func ms(t time.Time) int64     { return t.UnixMilli() }
func fromMS(n int64) time.Time { return time.UnixMilli(n) }

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ms(*t)
}

func jsonStr(v any) string {
	if v == nil {
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// ---- meta ----

// Meta reads a meta value.
func (s *Store) Meta(k string) string {
	var v string
	_ = s.DB.QueryRow(`SELECT v FROM meta WHERE k=?`, k).Scan(&v)
	return v
}

// SetMeta writes a meta value.
func (s *Store) SetMeta(k, v string) error {
	_, err := s.DB.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

// LearnUntil returns the end of the learning period (zero if never set).
func (s *Store) LearnUntil() time.Time {
	v := s.Meta("learn_until")
	if v == "" {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, v)
	return t
}

// SetLearnUntil sets the end of the learning period.
func (s *Store) SetLearnUntil(t time.Time) error {
	return s.SetMeta("learn_until", t.UTC().Format(time.RFC3339))
}

// ---- baseline ----

// Baseline statuses.
const (
	BaseLearned  = "learned"
	BaseApproved = "approved"
	BaseRejected = "rejected"
)

// BaselineEntry is one known (or explicitly rejected) entity or pattern.
type BaselineEntry struct {
	Key     string     `json:"key"`
	Kind    string     `json:"kind"`
	Label   string     `json:"label"`
	Status  string     `json:"status"`
	Pattern bool       `json:"pattern"`
	FP      string     `json:"fp"`
	Note    string     `json:"note,omitempty"`
	By      string     `json:"by,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
	Created time.Time  `json:"created"`
}

// PutBaseline inserts or replaces an entry.
func (s *Store) PutBaseline(e BaselineEntry) error {
	if e.Created.IsZero() {
		e.Created = time.Now()
	}
	_, err := s.DB.Exec(`INSERT INTO baseline(key,kind,label,status,pattern,fp,note,by,expires,created)
	  VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET kind=excluded.kind, label=excluded.label,
	  status=excluded.status, pattern=excluded.pattern, fp=excluded.fp, note=excluded.note, by=excluded.by,
	  expires=excluded.expires`,
		e.Key, e.Kind, e.Label, e.Status, e.Pattern, e.FP, e.Note, e.By, nullTime(e.Expires), ms(e.Created))
	if err != nil {
		return err
	}
	return s.Audit("baseline.put", e.Key, map[string]any{"status": e.Status, "pattern": e.Pattern, "note": e.Note, "by": e.By, "expires": nullTime(e.Expires)})
}

// PutBaselineBatch inserts many learned entries in one transaction.
func (s *Store) PutBaselineBatch(es []BaselineEntry) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO baseline(key,kind,label,status,pattern,fp,note,by,expires,created)
	  VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET fp=excluded.fp, label=excluded.label
	  WHERE baseline.status='learned'`)
	if err != nil {
		tx.Rollback()
		return err
	}
	for _, e := range es {
		if e.Created.IsZero() {
			e.Created = time.Now()
		}
		if _, err := stmt.Exec(e.Key, e.Kind, e.Label, e.Status, e.Pattern, e.FP, e.Note, e.By, nullTime(e.Expires), ms(e.Created)); err != nil {
			tx.Rollback()
			return err
		}
	}
	stmt.Close()
	if err := tx.Commit(); err != nil {
		return err
	}
	keys := make([]string, 0, len(es))
	for _, e := range es {
		keys = append(keys, e.Key)
	}
	return s.Audit("baseline.learn", fmt.Sprintf("%d entries", len(es)), keys)
}

// DeleteBaseline removes an entry.
func (s *Store) DeleteBaseline(key string) error {
	if _, err := s.DB.Exec(`DELETE FROM baseline WHERE key=?`, key); err != nil {
		return err
	}
	return s.Audit("baseline.delete", key, nil)
}

// Baseline loads all entries, dropping expired approvals.
func (s *Store) Baseline() (map[string]BaselineEntry, error) {
	now := ms(time.Now())
	_, _ = s.DB.Exec(`DELETE FROM baseline WHERE expires IS NOT NULL AND expires < ?`, now)
	rows, err := s.DB.Query(`SELECT key,kind,label,status,pattern,fp,note,by,expires,created FROM baseline`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]BaselineEntry{}
	for rows.Next() {
		var e BaselineEntry
		var kind, label, fp, note, by sql.NullString
		var exp sql.NullInt64
		var created int64
		if err := rows.Scan(&e.Key, &kind, &label, &e.Status, &e.Pattern, &fp, &note, &by, &exp, &created); err != nil {
			return nil, err
		}
		e.Kind, e.Label, e.FP, e.Note, e.By = kind.String, label.String, fp.String, note.String, by.String
		if exp.Valid {
			t := fromMS(exp.Int64)
			e.Expires = &t
		}
		e.Created = fromMS(created)
		out[e.Key] = e
	}
	return out, rows.Err()
}

// BaselineCount returns the number of entries.
func (s *Store) BaselineCount() int {
	var n int
	_ = s.DB.QueryRow(`SELECT COUNT(*) FROM baseline`).Scan(&n)
	return n
}

// ---- alerts ----

const alertCols = `id,key,rule,severity,title,detail,entity,attr,fix,status,note,by,first_seen,last_seen,count,snooze_until`

func scanAlert(sc interface{ Scan(...any) error }) (*model.Alert, error) {
	var a model.Alert
	var entity, attr, fix, note, by, rule, title, detail sql.NullString
	var first, last int64
	var snooze sql.NullInt64
	var sev int
	if err := sc.Scan(&a.ID, &a.Key, &rule, &sev, &title, &detail, &entity, &attr, &fix, &a.Status,
		&note, &by, &first, &last, &a.Count, &snooze); err != nil {
		return nil, err
	}
	a.Rule, a.Title, a.Detail, a.Note, a.DecidedBy = rule.String, title.String, detail.String, note.String, by.String
	a.Severity = model.Severity(sev)
	_ = json.Unmarshal([]byte(entity.String), &a.Entity)
	if attr.String != "" {
		a.Attr = &model.Attribution{}
		_ = json.Unmarshal([]byte(attr.String), a.Attr)
	}
	if fix.String != "" {
		a.Fix = &model.Fix{}
		_ = json.Unmarshal([]byte(fix.String), a.Fix)
	}
	a.FirstSeen, a.LastSeen = fromMS(first), fromMS(last)
	if snooze.Valid {
		t := fromMS(snooze.Int64)
		a.SnoozeUntil = &t
	}
	return &a, nil
}

// AlertByKey finds an alert by its dedupe key.
func (s *Store) AlertByKey(key string) (*model.Alert, error) {
	a, err := scanAlert(s.DB.QueryRow(`SELECT `+alertCols+` FROM alerts WHERE key=?`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

// Alert finds an alert by id.
func (s *Store) Alert(id int64) (*model.Alert, error) {
	a, err := scanAlert(s.DB.QueryRow(`SELECT `+alertCols+` FROM alerts WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("alert %d not found", id)
	}
	return a, err
}

// SaveAlert inserts (ID==0) or updates an alert.
func (s *Store) SaveAlert(a *model.Alert) error {
	var snooze any
	if a.SnoozeUntil != nil {
		snooze = ms(*a.SnoozeUntil)
	}
	attr := ""
	if a.Attr != nil {
		attr = jsonStr(a.Attr)
	}
	fix := ""
	if a.Fix != nil {
		fix = jsonStr(a.Fix)
	}
	if a.ID == 0 {
		res, err := s.DB.Exec(`INSERT INTO alerts(key,rule,severity,title,detail,entity,attr,fix,status,note,by,first_seen,last_seen,count,snooze_until)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, a.Key, a.Rule, int(a.Severity), a.Title, a.Detail, jsonStr(a.Entity),
			attr, fix, a.Status, a.Note, a.DecidedBy, ms(a.FirstSeen), ms(a.LastSeen), a.Count, snooze)
		if err != nil {
			return err
		}
		a.ID, _ = res.LastInsertId()
		return s.auditAlert(a)
	}
	_, err := s.DB.Exec(`UPDATE alerts SET rule=?,severity=?,title=?,detail=?,entity=?,attr=?,fix=?,status=?,note=?,by=?,
	  first_seen=?,last_seen=?,count=?,snooze_until=? WHERE id=?`, a.Rule, int(a.Severity), a.Title, a.Detail,
		jsonStr(a.Entity), attr, fix, a.Status, a.Note, a.DecidedBy, ms(a.FirstSeen), ms(a.LastSeen), a.Count, snooze, a.ID)
	if err != nil {
		return err
	}
	return s.auditAlert(a)
}

// auditAlert records the parts of an alert someone would want to rewrite
// later: what it was, how bad, its state, who decided and who caused it.
func (s *Store) auditAlert(a *model.Alert) error {
	who := ""
	if a.Attr != nil {
		who = a.Attr.Summary
	}
	return s.Audit("alert", a.Key, map[string]any{
		"id": a.ID, "rule": a.Rule, "severity": a.Severity.String(), "title": a.Title, "status": a.Status,
		"note": a.Note, "decided_by": a.DecidedBy, "count": a.Count, "who": who,
	})
}

// Alerts lists alerts, newest first. status "" means all.
func (s *Store) Alerts(status string, limit int) ([]*model.Alert, error) {
	if limit <= 0 {
		limit = 500
	}
	q := `SELECT ` + alertCols + ` FROM alerts`
	args := []any{}
	if status != "" {
		q += ` WHERE status=?`
		args = append(args, status)
	}
	q += ` ORDER BY last_seen DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// WakeSnoozed reopens snoozed alerts whose time is up and returns them.
func (s *Store) WakeSnoozed(now time.Time) ([]*model.Alert, error) {
	rows, err := s.DB.Query(`SELECT `+alertCols+` FROM alerts WHERE status='snoozed' AND snooze_until <= ?`, ms(now))
	if err != nil {
		return nil, err
	}
	var woke []*model.Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err == nil {
			woke = append(woke, a)
		}
	}
	rows.Close()
	for _, a := range woke {
		a.Status, a.SnoozeUntil = model.StatusOpen, nil
		if err := s.SaveAlert(a); err != nil {
			return nil, err
		}
	}
	return woke, nil
}

// AlertCounts returns open alert counts by severity.
func (s *Store) AlertCounts() map[string]int {
	out := map[string]int{"info": 0, "warning": 0, "critical": 0, "open": 0}
	rows, err := s.DB.Query(`SELECT severity, COUNT(*) FROM alerts WHERE status='open' GROUP BY severity`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var sev, n int
		if rows.Scan(&sev, &n) == nil {
			out[model.Severity(sev).String()] = n
			out["open"] += n
		}
	}
	return out
}

// ---- events ----

// AddEvents stores changes as timeline events.
func (s *Store) AddEvents(changes []model.Change) error {
	if len(changes) == 0 {
		return nil
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	for _, c := range changes {
		attr := ""
		if c.Attr != nil {
			attr = jsonStr(c.Attr)
		}
		if _, err := tx.Exec(`INSERT INTO events(ts,type,key,kind,label,attrs,attr) VALUES(?,?,?,?,?,?,?)`,
			ms(c.Time), c.Type, c.Entity.Key, c.Entity.Kind, c.Entity.Label, jsonStr(c.Entity.Attrs), attr); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// Events lists events in [since, until], newest first. key filters by entity key prefix.
func (s *Store) Events(since, until time.Time, key string, limit int) ([]model.Event, error) {
	if limit <= 0 {
		limit = 500
	}
	if until.IsZero() {
		until = time.Now().Add(time.Hour)
	}
	q := `SELECT id,ts,type,key,kind,label,attrs,attr FROM events WHERE ts>=? AND ts<=?`
	args := []any{ms(since), ms(until)}
	if strings.HasPrefix(key, "app:") {
		k := strings.TrimPrefix(key, "app:")
		q += ` AND (key=? OR key LIKE ? OR key LIKE ? OR key LIKE ? OR key LIKE ?)`
		args = append(args, key, "listen:"+k+":%", "out:"+k+"->%", "edge:"+k+"->%", "edge:%->"+k+":%")
	} else if key != "" {
		q += ` AND key=?`
		args = append(args, key)
	}
	q += ` ORDER BY ts DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var e model.Event
		var ts int64
		var attrs, attr sql.NullString
		if err := rows.Scan(&e.ID, &ts, &e.Type, &e.Key, &e.Kind, &e.Label, &attrs, &attr); err != nil {
			return nil, err
		}
		e.Time = fromMS(ts)
		_ = json.Unmarshal([]byte(attrs.String), &e.Attrs)
		if attr.String != "" {
			e.Attr = &model.Attribution{}
			_ = json.Unmarshal([]byte(attr.String), e.Attr)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- snapshots (time slider) ----

// SaveSnapshot stores a gzipped JSON map.
func (s *Store) SaveSnapshot(t time.Time, v any) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		return err
	}
	zw.Close()
	_, err := s.DB.Exec(`INSERT OR REPLACE INTO snapshots(ts,data) VALUES(?,?)`, ms(t), buf.Bytes())
	return err
}

// SnapshotAt loads the latest snapshot at or before t into v. ok is false if none.
func (s *Store) SnapshotAt(t time.Time, v any) (time.Time, bool, error) {
	var ts int64
	var data []byte
	err := s.DB.QueryRow(`SELECT ts,data FROM snapshots WHERE ts<=? ORDER BY ts DESC LIMIT 1`, ms(t)).Scan(&ts, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return time.Time{}, false, err
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		return time.Time{}, false, err
	}
	return fromMS(ts), true, json.Unmarshal(raw, v)
}

// SnapshotTimes returns the timestamps of all snapshots (for slider ticks).
func (s *Store) SnapshotTimes() ([]time.Time, error) {
	rows, err := s.DB.Query(`SELECT ts FROM snapshots ORDER BY ts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []time.Time
	for rows.Next() {
		var ts int64
		if rows.Scan(&ts) == nil {
			out = append(out, fromMS(ts))
		}
	}
	return out, rows.Err()
}

// Prune deletes history older than keep.
func (s *Store) Prune(keep time.Duration) error {
	cut := ms(time.Now().Add(-keep))
	for _, q := range []string{`DELETE FROM snapshots WHERE ts<? AND ts<>(SELECT MAX(ts) FROM snapshots WHERE ts<?)`,
		`DELETE FROM events WHERE ts<?`, `DELETE FROM commands WHERE start<?`} {
		args := []any{cut}
		if strings.Count(q, "?") == 2 {
			args = append(args, cut)
		}
		if _, err := s.DB.Exec(q, args...); err != nil {
			return err
		}
	}
	return nil
}
