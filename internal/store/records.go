package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
)

// ---- commands ----

const cmdCols = `id,start,end,uid,user,login_user,session_id,shell_pid,tty,ssh_from,cwd,cmd,exit,noise,masked,shell`

func scanCommand(sc interface{ Scan(...any) error }) (*model.Command, error) {
	var c model.Command
	var start int64
	var end, exit sql.NullInt64
	var user, login, tty, ssh, cwd, shell sql.NullString
	if err := sc.Scan(&c.ID, &start, &end, &c.UID, &user, &login, &c.SessionID, &c.ShellPID, &tty, &ssh,
		&cwd, &c.Cmd, &exit, &c.Noise, &c.Masked, &shell); err != nil {
		return nil, err
	}
	c.Start = fromMS(start)
	if end.Valid {
		t := fromMS(end.Int64)
		c.End = &t
	}
	if exit.Valid {
		x := int(exit.Int64)
		c.Exit = &x
	}
	c.User, c.LoginUser, c.TTY, c.SSHFrom, c.Cwd, c.Shell = user.String, login.String, tty.String, ssh.String, cwd.String, shell.String
	return &c, nil
}

// AddCommand stores a started command and sets its ID.
func (s *Store) AddCommand(c *model.Command) error {
	var end, exit any
	if c.End != nil {
		end = ms(*c.End)
	}
	if c.Exit != nil {
		exit = *c.Exit
	}
	res, err := s.DB.Exec(`INSERT INTO commands(start,end,uid,user,login_user,session_id,shell_pid,tty,ssh_from,cwd,cmd,exit,noise,masked,shell)
	  VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, ms(c.Start), end, c.UID, c.User, c.LoginUser, c.SessionID, c.ShellPID,
		c.TTY, c.SSHFrom, c.Cwd, c.Cmd, exit, c.Noise, c.Masked, c.Shell)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	return nil
}

// FinishCommand sets the end time and exit code of the latest open command of
// a shell.
func (s *Store) FinishCommand(uid, shellPID int, end time.Time, exit int) (int64, error) {
	var id int64
	err := s.DB.QueryRow(`SELECT id FROM commands WHERE uid=? AND shell_pid=? AND end IS NULL ORDER BY start DESC LIMIT 1`,
		uid, shellPID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	_, err = s.DB.Exec(`UPDATE commands SET end=?, exit=? WHERE id=?`, ms(end), exit, id)
	return id, err
}

// CommandFilter narrows ListCommands.
type CommandFilter struct {
	Since, Until time.Time
	User         string
	SessionID    int64
	ShellPID     int
	IncludeNoise bool
	Search       string
	IDs          []int64
	Limit        int
	Asc          bool
}

// Commands lists captured commands.
func (s *Store) Commands(f CommandFilter) ([]*model.Command, error) {
	q := `SELECT ` + cmdCols + ` FROM commands WHERE 1=1`
	var args []any
	if !f.Since.IsZero() {
		q += ` AND start>=?`
		args = append(args, ms(f.Since))
	}
	if !f.Until.IsZero() {
		q += ` AND start<=?`
		args = append(args, ms(f.Until))
	}
	if f.User != "" {
		q += ` AND (user=? OR login_user=?)`
		args = append(args, f.User, f.User)
	}
	if f.SessionID != 0 {
		q += ` AND session_id=?`
		args = append(args, f.SessionID)
	}
	if f.ShellPID != 0 {
		q += ` AND shell_pid=?`
		args = append(args, f.ShellPID)
	}
	if !f.IncludeNoise {
		q += ` AND noise=0`
	}
	if f.Search != "" {
		q += ` AND cmd LIKE ?`
		args = append(args, "%"+f.Search+"%")
	}
	if len(f.IDs) > 0 {
		q += ` AND id IN (` + strings.TrimSuffix(strings.Repeat("?,", len(f.IDs)), ",") + `)`
		for _, id := range f.IDs {
			args = append(args, id)
		}
	}
	if f.Asc {
		q += ` ORDER BY start ASC, id ASC`
	} else {
		q += ` ORDER BY start DESC, id DESC`
	}
	if f.Limit <= 0 {
		f.Limit = 500
	}
	q += ` LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Command
	for rows.Next() {
		c, err := scanCommand(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Command returns one command.
func (s *Store) Command(id int64) (*model.Command, error) {
	c, err := scanCommand(s.DB.QueryRow(`SELECT `+cmdCols+` FROM commands WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("command %d not found", id)
	}
	return c, err
}

// CommandsRunningAt returns commands (including noise) that were running at t,
// allowing slack after the end and before the start.
func (s *Store) CommandsRunningAt(t time.Time, before, after time.Duration) ([]*model.Command, error) {
	rows, err := s.DB.Query(`SELECT `+cmdCols+` FROM commands WHERE start<=? AND (end IS NULL OR end>=?) AND start>=?
	  ORDER BY start DESC LIMIT 50`, ms(t.Add(before)), ms(t.Add(-after)), ms(t.Add(-24*time.Hour)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Command
	for rows.Next() {
		c, err := scanCommand(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- file diffs ----

// AddFileDiff stores a diff.
func (s *Store) AddFileDiff(d *model.FileDiff) error {
	attr := ""
	if d.Attr != nil {
		attr = jsonStr(d.Attr)
	}
	res, err := s.DB.Exec(`INSERT INTO filediffs(ts,path,before,after,diff,attr) VALUES(?,?,?,?,?,?)`,
		ms(d.Time), d.Path, d.Before, d.After, d.Diff, attr)
	if err != nil {
		return err
	}
	d.ID, _ = res.LastInsertId()
	return nil
}

// FileDiffs lists diffs, newest first (without full before/after bodies when brief).
func (s *Store) FileDiffs(since time.Time, path string, limit int) ([]*model.FileDiff, error) {
	if limit <= 0 {
		limit = 200
	}
	q := `SELECT id,ts,path,before,after,diff,attr FROM filediffs WHERE ts>=?`
	args := []any{ms(since)}
	if path != "" {
		q += ` AND path=?`
		args = append(args, path)
	}
	q += ` ORDER BY ts DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.FileDiff
	for rows.Next() {
		d, err := scanDiff(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func scanDiff(sc interface{ Scan(...any) error }) (*model.FileDiff, error) {
	var d model.FileDiff
	var ts int64
	var attr sql.NullString
	if err := sc.Scan(&d.ID, &ts, &d.Path, &d.Before, &d.After, &d.Diff, &attr); err != nil {
		return nil, err
	}
	d.Time = fromMS(ts)
	if attr.String != "" {
		d.Attr = &model.Attribution{}
		_ = json.Unmarshal([]byte(attr.String), d.Attr)
	}
	return &d, nil
}

// FileDiff returns one diff.
func (s *Store) FileDiff(id int64) (*model.FileDiff, error) {
	d, err := scanDiff(s.DB.QueryRow(`SELECT id,ts,path,before,after,diff,attr FROM filediffs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("diff %d not found", id)
	}
	return d, err
}

// CachedFile returns the last stored content of a watched file.
func (s *Store) CachedFile(path string) ([]byte, bool) {
	var b []byte
	err := s.DB.QueryRow(`SELECT content FROM filecache WHERE path=?`, path).Scan(&b)
	return b, err == nil
}

// CacheFile stores the content of a watched file.
func (s *Store) CacheFile(path string, content []byte) error {
	_, err := s.DB.Exec(`INSERT INTO filecache(path,content,ts) VALUES(?,?,?) ON CONFLICT(path) DO UPDATE SET content=excluded.content, ts=excluded.ts`,
		path, content, ms(time.Now()))
	return err
}

// ---- runbooks ----

// SaveRunbook inserts or updates a runbook.
func (s *Store) SaveRunbook(r *model.Runbook) error {
	if r.Created.IsZero() {
		r.Created = time.Now()
	}
	if r.ID == 0 {
		res, err := s.DB.Exec(`INSERT INTO runbooks(title,summary,created,steps) VALUES(?,?,?,?)`, r.Title, r.Summary, ms(r.Created), jsonStr(r.Steps))
		if err != nil {
			return err
		}
		r.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := s.DB.Exec(`UPDATE runbooks SET title=?, summary=?, steps=? WHERE id=?`, r.Title, r.Summary, jsonStr(r.Steps), r.ID)
	return err
}

// Runbooks lists runbooks.
func (s *Store) Runbooks() ([]*model.Runbook, error) {
	rows, err := s.DB.Query(`SELECT id,title,summary,created,steps FROM runbooks ORDER BY created DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Runbook
	for rows.Next() {
		r, err := scanRunbook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanRunbook(sc interface{ Scan(...any) error }) (*model.Runbook, error) {
	var r model.Runbook
	var created int64
	var steps, summary sql.NullString
	if err := sc.Scan(&r.ID, &r.Title, &summary, &created, &steps); err != nil {
		return nil, err
	}
	r.Summary = summary.String
	r.Created = fromMS(created)
	_ = json.Unmarshal([]byte(steps.String), &r.Steps)
	return &r, nil
}

// Runbook returns one runbook.
func (s *Store) Runbook(id int64) (*model.Runbook, error) {
	r, err := scanRunbook(s.DB.QueryRow(`SELECT id,title,summary,created,steps FROM runbooks WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("runbook %d not found", id)
	}
	return r, err
}

// DeleteRunbook removes a runbook.
func (s *Store) DeleteRunbook(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM runbooks WHERE id=?`, id)
	return err
}

// Description is what a person wrote about a program, so the next person
// who sees it knows what it is. Key is "app:<name>" or "path:<file>".
type Description struct {
	Key  string    `json:"key"`
	Text string    `json:"text"`
	By   string    `json:"by,omitempty"`
	At   time.Time `json:"at"`
}

// SetDescription saves (or, with empty text, deletes) a description.
func (s *Store) SetDescription(key, text, by string) error {
	text = strings.TrimSpace(text)
	var err error
	if text == "" {
		_, err = s.DB.Exec(`DELETE FROM descriptions WHERE key=?`, key)
	} else {
		_, err = s.DB.Exec(`INSERT INTO descriptions (key, text, author, ts) VALUES (?,?,?,?)
		ON CONFLICT(key) DO UPDATE SET text=excluded.text, author=excluded.author, ts=excluded.ts`, key, text, by, time.Now().UnixMilli())
	}
	if err != nil {
		return err
	}
	return s.Audit("description", key, map[string]string{"text": text, "by": by})
}

// FindDescription returns the first description found for keys, in order.
func (s *Store) FindDescription(keys ...string) (*Description, bool) {
	for _, k := range keys {
		if k == "" {
			continue
		}
		var d Description
		var ts int64
		err := s.DB.QueryRow(`SELECT key, text, COALESCE(author,''), COALESCE(ts,0) FROM descriptions WHERE key=?`, k).Scan(&d.Key, &d.Text, &d.By, &ts)
		if err == nil {
			d.At = time.UnixMilli(ts)
			return &d, true
		}
	}
	return nil, false
}

// Descriptions lists every saved description.
func (s *Store) Descriptions() ([]Description, error) {
	rows, err := s.DB.Query(`SELECT key, text, COALESCE(author,''), COALESCE(ts,0) FROM descriptions ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Description
	for rows.Next() {
		var d Description
		var ts int64
		if err := rows.Scan(&d.Key, &d.Text, &d.By, &ts); err != nil {
			return out, err
		}
		d.At = time.UnixMilli(ts)
		out = append(out, d)
	}
	return out, rows.Err()
}
