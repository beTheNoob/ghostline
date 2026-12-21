package explain

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"net/url"
	"os/exec"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite, already used by the store
)

// RPM header tags we need (from rpmtag.h).
const (
	rpmTagName       = 1000
	rpmTagSummary    = 1004
	rpmTagDirIndexes = 1116
	rpmTagBasenames  = 1117
	rpmTagDirNames   = 1118
)

// rpmPackage is what one RPM header tells us.
type rpmPackage struct {
	Name    string
	Summary string
	Files   []string
}

// readRPMSQLite reads every package from an rpmdb.sqlite file (RHEL 9,
// Fedora 33+, Rocky, Alma, Amazon Linux 2023), read-only and without rpm.
func readRPMSQLite(path string) ([]rpmPackage, error) {
	dsn := "file:" + (&url.URL{Path: path}).EscapedPath() + "?mode=ro&immutable=1"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx, "SELECT blob FROM Packages")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rpmPackage
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return out, err
		}
		if p, err := parseRPMHeader(blob); err == nil && p.Name != "" {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

// parseRPMHeader decodes an RPM header blob as stored in the rpm database:
// a count of index entries, the data size, the entries (tag, type, offset,
// count; big-endian), then the data.
func parseRPMHeader(b []byte) (rpmPackage, error) {
	var p rpmPackage
	if len(b) < 8 {
		return p, errors.New("short header")
	}
	il := int(binary.BigEndian.Uint32(b[0:4]))
	dl := int(binary.BigEndian.Uint32(b[4:8]))
	start := 8 + il*16
	if il <= 0 || il > 1<<16 || dl < 0 || start+dl > len(b) {
		return p, errors.New("bad header size")
	}
	data := b[start : start+dl]
	type entry struct{ typ, off, count int }
	want := map[int]entry{}
	for i := 0; i < il; i++ {
		e := b[8+i*16 : 8+(i+1)*16]
		tag := int(binary.BigEndian.Uint32(e[0:4]))
		switch tag {
		case rpmTagName, rpmTagSummary, rpmTagBasenames, rpmTagDirNames, rpmTagDirIndexes:
			want[tag] = entry{int(binary.BigEndian.Uint32(e[4:8])), int(int32(binary.BigEndian.Uint32(e[8:12]))), int(binary.BigEndian.Uint32(e[12:16]))}
		}
	}
	strs := func(tag int) []string {
		e, ok := want[tag]
		if !ok || e.off < 0 || e.off >= len(data) || e.count > 1<<20 {
			return nil
		}
		var out []string
		rest := data[e.off:]
		for i := 0; i < e.count; i++ {
			j := strings.IndexByte(string(rest), 0)
			if j < 0 {
				break
			}
			out = append(out, string(rest[:j]))
			rest = rest[j+1:]
		}
		return out
	}
	if s := strs(rpmTagName); len(s) > 0 {
		p.Name = s[0]
	}
	if s := strs(rpmTagSummary); len(s) > 0 {
		p.Summary = s[0] // I18NSTRING: the first is the default language
	}
	base, dirs := strs(rpmTagBasenames), strs(rpmTagDirNames)
	if e, ok := want[rpmTagDirIndexes]; ok && e.off >= 0 && e.off+4*e.count <= len(data) && e.count == len(base) {
		for i := 0; i < e.count; i++ {
			di := int(binary.BigEndian.Uint32(data[e.off+4*i:]))
			if di < len(dirs) {
				p.Files = append(p.Files, dirs[di]+base[i])
			}
		}
	}
	return p, nil
}

// rpmQuery asks the rpm command which package owns path. Used only on older
// systems (RHEL 7/8) whose rpm database is Berkeley DB, which we do not parse.
func rpmQuery(path string) (name, summary string) {
	bin, err := exec.LookPath("rpm")
	if err != nil {
		return "", ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-qf", "--qf", "%{NAME}\t%{SUMMARY}\n", "--", path).Output()
	if err != nil {
		return "", ""
	}
	line, _, _ := strings.Cut(string(out), "\n")
	name, summary, _ = strings.Cut(line, "\t")
	if strings.Contains(name, " ") { // "file ... is not owned by any package"
		return "", ""
	}
	return name, summary
}
