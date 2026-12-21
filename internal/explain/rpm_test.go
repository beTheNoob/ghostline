package explain

import (
	"database/sql"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// buildHeader writes an RPM header blob the way rpm stores it.
func buildHeader(name, summary string, dirs, bases []string, idx []uint32) []byte {
	type ent struct {
		tag, typ int
		data     []byte
		count    int
	}
	strz := func(ss ...string) []byte {
		var b []byte
		for _, s := range ss {
			b = append(append(b, s...), 0)
		}
		return b
	}
	ix := make([]byte, 4*len(idx))
	for i, v := range idx {
		binary.BigEndian.PutUint32(ix[4*i:], v)
	}
	ents := []ent{
		{rpmTagName, 6, strz(name), 1},
		{rpmTagSummary, 9, strz(summary), 1},
		{rpmTagDirIndexes, 4, ix, len(idx)},
		{rpmTagBasenames, 8, strz(bases...), len(bases)},
		{rpmTagDirNames, 8, strz(dirs...), len(dirs)},
	}
	var index, data []byte
	for _, e := range ents {
		for e.typ == 4 && len(data)%4 != 0 {
			data = append(data, 0)
		}
		var rec [16]byte
		binary.BigEndian.PutUint32(rec[0:], uint32(e.tag))
		binary.BigEndian.PutUint32(rec[4:], uint32(e.typ))
		binary.BigEndian.PutUint32(rec[8:], uint32(len(data)))
		binary.BigEndian.PutUint32(rec[12:], uint32(e.count))
		index = append(index, rec[:]...)
		data = append(data, e.data...)
	}
	var head [8]byte
	binary.BigEndian.PutUint32(head[0:], uint32(len(ents)))
	binary.BigEndian.PutUint32(head[4:], uint32(len(data)))
	return append(append(head[:], index...), data...)
}

func TestRPMSQLite(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "var/lib/rpm")
	os.MkdirAll(dir, 0o755)
	db, err := sql.Open("sqlite", filepath.Join(dir, "rpmdb.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
	db.Exec("INSERT INTO Packages (blob) VALUES (?)", buildHeader("openssh-server", "An open source SSH server daemon", []string{"/usr/sbin/", "/usr/share/man/man8/"}, []string{"sshd", "sshd.8.gz"}, []uint32{0, 1}))
	db.Exec("INSERT INTO Packages (blob) VALUES (?)", []byte{0, 0, 0, 9, 0, 0, 0, 1}) // garbage must be skipped
	db.Close()

	x := &PackageIndex{Root: root}
	if got := x.Owner("/usr/sbin/sshd"); got != "openssh-server" {
		t.Fatalf("Owner = %q", got)
	}
	if got := x.Owner("/sbin/sshd"); got != "openssh-server" {
		t.Errorf("merged-usr Owner = %q", got)
	}
	if got := x.Summary("openssh-server"); got != "An open source SSH server daemon" {
		t.Errorf("Summary = %q", got)
	}
	if got := x.Owner("/usr/share/man/man8/sshd.8.gz"); got != "" {
		t.Errorf("man pages should not be indexed: %q", got)
	}
	if info := Explain(Input{Comm: "sshd", Exe: "/usr/sbin/sshd"}, x); info.Package != "openssh-server" || info.Verdict != Normal {
		t.Errorf("%+v", info)
	}
}

func TestDpkgDescriptions(t *testing.T) {
	root := t.TempDir()
	info := filepath.Join(root, "var/lib/dpkg/info")
	os.MkdirAll(info, 0o755)
	os.WriteFile(filepath.Join(info, "htop.list"), []byte("/usr/bin/htop\n"), 0o644)
	os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte("Package: htop\nStatus: install ok installed\nDescription: interactive processes viewer\n Htop is an ncursed-based process viewer.\n\nPackage: zsh\nDescription: shell with lots of features\n"), 0o644)
	x := &PackageIndex{Root: root}
	got := Explain(Input{Comm: "htop", Exe: "/usr/bin/htop", PID: 5}, x)
	if got.Source != "package" || got.What != "From the htop package: interactive processes viewer." || got.Verdict != Normal {
		t.Fatalf("%+v", got)
	}
}
