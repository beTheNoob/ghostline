package explain

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// PackageIndex answers "which package installed this file, and what is that
// package?" for Debian/Ubuntu (dpkg), Alpine (apk) and RHEL/Fedora (rpm).
// dpkg, apk and rpmdb.sqlite are read straight from disk; only the old
// Berkeley DB rpm database (RHEL 7/8) falls back to asking `rpm -qf`.
// The index is built on first use and rebuilt when a database changes.
type PackageIndex struct {
	Root string // filesystem root, for tests

	mu        sync.Mutex
	files     map[string]string // path -> package
	summaries map[string]string // package -> one-line description
	stamp     time.Time
	rpmBDB    bool
	asked     map[string][2]string // rpm -qf answers
}

func (x *PackageIndex) p(path string) string { return filepath.Join(x.Root, path) }

var pkgDBs = []string{"/var/lib/dpkg/info", "/var/lib/dpkg/status", "/lib/apk/db/installed", "/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages"}

// Owner returns the package that owns path, or "".
func (x *PackageIndex) Owner(path string) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.refresh()
	if pkg, ok := x.lookup(path); ok {
		return pkg
	}
	if x.rpmBDB && x.Root == "" {
		if a, ok := x.asked[path]; ok {
			return a[0]
		}
		name, sum := rpmQuery(path)
		x.asked[path] = [2]string{name, sum}
		if name != "" && x.summaries[name] == "" {
			x.summaries[name] = sum
		}
		return name
	}
	return ""
}

// Summary returns the package's own one-line description, or "".
func (x *PackageIndex) Summary(pkg string) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.refresh()
	return x.summaries[pkg]
}

func (x *PackageIndex) lookup(path string) (string, bool) {
	if pkg, ok := x.files[path]; ok {
		return pkg, true
	}
	// /bin is often a link to /usr/bin (merged /usr); databases may list either.
	for _, pair := range [][2]string{{"/usr/bin/", "/bin/"}, {"/usr/sbin/", "/sbin/"}, {"/bin/", "/usr/bin/"}, {"/sbin/", "/usr/sbin/"}, {"/usr/lib/", "/lib/"}, {"/lib/", "/usr/lib/"}, {"/usr/lib64/", "/lib64/"}, {"/lib64/", "/usr/lib64/"}} {
		if strings.HasPrefix(path, pair[0]) {
			if pkg, ok := x.files[pair[1]+strings.TrimPrefix(path, pair[0])]; ok {
				return pkg, true
			}
		}
	}
	return "", false
}

// Available reports whether a package database was found.
func (x *PackageIndex) Available() bool {
	return !x.dbStamp().IsZero()
}

func (x *PackageIndex) dbStamp() time.Time {
	var t time.Time
	for _, f := range pkgDBs {
		if st, err := os.Stat(x.p(f)); err == nil && st.ModTime().After(t) {
			t = st.ModTime()
		}
	}
	return t
}

func (x *PackageIndex) refresh() {
	if st := x.dbStamp(); x.files == nil || st.After(x.stamp) {
		x.load()
		x.stamp = st
	}
}

// keep reports whether a packaged file is worth indexing (programs and
// libraries; not docs, man pages or locales).
func keep(path string) bool {
	return strings.Contains(path, "bin/") || strings.Contains(path, "/lib") || strings.Contains(path, "libexec")
}

func (x *PackageIndex) load() {
	x.files, x.summaries, x.asked = map[string]string{}, map[string]string{}, map[string][2]string{}
	x.rpmBDB = false

	// dpkg: one .list file of paths per package; descriptions in status.
	lists, _ := filepath.Glob(x.p("/var/lib/dpkg/info/*.list"))
	for _, l := range lists {
		pkg := strings.TrimSuffix(filepath.Base(l), ".list")
		if i := strings.IndexByte(pkg, ':'); i > 0 {
			pkg = pkg[:i] // libc6:amd64
		}
		f, err := os.Open(l)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if line := sc.Text(); keep(line) {
				x.files[line] = pkg
			}
		}
		f.Close()
	}
	if f, err := os.Open(x.p("/var/lib/dpkg/status")); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		var pkg string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "Package: "):
				pkg = strings.TrimPrefix(line, "Package: ")
			case strings.HasPrefix(line, "Description: ") && pkg != "":
				x.summaries[pkg] = strings.TrimPrefix(line, "Description: ")
			}
		}
		f.Close()
	}

	// apk: P: package, T: description, F: folder, R: file in that folder.
	if f, err := os.Open(x.p("/lib/apk/db/installed")); err == nil {
		sc := bufio.NewScanner(f)
		var pkg, dir string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "P:"):
				pkg = line[2:]
			case strings.HasPrefix(line, "T:"):
				x.summaries[pkg] = line[2:]
			case strings.HasPrefix(line, "F:"):
				dir = "/" + line[2:]
			case strings.HasPrefix(line, "R:"):
				if p := filepath.Join(dir, line[2:]); keep(p) {
					x.files[p] = pkg
				}
			}
		}
		f.Close()
	}

	// rpm: the SQLite database on current RHEL/Fedora; `rpm -qf` on old ones.
	for _, db := range []string{"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite"} {
		if _, err := os.Stat(x.p(db)); err != nil {
			continue
		}
		pkgs, _ := readRPMSQLite(x.p(db))
		for _, pk := range pkgs {
			x.summaries[pk.Name] = pk.Summary
			for _, f := range pk.Files {
				if keep(f) {
					x.files[f] = pk.Name
				}
			}
		}
		if len(pkgs) > 0 {
			return
		}
	}
	if _, err := os.Stat(x.p("/var/lib/rpm/Packages")); err == nil {
		x.rpmBDB = true
	}
}
