// Package fswatch watches the files that matter (crontabs, passwd,
// authorized_keys, service units, configured config files). fanotify tells us
// which process wrote a file; inotify tells us which file changed. Changed
// watched files get a stored before/after diff.
package fswatch

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/DhruvP2205/ghostline/internal/collect"
	"github.com/DhruvP2205/ghostline/internal/engine"
	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/store"
)

// MaxFileSize is the largest file we keep copies of.
const MaxFileSize = 512 << 10

// Watcher watches directories and diffs watched files.
type Watcher struct {
	Dirs     []string // directories to watch (fanotify + inotify)
	Files    []string // files or directories whose content is diffed
	Store    *store.Store
	Attr     *engine.Attributor
	Writers  *engine.Writers
	FS       collect.FS
	OnChange func(path string) // called after any relevant change (debounce upstream)
	OnDiff   func(*model.FileDiff)
	// BeforeAttribute runs before a diff is attributed (the agent drains the
	// command spool so the command that made the change is already stored).
	BeforeAttribute func()
	Logf            func(string, ...any)

	Fanotify bool // set by Start: true when fanotify is active
	Inotify  bool

	mu      sync.Mutex
	wdPath  map[int32]string
	watched map[string]bool
	selfPID int
	inoFD   int
	fanFD   int
}

// Refresh adds watches for directories that appeared since Start (for
// example /var/spool/cron/crontabs after cron is installed, or a new user's ~/.ssh).
func (w *Watcher) Refresh(dirs []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range dirs {
		if w.watched[d] {
			continue
		}
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			continue
		}
		if w.Inotify {
			if wd, err := unix.InotifyAddWatch(w.inoFD, d, inotifyMask); err == nil {
				w.wdPath[int32(wd)] = d
			}
		}
		if w.Fanotify {
			_ = unix.FanotifyMark(w.fanFD, unix.FAN_MARK_ADD, unix.FAN_CLOSE_WRITE|unix.FAN_EVENT_ON_CHILD, unix.AT_FDCWD, d)
		}
		w.watched[d] = true
		w.Dirs = append(w.Dirs, d)
		// Cache authorized_keys in a new ~/.ssh so the first change has a "before".
		for _, n := range []string{"authorized_keys", "authorized_keys2"} {
			p := filepath.Join(d, n)
			if _, ok := w.Store.CachedFile(p); !ok {
				if b, err := os.ReadFile(p); err == nil {
					_ = w.Store.CacheFile(p, b)
				}
			}
		}
	}
}

const inotifyMask = uint32(unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_ATTRIB)

// Start begins watching. It returns once the watches are set up.
func (w *Watcher) Start(ctx context.Context) error {
	w.selfPID = os.Getpid()
	w.wdPath = map[int32]string{}
	w.watched = map[string]bool{}
	w.primeCache()
	if err := w.startFanotify(ctx); err != nil && w.Logf != nil {
		w.Logf("fanotify unavailable (%v); file changes are still detected, but the writing process is inferred from captured commands", err)
	}
	if err := w.startInotify(ctx); err != nil {
		return fmt.Errorf("inotify: %w", err)
	}
	return nil
}

// watchedFile reports whether path's content should be diffed.
func (w *Watcher) watchedFile(path string) bool {
	base := filepath.Base(path)
	if strings.HasSuffix(base, ".swp") || strings.HasSuffix(base, ".swx") || strings.HasSuffix(base, "~") ||
		base == "4913" || strings.HasPrefix(base, ".#") || strings.HasPrefix(base, "tmp.") || strings.HasSuffix(base, ".dpkg-new") {
		return false
	}
	for _, f := range w.Files {
		if path == f || strings.HasPrefix(path, strings.TrimSuffix(f, "/")+"/") {
			return true
		}
	}
	// authorized_keys of every user
	return base == "authorized_keys" || base == "authorized_keys2"
}

func (w *Watcher) primeCache() {
	for _, f := range w.Files {
		_ = filepath.Walk(f, func(p string, fi os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if fi.IsDir() {
				if strings.Count(strings.TrimPrefix(p, f), "/") > 2 {
					return filepath.SkipDir
				}
				return nil
			}
			if fi.Mode().IsRegular() && fi.Size() <= MaxFileSize {
				if _, ok := w.Store.CachedFile(p); !ok {
					if b, err := os.ReadFile(p); err == nil && isText(b) {
						_ = w.Store.CacheFile(p, b)
					}
				}
			}
			return nil
		})
	}
	for _, d := range w.Dirs {
		for _, n := range []string{"authorized_keys", "authorized_keys2"} {
			p := filepath.Join(d, n)
			if _, ok := w.Store.CachedFile(p); !ok {
				if b, err := os.ReadFile(p); err == nil {
					_ = w.Store.CacheFile(p, b)
				}
			}
		}
	}
}

func isText(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	return utf8.Valid(b)
}

// CheckFile diffs path against its cached copy and stores a FileDiff.
func (w *Watcher) CheckFile(path string, when time.Time) *model.FileDiff {
	if !w.watchedFile(path) {
		return nil
	}
	old, had := w.Store.CachedFile(path)
	cur, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && had {
			cur = nil // deleted
		} else {
			return nil
		}
	}
	if len(cur) > MaxFileSize || !isText(cur) {
		return nil
	}
	if had && bytes.Equal(old, cur) {
		return nil
	}
	_ = w.Store.CacheFile(path, cur)
	d := &model.FileDiff{Time: when, Path: path, Before: string(old), After: string(cur), Diff: UnifiedDiff(path, string(old), string(cur))}
	if w.Attr != nil {
		if w.BeforeAttribute != nil {
			w.BeforeAttribute()
		}
		d.Attr = w.Attr.ForFile(path, model.KindFile, when)
	}
	if err := w.Store.AddFileDiff(d); err != nil {
		if w.Logf != nil {
			w.Logf("store diff: %v", err)
		}
		return nil
	}
	if w.OnDiff != nil {
		w.OnDiff(d)
	}
	return d
}

// ---- fanotify: who wrote ----

func (w *Watcher) startFanotify(ctx context.Context) error {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC, unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		return err
	}
	marked := 0
	for _, d := range w.Dirs {
		if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD, unix.FAN_CLOSE_WRITE|unix.FAN_EVENT_ON_CHILD, unix.AT_FDCWD, d); err == nil {
			marked++
		}
	}
	if marked == 0 {
		unix.Close(fd)
		return fmt.Errorf("could not mark any directory")
	}
	w.Fanotify = true
	w.fanFD = fd
	go func() {
		<-ctx.Done()
		unix.Close(fd)
	}()
	go w.fanotifyLoop(fd)
	return nil
}

func (w *Watcher) fanotifyLoop(fd int) {
	buf := make([]byte, 64*1024)
	const metaSize = 24
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			if err == unix.EINTR || err == unix.EAGAIN {
				continue
			}
			return
		}
		for off := 0; off+metaSize <= n; {
			evLen := int(binary.LittleEndian.Uint32(buf[off:]))
			if evLen < metaSize {
				break
			}
			efd := int32(binary.LittleEndian.Uint32(buf[off+16:]))
			pid := int(int32(binary.LittleEndian.Uint32(buf[off+20:])))
			if efd >= 0 {
				path, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(efd)))
				unix.Close(int(efd))
				if pid != w.selfPID && path != "" {
					w.recordWriter(path, pid)
				}
			}
			off += evLen
		}
	}
}

// recordWriter captures the writer's process chain immediately, while it
// still exists.
func (w *Watcher) recordWriter(path string, pid int) {
	boot := w.FS.BootTime()
	var chain []model.Process
	seen := map[int]bool{}
	for p := pid; p > 1 && !seen[p] && len(chain) < 32; {
		seen[p] = true
		proc, ok := w.FS.Process(p, boot)
		if !ok {
			if w.Attr != nil {
				if c, ok := w.Attr.Cache.Get(p); ok {
					proc = c
				} else {
					break
				}
			} else {
				break
			}
		}
		chain = append(chain, proc)
		if w.Attr != nil {
			w.Attr.Cache.Add(proc)
		}
		p = proc.PPID
	}
	if len(chain) > 0 && w.Writers != nil {
		w.Writers.Add(engine.Writer{Path: path, Time: time.Now(), Chain: chain})
	}
}

// ---- inotify: what changed ----

func (w *Watcher) startInotify(ctx context.Context) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		return err
	}
	mask := inotifyMask
	added := 0
	dirs := map[string]bool{}
	for _, d := range w.Dirs {
		dirs[d] = true
	}
	for _, f := range w.Files {
		if fi, err := os.Stat(f); err == nil {
			if fi.IsDir() {
				dirs[f] = true
			} else {
				dirs[filepath.Dir(f)] = true
			}
		}
	}
	for d := range dirs {
		wd, err := unix.InotifyAddWatch(fd, d, mask)
		if err != nil {
			continue
		}
		w.mu.Lock()
		w.wdPath[int32(wd)] = d
		w.watched[d] = true
		w.mu.Unlock()
		added++
	}
	if added == 0 {
		unix.Close(fd)
		return fmt.Errorf("no directory could be watched")
	}
	w.Inotify = true
	w.inoFD = fd
	go func() {
		<-ctx.Done()
		unix.Close(fd)
	}()
	go w.inotifyLoop(fd)
	return nil
}

func (w *Watcher) inotifyLoop(fd int) {
	buf := make([]byte, 64*1024)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			if err == unix.EINTR || err == unix.EAGAIN {
				continue
			}
			return
		}
		var paths []string
		for off := 0; off+unix.SizeofInotifyEvent <= n; {
			wd := int32(binary.LittleEndian.Uint32(buf[off:]))
			nameLen := int(binary.LittleEndian.Uint32(buf[off+12:]))
			name := ""
			if nameLen > 0 && off+unix.SizeofInotifyEvent+nameLen <= n {
				name = string(bytes.TrimRight(buf[off+unix.SizeofInotifyEvent:off+unix.SizeofInotifyEvent+nameLen], "\x00"))
			}
			w.mu.Lock()
			dir := w.wdPath[wd]
			w.mu.Unlock()
			if dir != "" && name != "" {
				paths = append(paths, filepath.Join(dir, name))
			}
			off += unix.SizeofInotifyEvent + nameLen
		}
		// Let fanotify's writer record land first; it arrives at the same time.
		time.Sleep(50 * time.Millisecond)
		seen := map[string]bool{}
		for _, p := range paths {
			if seen[p] {
				continue
			}
			seen[p] = true
			w.CheckFile(p, time.Now())
			if w.OnChange != nil {
				w.OnChange(p)
			}
		}
	}
}
