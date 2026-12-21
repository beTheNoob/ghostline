package ebpf

import (
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type syscallUtsname = unix.Utsname

// kernelVersion returns the running kernel's major and minor version.
func kernelVersion(u *unix.Utsname) (int, int, bool) {
	if err := unix.Uname(u); err != nil {
		return 0, 0, false
	}
	rel := string(u.Release[:])
	if i := strings.IndexByte(rel, 0); i >= 0 {
		rel = rel[:i]
	}
	return ParseKernel(rel)
}

// KernelRelease returns the uname release string.
func KernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "unknown"
	}
	rel := string(u.Release[:])
	if i := strings.IndexByte(rel, 0); i >= 0 {
		rel = rel[:i]
	}
	return rel
}

// ParseKernel parses "6.8.0-45-generic" into 6, 8.
func ParseKernel(rel string) (int, int, bool) {
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	for i, c := range minStr {
		if c < '0' || c > '9' {
			minStr = minStr[:i]
			break
		}
	}
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, min, true
}
