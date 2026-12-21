package web

import (
	"testing"
	"time"
)

func FuzzParseFor(f *testing.F) {
	for _, s := range []string{"7d", "4h", "-5h", "forever", "0", "3651d", "1h30m", "9999999999999h"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseFor(s)
		if s == "" {
			if err != nil || d != 0 {
				t.Fatalf(`ParseFor("") = %v, %v; want 0 (no expiry)`, d, err)
			}
			return
		}
		if err == nil && (d <= 0 || d > maxForDays*24*time.Hour) {
			t.Fatalf("ParseFor(%q) = %v, accepted out of range", s, d)
		}
	})
}
