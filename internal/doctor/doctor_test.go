package doctor

import (
	"reflect"
	"testing"
)

func TestUncapturedShells(t *testing.T) {
	passwd := `root:x:0:0:root:/root:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/bin/sh
dj:x:1000:1000::/home/dj:/bin/bash
ana:x:1001:1001::/home/ana:/usr/bin/zsh
bob:x:1002:1002::/home/bob:/usr/bin/fish
svc:x:1003:1003::/srv:/bin/false
nobody:x:65534:65534:nobody:/nonexistent:/bin/sh
# comment
broken line
`
	got := UncapturedShells(passwd)
	want := []string{"root (/bin/sh)", "bob (/usr/bin/fish)"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
