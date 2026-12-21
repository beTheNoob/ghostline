package collect

import "testing"

func FuzzParseAuthorizedKey(f *testing.F) {
	f.Add(`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@host`)
	f.Add(`command="echo hi",no-pty ssh-rsa AAAAB3Nza x`)
	f.Fuzz(func(t *testing.T, line string) {
		_, _ = ParseAuthorizedKey(line)
	})
}

func FuzzParseProcNet(f *testing.F) {
	f.Add("  0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0")
	f.Add("garbage")
	f.Fuzz(func(t *testing.T, line string) {
		_ = ParseProcNet("tcp", []string{"  sl  local_address rem_address", line})
		_ = ParseProcNet("tcp6", []string{"  sl  local_address rem_address", line})
	})
}
