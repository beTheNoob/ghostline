package e2e

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOnlyKnownProcessLaunches backs the claim that Ghostline never runs a
// suggested fix. It walks every non-test Go file and lists each call that can
// start a process (os/exec, syscall.Exec, os.StartProcess). Anything outside
// the allowlist fails the test, so a new launch site needs a deliberate edit
// here and a line in CLAIMS.md.
func TestOnlyKnownProcessLaunches(t *testing.T) {
	allowed := map[string]string{
		"internal/install/install.go": "systemctl / rc-service during install and uninstall",
		"internal/explain/rpm.go":     "rpm -qf <path> with a 3s timeout, read-only package lookup",
	}
	launchers := map[string]bool{"Command": true, "CommandContext": true, "Exec": true, "StartProcess": true, "ForkExec": true}
	found := map[string]int{}
	err := filepath.Walk("..", func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() && (info.Name() == "e2e" || info.Name() == "bin" || strings.HasPrefix(info.Name(), ".")) && path != ".." {
			return filepath.SkipDir
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || !launchers[sel.Sel.Name] {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && (pkg.Name == "exec" || pkg.Name == "syscall" || pkg.Name == "os") {
				rel, _ := filepath.Rel("..", path)
				found[filepath.ToSlash(rel)]++
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for file, n := range found {
		if _, ok := allowed[file]; !ok {
			t.Errorf("%s starts a process (%d call sites); Ghostline must not run commands outside install and package lookup", file, n)
		}
	}
	if found["internal/fix/fix.go"] > 0 || found["internal/web/server.go"] > 0 {
		t.Errorf("the fix suggester or the dashboard can start a process")
	}
}
