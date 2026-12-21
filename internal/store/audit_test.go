package store

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DhruvP2205/ghostline/internal/model"
)

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "g.db")
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, p
}

func mustVerify(t *testing.T, st *Store, anchors ...string) AuditReport {
	t.Helper()
	r, err := st.VerifyAudit(anchors...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAuditChainRecordsAndVerifies(t *testing.T) {
	st, _ := openTemp(t)
	if r := mustVerify(t, st); !r.OK || r.Entries != 0 || r.Head != "" {
		t.Fatalf("empty log: %+v", r)
	}
	a := &model.Alert{Key: "k1", Rule: "new", Severity: model.SevWarning, Title: "New app: x", Status: model.StatusOpen}
	if err := st.SaveAlert(a); err != nil {
		t.Fatal(err)
	}
	a.Status, a.DecidedBy, a.Note = model.StatusApproved, "dj (cli)", "ours"
	if err := st.SaveAlert(a); err != nil {
		t.Fatal(err)
	}
	if err := st.PutBaseline(BaselineEntry{Key: "listen:x:*", Status: BaseApproved, Pattern: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDescription("app:x", "our tool", "dj"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteBaseline("listen:x:*"); err != nil {
		t.Fatal(err)
	}
	r := mustVerify(t, st)
	if !r.OK || r.Entries != 5 {
		t.Fatalf("want 5 intact entries, got %+v", r)
	}
	es, _ := st.AuditEntries(1, 0)
	kinds := []string{}
	for _, e := range es {
		kinds = append(kinds, e.Kind)
	}
	if got := strings.Join(kinds, ","); got != "alert,alert,baseline.put,description,baseline.delete" {
		t.Errorf("kinds = %s", got)
	}
	if !strings.Contains(es[1].Data, `"decided_by":"dj (cli)"`) || !strings.Contains(es[1].Data, `"status":"approved"`) {
		t.Errorf("decision not recorded: %s", es[1].Data)
	}
	if r.Head != st.AuditHead() || !strings.HasPrefix(r.Head, "5:") {
		t.Errorf("head %q vs %q", r.Head, st.AuditHead())
	}
}

func seed(t *testing.T, st *Store, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := st.Audit("test", "s", map[string]int{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditDetectsTampering(t *testing.T) {
	cases := []struct {
		name, sql string
		broken    int64
		why       string
	}{
		{"edited data", `UPDATE audit SET data='{"i":99}' WHERE seq=3`, 3, "changed"},
		{"edited kind", `UPDATE audit SET kind='other' WHERE seq=2`, 2, "changed"},
		{"edited time", `UPDATE audit SET ts=ts+1 WHERE seq=4`, 4, "changed"},
		{"deleted middle", `DELETE FROM audit WHERE seq=3`, 3, "missing"},
		{"re-linked", `UPDATE audit SET prev=(SELECT hash FROM audit WHERE seq=1) WHERE seq=3`, 3, "point"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, _ := openTemp(t)
			seed(t, st, 5)
			if _, err := st.DB.Exec(c.sql); err != nil {
				t.Fatal(err)
			}
			r := mustVerify(t, st)
			if r.OK || r.BrokenAt != c.broken || !strings.Contains(r.Problem, c.why) {
				t.Errorf("want broken at %d (%s), got %+v", c.broken, c.why, r)
			}
		})
	}
}

// Root can delete the newest entries, or rebuild the whole chain with valid
// hashes. Only a head kept off the server catches that.
func TestAuditAnchorsCatchTruncationAndRewrite(t *testing.T) {
	st, _ := openTemp(t)
	seed(t, st, 5)
	anchor := st.AuditHead()
	seed(t, st, 2)
	if r := mustVerify(t, st, anchor); !r.OK {
		t.Fatalf("anchor from earlier should still match: %+v", r)
	}

	if _, err := st.DB.Exec(`DELETE FROM audit WHERE seq>=4`); err != nil {
		t.Fatal(err)
	}
	if r := mustVerify(t, st); !r.OK {
		t.Fatalf("a cut tail looks intact without an anchor: %+v", r)
	}
	if r := mustVerify(t, st, anchor); r.OK || !strings.Contains(r.Problem, "removed") {
		t.Errorf("truncation not caught by the anchor: %+v", r)
	}

	// Rewrite everything from scratch with correct hashes.
	if _, err := st.DB.Exec(`DELETE FROM audit`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		if err := st.Audit("forged", "s", i); err != nil {
			t.Fatal(err)
		}
	}
	if r := mustVerify(t, st); !r.OK {
		t.Fatalf("a rebuilt chain is internally valid: %+v", r)
	}
	if r := mustVerify(t, st, anchor); r.OK || !strings.Contains(r.Problem, "rewritten") {
		t.Errorf("rewrite not caught by the anchor: %+v", r)
	}
	if _, err := st.VerifyAudit("nonsense"); err == nil {
		t.Errorf("a malformed anchor should be an error")
	}
}

// The agent and the CLI write to the same file. The chain must not fork.
func TestAuditConcurrentWriters(t *testing.T) {
	_, path := openTemp(t)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := Open(path)
			if err != nil {
				t.Error(err)
				return
			}
			defer st.Close()
			for i := 0; i < 50; i++ {
				if err := st.Audit("w", "s", i); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	st, _ := Open(path)
	defer st.Close()
	if r := mustVerify(t, st); !r.OK || r.Entries != 200 {
		t.Fatalf("want 200 intact entries, got %+v", r)
	}
}
