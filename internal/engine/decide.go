package engine

import (
	"fmt"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/store"
)

// Approval scopes.
const (
	ScopeExact = "exact" // just this exact thing
	ScopeApp   = "app"   // any port / destination for this app
	ScopeDest  = "dest"  // this destination for this app, any port
	ScopePort  = "port"  // any destination on this port for this app
)

// Decision is an inbox action.
type Decision struct {
	Action string        `json:"action"` // approve, reject, snooze, reopen
	Scope  string        `json:"scope,omitempty"`
	Note   string        `json:"note,omitempty"`
	For    time.Duration `json:"-"` // approval lifetime or snooze length
	By     string        `json:"by,omitempty"`
}

// ScopeKey turns an entity key into the baseline key for a scope.
func ScopeKey(ent model.Entity, scope string) (string, bool, error) {
	key := ent.Key
	app := strings.TrimPrefix(ent.App, "app:")
	switch scope {
	case "", ScopeExact:
		return key, false, nil
	case ScopeApp:
		switch ent.Kind {
		case model.KindListener:
			return "listen:" + app + ":*", true, nil
		case model.KindOutbound:
			return "out:" + app + "->*", true, nil
		case model.KindEdge:
			return "edge:" + app + "->*", true, nil
		}
	case ScopeDest:
		if ent.Kind == model.KindOutbound {
			return "out:" + app + "->" + ent.Attrs["ip"] + ":*", true, nil
		}
	case ScopePort:
		if ent.Kind == model.KindOutbound {
			return "out:" + app + "->*:" + ent.Attrs["port"], true, nil
		}
	}
	return "", false, fmt.Errorf("scope %q does not apply to a %s", scope, ent.Kind)
}

// Decide applies an inbox action to an alert and updates the baseline.
func Decide(st *store.Store, id int64, d Decision) (*model.Alert, error) {
	a, err := st.Alert(id)
	if err != nil {
		return nil, err
	}
	switch d.Scope {
	case "", ScopeExact, ScopeApp, ScopeDest, ScopePort:
	default:
		return nil, fmt.Errorf("unknown scope %q (use exact, app, dest or port)", d.Scope)
	}
	if d.For < 0 {
		return nil, fmt.Errorf("duration must be positive")
	}
	now := time.Now()
	var expires *time.Time
	if d.For > 0 {
		t := now.Add(d.For)
		expires = &t
	}
	isRisk := a.Rule != "new" && a.Rule != "changed" && a.Rule != "missing"
	cascade := !strings.HasSuffix(d.Action, "-only")
	d.Action = strings.TrimSuffix(d.Action, "-only")
	switch d.Action {
	case "approve":
		if isRisk {
			err = st.PutBaseline(store.BaselineEntry{Key: a.Key, Kind: "risk", Label: a.Title, Status: store.BaseApproved, Note: d.Note, By: d.By, Expires: expires})
		} else {
			key, pattern, serr := ScopeKey(a.Entity, d.Scope)
			if serr != nil {
				return nil, serr
			}
			fp := a.Entity.Fingerprint
			err = st.PutBaseline(store.BaselineEntry{Key: key, Kind: a.Entity.Kind, Label: a.Entity.Label, Status: store.BaseApproved,
				Pattern: pattern, FP: fp, Note: d.Note, By: d.By, Expires: expires})
			if err == nil && pattern {
				// The exact key may hold an older rejection; the approval wins.
				_ = st.DeleteBaseline(a.Entity.Key)
			}
		}
		a.Status = model.StatusApproved
		a.SnoozeUntil = nil
		if cascade && strings.TrimSpace(d.Note) != "" && (a.Entity.Kind == model.KindApp || a.Entity.Kind == model.KindContainer) {
			// The note on an approved app is the best description of it
			// anyone will ever write: keep it for the next person.
			if key := DescriptionKey(a.Entity); key != "" {
				_ = st.SetDescription(key, d.Note, d.By)
			}
		}
	case "reject":
		key := a.Entity.Key
		if isRisk {
			key = a.Key
		}
		err = st.PutBaseline(store.BaselineEntry{Key: key, Kind: a.Entity.Kind, Label: a.Entity.Label, Status: store.BaseRejected, Note: d.Note, By: d.By})
		a.Status = model.StatusRejected
		a.SnoozeUntil = nil
	case "snooze":
		if d.For <= 0 {
			d.For = time.Hour
		}
		t := now.Add(d.For)
		a.Status, a.SnoozeUntil = model.StatusSnoozed, &t
	case "reopen":
		key := a.Entity.Key
		if isRisk {
			key = a.Key
		}
		b, _ := st.Baseline()
		if e, ok := b[key]; ok && e.Status != store.BaseLearned {
			err = st.DeleteBaseline(key)
		}
		a.Status, a.SnoozeUntil = model.StatusOpen, nil
	default:
		return nil, fmt.Errorf("unknown action %q (use approve, reject, snooze or reopen)", d.Action)
	}
	if err != nil {
		return nil, err
	}
	if d.Note != "" {
		a.Note = d.Note
	}
	a.DecidedBy = d.By
	if err := st.SaveAlert(a); err != nil {
		return nil, err
	}
	// One decision covers every open alert about the same thing: rejecting
	// "cron downloads code" also rejects "new cron job" for that line.
	if cascade && (d.Action == "approve" || d.Action == "reject") {
		others, _ := st.Alerts(model.StatusOpen, 500)
		for _, o := range others {
			same := o.Entity.Key == a.Entity.Key
			// Approving a port or connection of a new app also approves the app.
			parent := d.Action == "approve" && o.Rule == "new" && a.Entity.App != "" && o.Entity.Key == a.Entity.App
			if o.ID == a.ID || !(same || parent) {
				continue
			}
			sub := Decision{Action: d.Action, Scope: ScopeExact, Note: d.Note, For: d.For, By: d.By}
			if _, err := decideOne(st, o, sub); err != nil {
				return a, err
			}
		}
	}
	return a, nil
}

func decideOne(st *store.Store, a *model.Alert, d Decision) (*model.Alert, error) {
	return Decide(st, a.ID, Decision{Action: d.Action + "-only", Scope: d.Scope, Note: d.Note, For: d.For, By: d.By})
}

// DescriptionKey is where a team-written description of an app is stored.
func DescriptionKey(e model.Entity) string {
	key := e.App
	if key == "" && strings.HasPrefix(e.Key, "app:") {
		key = e.Key
	}
	return key
}
