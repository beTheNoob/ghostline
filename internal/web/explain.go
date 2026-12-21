package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/engine"
	"github.com/DhruvP2205/ghostline/internal/explain"
	"github.com/DhruvP2205/ghostline/internal/graph"
	"github.com/DhruvP2205/ghostline/internal/model"
)

var shellNames = map[string]bool{"bash": true, "zsh": true, "sh": true, "dash": true, "fish": true, "ksh": true}

// InputFor builds an explain.Input from a process, its parents (nearest
// first) and the map node it belongs to. Every argument except p may be empty.
func InputFor(p model.Process, parents []model.Process, n *graph.Node, user string) explain.Input {
	in := explain.Input{Comm: p.Comm, Exe: p.Exe, Cmdline: p.Cmdline, PID: p.PID, PPID: p.PPID, Unit: p.Unit,
		Start: p.Start, Deleted: p.Deleted, User: user}
	if strings.HasSuffix(in.Exe, " (deleted)") {
		in.Exe, in.Deleted = strings.TrimSuffix(in.Exe, " (deleted)"), true
	}
	if p.Container != "" {
		in.Container = p.Container
		if len(in.Container) > 12 {
			in.Container = in.Container[:12]
		}
	}
	if len(parents) > 0 {
		in.Parent = parents[0].Comm
	}
	for _, a := range parents {
		if shellNames[a.Comm] && a.TTY != 0 {
			in.Human = true
			break
		}
	}
	if n != nil {
		in.Name = n.Label
		in.AppKey = n.ID
		in.Image = n.Image
		if n.Kind == "container" && in.Container == "" {
			in.Container = n.Label
		}
		if n.User != "" && in.User == "" {
			in.User = n.User
		}
		for _, pt := range n.Ports {
			in.Ports = append(in.Ports, pt.Port)
		}
	}
	return in
}

// explainKey explains the app behind a map key such as "app:nginx".
// fallback is used when the app is no longer running (for old alerts).
func (s *Server) explainKey(key string, fallback *model.Entity) *explain.Info {
	var node *graph.Node
	if m := s.Engine.Map(); m != nil {
		for i := range m.Nodes {
			if m.Nodes[i].ID == key || m.Nodes[i].Key == key {
				node = m.Nodes[i]
				break
			}
		}
	}
	var in explain.Input
	switch {
	case node != nil && len(node.PIDs) > 0:
		p, ok := s.Engine.Cache.Get(node.PIDs[0])
		if !ok {
			p = model.Process{PID: node.PIDs[0], Comm: node.Label}
			if len(node.Exe) > 0 {
				p.Exe = node.Exe[0]
			}
		}
		anc := s.Engine.Cache.Ancestors(p.PPID)
		in = InputFor(p, anc, node, s.Engine.UserName(p.UID))
	case node != nil:
		in = InputFor(model.Process{Comm: node.Label}, nil, node, node.User)
		if len(node.Exe) > 0 {
			in.Exe = node.Exe[0]
		}
	case fallback != nil:
		in = explain.Input{Name: fallback.Label, Exe: fallback.Attrs["exe"], User: fallback.Attrs["user"], Image: fallback.Attrs["image"]}
		if len(fallback.PIDs) > 0 {
			if p, ok := s.Engine.Cache.Get(fallback.PIDs[0]); ok {
				in = InputFor(p, s.Engine.Cache.Ancestors(p.PPID), nil, s.Engine.UserName(p.UID))
				in.Name = fallback.Label
			}
		}
		in.AppKey = engine.DescriptionKey(*fallback)
	default:
		return nil
	}
	in.Now = time.Now()
	s.Enricher.Enrich(&in)
	info := explain.Explain(in, s.packages())
	return &info
}

func (s *Server) packages() explain.Packages {
	if s.Packages == nil {
		return nil
	}
	return s.Packages
}

func (s *Server) explainHandler(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	info := s.explainKey(key, nil)
	if info == nil {
		writeErr(w, 404, errNotRunning)
		return
	}
	writeJSON(w, info)
}

// mapHints gives every app on the map a short "what is it" tag.
func (s *Server) mapHints(m *graph.Map) map[string]map[string]any {
	out := map[string]map[string]any{}
	for i := range m.Nodes {
		n := m.Nodes[i]
		if n.Kind != "app" && n.Kind != "container" {
			continue
		}
		var p model.Process
		var anc []model.Process
		if len(n.PIDs) > 0 {
			p, _ = s.Engine.Cache.Get(n.PIDs[0])
			anc = s.Engine.Cache.Ancestors(p.PPID)
		}
		if p.Comm == "" && len(n.Exe) > 0 {
			p.Exe = n.Exe[0]
		}
		in := InputFor(p, anc, n, n.User)
		s.Enricher.EnrichNote(&in)
		info := explain.Explain(in, s.packages())
		out[n.ID] = map[string]any{"group": info.Group, "verdict": info.Verdict, "category": info.Category, "source": info.Source}
	}
	return out
}

// describe saves your team's description of an app (key "app:<name>") or a
// file (key "path:/opt/x"). Empty text removes it.
func (s *Server) describe(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Key  string `json:"key"`
		Text string `json:"text"`
		By   string `json:"by"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&b); err != nil {
		writeErr(w, 400, err)
		return
	}
	if !strings.HasPrefix(b.Key, "app:") && !strings.HasPrefix(b.Key, "path:/") {
		writeErr(w, 400, errors.New(`key must be "app:<name>" or "path:/file"`))
		return
	}
	if len(b.Text) > 2000 {
		writeErr(w, 400, errors.New("description is too long (2000 characters max)"))
		return
	}
	by := b.By
	if by == "" {
		by = "dashboard"
	}
	if err := s.Store.SetDescription(b.Key, b.Text, by); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, map[string]string{"key": b.Key, "text": strings.TrimSpace(b.Text)})
}
