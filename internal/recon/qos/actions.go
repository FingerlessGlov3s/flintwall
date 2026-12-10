package qos

import (
	"context"
	"fmt"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	q "flintwall.org/flintwall/internal/schema/qos"
)

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{q.ShaperPath, q.HTBPath} }

// Action implements recon.ActionSource: reattach, reset-stats and compile.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, _ string, _ map[string]any) (map[string]any, error) {
	if row == nil {
		return nil, recon.BadArg("selector", "E-QOS-25", "%s is an action on one row", name)
	}
	t, d := s.treeOf(row.Effective(), row.ID)
	if t == nil {
		return nil, recon.Refused("E-QOS-26", "this row isn't carried out: it's disabled, or the config refuses it")
	}
	redirect := ""
	for ifn, ifb := range d.Redirects {
		if ifb == t.Dev {
			redirect = ifn
		}
	}
	switch name {
	case "compile":
		queues := 1
		if dev := ReadDevice(t.Dev); dev != nil {
			queues = dev.TxQueues
		}
		return map[string]any{"commands": Commands(t, redirect, queues)}, nil
	case "reattach", "reset-stats":
		if path != q.ShaperPath {
			break
		}
		// Only this row's own pieces: its IFB, its tree and its redirect.
		one := Desired{Trees: map[string]*Tree{t.Dev: t}, IFBs: map[string]string{}, Redirects: map[string]string{}, Knobs: map[string]Knobs{}}
		if redirect != "" {
			one.IFBs[t.Dev], one.Redirects[redirect] = redirect, t.Dev
		}
		got, err := s.Actual(ctx)
		if err != nil {
			return nil, err
		}
		a := got.(*Actual)
		a.DefaultOK = false
		var ops []recon.Op
		for _, op := range Plan(one, a) {
			if st := op.Data.(step); st.Do != "unroot" && st.Do != "unredirect" && st.Do != "delifb" {
				ops = append(ops, op)
			}
		}
		if name == "reset-stats" && ReadDevice(t.Dev) != nil {
			ops = append([]recon.Op{{Kind: "recreate", Object: "qdisc on " + t.Dev, Data: step{Do: "tree", Dev: t.Dev, Tree: t}}}, withoutTree(ops)...)
		}
		if err := s.Apply(ctx, ops); err != nil {
			return nil, err
		}
		var done []string
		for _, op := range ops {
			done = append(done, op.Kind+" "+op.Object)
		}
		if len(done) == 0 {
			done = []string{}
		}
		return map[string]any{"result": "ok", "done": done}, nil
	}
	return nil, fmt.Errorf("%s has no action %s", path, name)
}

func withoutTree(ops []recon.Op) []recon.Op {
	var out []recon.Op
	for _, op := range ops {
		if op.Data.(step).Do != "tree" && op.Data.(step).Do != "change" {
			out = append(out, op)
		}
	}
	return out
}
