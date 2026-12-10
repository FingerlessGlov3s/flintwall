package testbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/tool"
)

// Tool stands in for /tool/ping's subsystem, for tests of how a run is watched and stopped (A-520),
// with no program to run. A run prints "line 1", "line 2" and so on, one every Every, for count
// lines, or with count 0 until it's stopped. Stopped with recon.ErrStopped, it prints "summary: N
// lines" as ping prints its summary on an interrupt, and returns. A run to Stubborn keeps printing
// for another second after it's asked to stop, as a program that ignores Ctrl-C does. Each run's end
// goes to Ended, with what ended it: nil for its count, or the context's cause.
// Both channels hold 16 reports and drop the rest, so a run never waits on a test.
type Tool struct {
	Every    time.Duration
	Stubborn string
	Ended    chan error
	Started  chan struct{}
	// Made counts the lines printed, so a test can tell lines sent as they're made from lines held.
	Made atomic.Int64
	// Calls has each run's path, action and arguments as the core passed them, so a test can read what a CLI
	// line asked for (A-5500). It holds 64 and drops the rest, as Ended does.
	Calls chan ToolCall
	// runs counts the runs going by path, for the status's running, which a test reads to see a run end on
	// the core when its window closes (A-4914).
	runsMu sync.Mutex
	runs   map[string]int
}

// NewTool makes the stand-in.
func NewTool() *Tool {
	return &Tool{Every: 20 * time.Millisecond, Stubborn: "198.51.100.1", Ended: make(chan error, 16), Started: make(chan struct{}, 16), Calls: make(chan ToolCall, 64)}
}

// ToolCall is one action the stand-in was asked to run.
type ToolCall struct {
	Path, Name string
	Args       map[string]any
}

// ToolObjects are the objects the stand-in carries out.
func ToolObjects() []*schema.Object { return []*schema.Object{&tool.Ping, &tool.Traceroute} }

func (t *Tool) Name() string                                      { return "tools" }
func (t *Tool) DependsOn() []string                               { return nil }
func (t *Tool) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (t *Tool) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (t *Tool) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (t *Tool) Check(context.Context, []recon.Op) error           { return nil }
func (t *Tool) Apply(context.Context, []recon.Op) error           { return nil }
func (t *Tool) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (t *Tool) ActionPaths() []string                             { return []string{tool.PingPath, tool.TraceroutePath} }

// StatusPaths and Status say how many runs of each tool are going, as the real tools' status does.
func (t *Tool) StatusPaths() []string { return t.ActionPaths() }

func (t *Tool) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	t.runsMu.Lock()
	defer t.runsMu.Unlock()
	return map[string]any{"running": t.runs[row.Path()]}, nil
}

// Going is how many of the stand-in's runs are going, of every tool: what tells a test that a line started a
// run, rather than only being slow to answer.
func (t *Tool) Going() int {
	t.runsMu.Lock()
	defer t.runsMu.Unlock()
	n := 0
	for _, c := range t.runs {
		n += c
	}
	return n
}

// counted counts a run in, and gives what counts it out.
func (t *Tool) counted(path string) func() {
	t.runsMu.Lock()
	if t.runs == nil {
		t.runs = map[string]int{}
	}
	t.runs[path]++
	t.runsMu.Unlock()
	return func() {
		t.runsMu.Lock()
		t.runs[path]--
		t.runsMu.Unlock()
	}
}

// Action runs the stand-in's run. An address of 192.0.2.99 fails at once, before any output, and
// 192.0.2.98 fails after its first line.
func (t *Tool) Action(ctx context.Context, path, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if name != "run" {
		return nil, recon.ErrNoAction
	}
	sendSignal(t.Calls, ToolCall{Path: path, Name: name, Args: args})
	defer t.counted(path)()
	if path == tool.TraceroutePath {
		return t.trace(ctx, args)
	}
	addr, _ := args["address"].(string)
	if pingLike(addr) {
		return t.ping(ctx, addr, args)
	}
	if addr == "192.0.2.99" {
		return nil, errors.New("no route to 192.0.2.99")
	}
	// Unset is until stopped for a caller watching, and 4 for one waiting, as the real ping (A-4912).
	count := intArg(args, "count", watchedDefault(ctx, 4))
	if count == 0 && !recon.Streaming(ctx) {
		return nil, errors.New("count 0 needs a caller watching")
	}
	sendSignal(t.Started, struct{}{})
	n := 0
	tick := time.NewTicker(t.Every)
	defer tick.Stop()
	for count == 0 || n < count {
		select {
		case <-ctx.Done():
			cause := context.Cause(ctx)
			if errors.Is(cause, recon.ErrStopped) && addr == t.Stubborn {
				end := time.After(time.Second)
			stubborn:
				for {
					select {
					case <-tick.C:
						n++
						t.Made.Add(1)
						recon.Emit(ctx, map[string]any{"text": fmt.Sprintf("line %d", n)})
					case <-end:
						break stubborn
					}
				}
			}
			if errors.Is(cause, recon.ErrStopped) {
				recon.Emit(ctx, map[string]any{"text": fmt.Sprintf("summary: %d lines", n)})
			}
			sendSignal(t.Ended, cause)
			return map[string]any{"sent": n, "stopped": errors.Is(cause, recon.ErrStopped), "warnings": []string{"a stand-in, not ping"}}, nil
		case <-tick.C:
			n++
			t.Made.Add(1)
			recon.Emit(ctx, map[string]any{"text": fmt.Sprintf("line %d", n)})
			if addr == "192.0.2.98" {
				sendSignal(t.Ended, nil)
				return nil, errors.New("the stand-in failed after a line")
			}
		}
	}
	sendSignal(t.Ended, nil)
	return map[string]any{"sent": n, "stopped": false, "warnings": []string{"a stand-in, not ping"}}, nil
}

// sendSignal reports to a test without ever blocking the run: a test that never reads Started or
// Ended must not hang the stand-in on its 17th run. The channels hold 16, and a report beyond that
// is dropped, so a test that counts runs reads them as it goes.
func sendSignal[T any](c chan T, v T) {
	select {
	case c <- v:
	default:
	}
}

func watchedDefault(ctx context.Context, def int) int {
	if recon.Streaming(ctx) {
		return 0
	}
	return def
}

func intArg(args map[string]any, k string, def int) int {
	switch v := args[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case json.Number:
		if c, err := v.Int64(); err == nil {
			return int(c)
		}
	case string:
		var n int
		if _, err := fmt.Sscan(v, &n); err == nil {
			return n
		}
	}
	return def
}
