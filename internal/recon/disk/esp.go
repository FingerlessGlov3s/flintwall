package disk

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/recon"
)

// ESPState is one disk's boot partition, as `fw-platform esp-status` reports it.
type ESPState struct {
	Disk   string   `json:"disk"`
	InStep bool     `json:"in-step"`
	Entry  bool     `json:"entry"`
	Detail string   `json:"detail,omitempty"`
	Differ []string `json:"differ,omitempty"`
	// Gone says the disk is a pool member the machine no longer lists: there is no boot partition to
	// look at, and the pool's own alarm says the disk is gone.
	Gone bool `json:"gone,omitempty"`
}

// espEvery is how long a reading of the boot partitions is kept: reading them mounts each.
const espEvery = 10 * time.Minute

// ParseESP reads esp-status's output.
func ParseESP(out []byte) ([]ESPState, error) {
	var st []ESPState
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, fmt.Errorf("esp-status said something else: %w", err)
	}
	return st, nil
}

// ESPRecords is each boot partition as the status's esp holds it (A-4660).
func ESPRecords(st []ESPState) []map[string]any {
	out := make([]map[string]any, 0, len(st))
	for _, s := range st {
		r := map[string]any{"disk": s.Disk, "present": !s.Gone}
		if !s.Gone {
			r["in-step"], r["boot-entry"] = s.InStep, s.Entry
			if !s.InStep && s.Detail != "" {
				r["detail"] = s.Detail
			}
		}
		out = append(out, r)
	}
	return out
}

// ESPLines is the text for each boot partition, as check-esp answers.
func ESPLines(st []ESPState) []string {
	out := []string{}
	for _, s := range st {
		if s.Gone {
			out = append(out, fmt.Sprintf("%s: not on this machine", s.Disk))
			continue
		}
		step := "in step with the running one"
		if !s.InStep {
			step = "NOT in step with the running one"
			if s.Detail != "" {
				step += " (" + s.Detail + ")"
			}
		}
		entry := "boot entry present"
		if !s.Entry {
			entry = "boot entry MISSING"
		}
		out = append(out, fmt.Sprintf("%s: %s, %s", s.Disk, step, entry))
	}
	return out
}

// ESPAlerts is disk-esp: a boot partition that is not in step, or has no boot entry, is a disk the
// box might not boot from. A mirror's second disk is the one that matters the day the first fails.
func ESPAlerts(st []ESPState) []recon.Alert {
	var out []recon.Alert
	for _, s := range st {
		if s.Gone {
			continue
		}
		var why []string
		if !s.InStep {
			d := "its boot partition is not in step with the running one"
			if s.Detail != "" {
				d += " (" + s.Detail + ")"
			}
			why = append(why, d)
		}
		if !s.Entry {
			why = append(why, "the firmware has no boot entry for it")
		}
		if len(why) > 0 {
			out = append(out, recon.Alert{Kind: "disk-esp:" + s.Disk, Severity: alarm.Warning, Detail: strings.Join(why, "; ") + ": sync-esp puts it right"})
		}
	}
	return out
}

// esp reads the boot partitions, at most every espEvery unless force is set. An error leaves the alarms
// as they were (the caller holds them) and says why. Reads that arrive while one is running share
// its answer, so a page polling status can't queue a read behind a read: each read mounts
// every boot partition and hashes what is on it, under the lock the updates take.
func (p *PoolSub) esp(ctx context.Context, force bool) ([]ESPState, error) {
	if p.o.FWPlatform == "" {
		return nil, unavailable("E-DISK-11", "no fw-platform to read the boot partitions with")
	}
	now := p.d.o.Now()
	p.mu.Lock()
	if !force && p.espRead && now.Sub(p.espAt) < espEvery {
		st := p.espLast
		p.mu.Unlock()
		return st, nil
	}
	if f := p.espFlight; f != nil {
		p.mu.Unlock()
		select {
		case <-f.done:
			return f.st, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &espFlight{done: make(chan struct{})}
	p.espFlight = f
	p.mu.Unlock()
	f.st, f.err = p.readESP(ctx, now)
	p.mu.Lock()
	p.espFlight = nil
	p.mu.Unlock()
	close(f.done)
	return f.st, f.err
}

// espFlight is a reading in progress and what it will answer.
type espFlight struct {
	done chan struct{}
	st   []ESPState
	err  error
}

func (p *PoolSub) readESP(ctx context.Context, now time.Time) ([]ESPState, error) {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	// A replaced disk keeps its boot entry and files until the resilver has ended (A-3486); this takes them then.
	if out, err := p.d.o.Exec(cctx, p.o.FWPlatform, "retire-pending"); err != nil {
		return nil, fmt.Errorf("fw-platform retire-pending: %s", lastLine(out, err))
	}
	out, err := p.d.o.Exec(cctx, p.o.FWPlatform, "esp-status")
	if err != nil {
		return nil, fmt.Errorf("fw-platform esp-status: %s", lastLine(out, err))
	}
	st, err := ParseESP(out)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.espLast, p.espAt, p.espRead = st, now, true
	p.mu.Unlock()
	return st, nil
}

// espChecked is when the boot partitions were last read, or "" for never.
func (p *PoolSub) espChecked() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.espRead {
		return ""
	}
	return p.espAt.UTC().Format(time.RFC3339)
}

// checkESP reads the boot partitions now, whatever the last reading says: the action for an operator
// who wants a fresh look (check-esp).
func (p *PoolSub) checkESP(ctx context.Context) (map[string]any, error) {
	st, err := p.esp(ctx, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{"esp": ESPLines(st), "checked": p.espChecked()}, nil
}

func (p *PoolSub) syncESP(ctx context.Context) (map[string]any, error) {
	if p.o.FWPlatform == "" {
		return nil, unavailable("E-DISK-11", "no fw-platform to write the boot partitions with")
	}
	if err := p.begin("sync-esp"); err != nil {
		return nil, err
	}
	defer p.end()
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute) // as the wipe
	defer cancel()
	recon.Report(ctx, 0, 1, "steps", "copying the boot partition to every disk")
	out, err := p.d.o.Exec(cctx, p.o.FWPlatform, "sync-esp")
	if err != nil {
		return nil, fmt.Errorf("fw-platform sync-esp: %s", lastLine(out, err))
	}
	recon.Report(ctx, 1, 1, "steps", "boot partitions copied")
	p.mu.Lock()
	p.espRead = false // the next look is a fresh one
	p.mu.Unlock()
	return map[string]any{"log": string(out)}, nil
}
