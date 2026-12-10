package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// jobView is the part of a job the CLI shows.
type jobView struct {
	ID       string `json:"id"`
	Path     string `json:"path"`
	Selector string `json:"selector"`
	Action   string `json:"action"`
	State    string `json:"state"`
	Started  string `json:"started"`
	Progress struct {
		Done  int64  `json:"done"`
		Total int64  `json:"total"`
		Unit  string `json:"unit"`
		Text  string `json:"text"`
	} `json:"progress"`
	Result   map[string]any `json:"result"`
	Problems []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"problems"`
}

func progressText(done, total int64, unit, text string) string {
	s := ""
	switch {
	case total > 0:
		s = fmt.Sprintf("%d of %d %s (%d%%)", done, total, unit, done*100/total)
	case done > 0:
		s = fmt.Sprintf("%d %s", done, unit)
	}
	if text != "" {
		if s != "" {
			s += ": "
		}
		s += text
	}
	return s
}

// watchJob follows a job to its end, printing what it says and how far it is, as the core sends them.
// Ctrl-C leaves it: the job carries on, and the words to pick it up again are printed.
func (c *CLI) watchJob(id string, wantJSON bool, show func(map[string]any) error) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://flintwall/rest/job/"+url.PathEscape(id)+"/watch", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Flintwall-Via", "cli")
	if c.c.Session != "" {
		req.Header.Set("X-Flintwall-Session", c.c.Session)
	}
	resp, err := c.c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var b strings.Builder
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			b.WriteString(sc.Text())
		}
		return fromResponse(Response{Status: resp.StatusCode, Body: []byte(b.String())})
	}
	lines := make(chan []byte, 64)
	go func() {
		defer close(lines)
		br := bufio.NewReaderSize(resp.Body, 1<<20)
		for {
			b, err := br.ReadBytes('\n')
			if len(strings.TrimSpace(string(b))) > 0 {
				lines <- b
			}
			if err != nil {
				return
			}
		}
	}()
	var keys <-chan rune
	if c.o.Term != nil {
		keys = c.o.Term.Keys()
	}
	detach := func() error {
		cancel()
		fmt.Fprintf(c.out, "\nthe job carries on: /job watch %s to follow it, /job cancel %s to stop it\n", id, id)
		return nil
	}
	lastProgress := ""
	for {
		select {
		case b, ok := <-lines:
			if !ok {
				return errors.New("the connection to the core ended before the job did: /job print " + id + " shows where it is")
			}
			if wantJSON {
				c.out.Write(b)
			}
			var l struct {
				Text     *string `json:"text"`
				Progress *struct {
					Done  int64  `json:"done"`
					Total int64  `json:"total"`
					Unit  string `json:"unit"`
					Text  string `json:"text"`
				} `json:"progress"`
				Job *json.RawMessage `json:"job"`
			}
			if json.Unmarshal(b, &l) != nil {
				continue
			}
			switch {
			case l.Text != nil && !wantJSON:
				fmt.Fprintln(c.out, *l.Text)
			case l.Progress != nil && !wantJSON:
				if p := progressText(l.Progress.Done, l.Progress.Total, l.Progress.Unit, l.Progress.Text); p != "" && p != lastProgress {
					lastProgress = p
					if c.o.Term != nil {
						c.o.Term.Progress(p)
					} else {
						fmt.Fprintln(c.errw, p) // not the output: a file written to a pipe is the output
					}
				}
			case l.Job != nil:
				if c.o.Term != nil && lastProgress != "" && !wantJSON {
					c.o.Term.ClearProgress()
				}
				var j jobView
				json.Unmarshal(*l.Job, &j)
				return c.finishJob(j, wantJSON, show)
			}
		case r, ok := <-keys:
			if !ok {
				return errors.New("the terminal closed")
			}
			if r == 0x03 {
				return detach()
			}
		case <-c.o.Interrupt:
			return detach()
		}
	}
}

// finishJob says how a job ended, and fails for one that did not end well.
func (c *CLI) finishJob(j jobView, wantJSON bool, show func(map[string]any) error) error {
	switch j.State {
	case "done":
		if !wantJSON && len(j.Result) > 0 {
			if show != nil {
				return show(j.Result)
			}
			c.printMap(j.Result, "")
		}
		return nil
	case "cancelled":
		return &exitError{code: ExitError, msg: j.Action + " was cancelled"}
	}
	msg := j.Action + " failed"
	if len(j.Problems) > 0 {
		msg = problemLine(j.Problems[0].Code, "", j.Problems[0].Message)
	}
	return &exitError{code: ExitError, msg: msg}
}

// jobCmd is /job: print (the list, or one job), watch, cancel and remove.
func (c *CLI) jobCmd(args []string) error {
	if len(args) == 0 {
		args = []string{"print"}
	}
	verb, rest := args[0], args[1:]
	wantJSON := c.o.JSON
	if n := len(rest); n > 0 && rest[n-1] == "json" {
		wantJSON, rest = true, rest[:n-1]
	}
	id := ""
	if len(rest) > 0 {
		id = rest[0]
	}
	switch verb {
	case "print":
		target := "/rest/job"
		if id != "" {
			target += "/" + url.PathEscape(id)
		}
		r, err := c.c.Do(http.MethodGet, target, nil, false)
		if err != nil {
			return err
		}
		if err := fromResponse(r); err != nil {
			return err
		}
		if wantJSON {
			c.out.Write(r.Body)
			return nil
		}
		if id != "" {
			var out struct {
				Job jobView `json:"job"`
			}
			if err := r.JSON(&out); err != nil {
				return err
			}
			j := out.Job
			c.printMap(map[string]any{"id": j.ID, "action": strings.TrimSpace(j.Path + " " + j.Selector + " " + j.Action), "state": j.State, "started": j.Started,
				"progress": progressText(j.Progress.Done, j.Progress.Total, j.Progress.Unit, j.Progress.Text)}, "")
			return nil
		}
		var out struct {
			Jobs []jobView `json:"jobs"`
		}
		if err := r.JSON(&out); err != nil {
			return err
		}
		if len(out.Jobs) == 0 {
			c.say("no jobs")
		}
		for _, j := range out.Jobs {
			fmt.Fprintf(c.out, "%s  %-9s %s %s  %s\n", j.ID, j.State, j.Path, j.Action, progressText(j.Progress.Done, j.Progress.Total, j.Progress.Unit, j.Progress.Text))
		}
		return nil
	case "watch":
		if id == "" {
			return usageErr("/job watch takes a job's id: /job print lists them")
		}
		return c.watchJob(id, wantJSON, nil)
	case "cancel", "remove":
		if id == "" {
			return usageErr("/job %s takes a job's id: /job print lists them", verb)
		}
		method, target := http.MethodPost, "/rest/job/"+url.PathEscape(id)+"/cancel"
		if verb == "remove" {
			method, target = http.MethodDelete, "/rest/job/"+url.PathEscape(id)
		}
		r, err := c.c.Do(method, target, map[string]any{}, false)
		if err != nil {
			return err
		}
		if err := fromResponse(r); err != nil {
			return err
		}
		c.say(map[string]string{"cancel": "cancelled", "remove": "removed"}[verb])
		return nil
	}
	return usageErr("/job takes print, watch, cancel or remove")
}
