package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// streamAction runs an action over the relay /system/shell uses, printing each line as the core
// sends it, as the program would print it in a shell (A-520). Ctrl-C, or an interrupt from
// Options.Interrupt, asks the core to stop the run, which then prints what it has, such as ping's
// summary; a second one gives up on it and closes the connection, which ends the run too. The
// result's warnings and messages follow the lines. With json, each line is printed as the core sent it.
func (c *CLI) streamAction(target string, body map[string]any, wantJSON bool) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	conn, br, err := c.relay(target+"?stream=1", "flintwall-stream", data)
	if err != nil {
		return err
	}
	defer conn.Close()
	type line struct {
		raw []byte
		err error
	}
	lines := make(chan line, 64)
	gone := make(chan struct{})
	defer close(gone)
	go func() {
		defer close(lines)
		for {
			b, err := br.ReadBytes('\n')
			if len(bytes.TrimSpace(b)) > 0 {
				select {
				case lines <- line{raw: b}:
				case <-gone:
					return
				}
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
	interrupts := 0
	interrupt := func() error {
		interrupts++
		if interrupts > 1 {
			conn.Close()
			return &exitError{code: ExitError, msg: "interrupted: the run was given up on"}
		}
		fmt.Fprintln(c.out, "^C")
		writeFrame(conn, 'd', []byte{0x03})
		return nil
	}
	for {
		select {
		case l, ok := <-lines:
			if !ok {
				if interrupts > 1 {
					return &exitError{code: ExitError, msg: "interrupted: the run was given up on"}
				}
				return errors.New("the connection to the core ended before the run did")
			}
			done, err := c.streamLine(l.raw, wantJSON)
			if done || err != nil {
				return err
			}
		case r, ok := <-keys:
			if !ok {
				return errors.New("the terminal closed")
			}
			if r == 0x03 {
				if err := interrupt(); err != nil {
					return err
				}
			}
		case <-c.o.Interrupt:
			if err := interrupt(); err != nil {
				return err
			}
		}
	}
}

// streamLine prints one line from the core, and reports the run's end.
func (c *CLI) streamLine(raw []byte, wantJSON bool) (bool, error) {
	var l struct {
		Text   *string         `json:"text"`
		Result map[string]any  `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&l); err != nil {
		return true, fmt.Errorf("the core sent a line that isn't JSON: %q", strings.TrimSpace(string(raw)))
	}
	if len(l.Error) > 0 {
		var p struct {
			Status int `json:"status"`
		}
		json.Unmarshal(l.Error, &p)
		if wantJSON {
			c.out.Write(raw)
		}
		return true, fromResponse(Response{Status: p.Status, Body: l.Error})
	}
	if wantJSON {
		c.out.Write(raw)
		return l.Result != nil, nil
	}
	switch {
	case l.Text != nil:
		fmt.Fprintln(c.out, *l.Text)
	case l.Result != nil:
		for _, k := range []string{"warnings", "messages"} {
			if list, ok := l.Result[k].([]any); ok {
				for _, m := range list {
					fmt.Fprintf(c.out, "%s: %v\n", strings.TrimSuffix(k, "s"), m)
				}
			}
		}
		return true, nil
	}
	return false, nil
}
