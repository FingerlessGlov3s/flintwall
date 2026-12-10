package cli

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Shell is /system/shell: a root shell the core starts on a terminal it relays (A-126). The
// keys go to it framed, and its output comes back as it is, until it exits, which returns to
// the CLI.
func (c *CLI) Shell() error {
	if c.o.Term == nil {
		return usageErr("/system/shell needs a terminal: /system/shell command=\"...\" runs one command without one")
	}
	w, h := c.o.Term.Size()
	q := url.Values{"rows": {strconv.Itoa(h)}, "cols": {strconv.Itoa(w)}, "term": {os.Getenv("TERM")}}
	conn, br, err := c.relay("/rest/system/shell/open?"+q.Encode(), "flintwall-shell", nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	fmt.Fprintln(c.out, "Root shell on the box. Changes by hand show as drift. exit returns to the CLI.")
	done := make(chan struct{})
	var wmu sync.Mutex // the keys and the window's size both write frames
	go watchSize(c.o.Term.Size, w, h, func(cols, rows int) error {
		wmu.Lock()
		defer wmu.Unlock()
		return writeFrame(conn, 'w', windowPayload(rows, cols))
	}, done, sizeEvery)
	go func() {
		io.Copy(c.raw, br) // the shell's output is the terminal's own: its colours, returns and screens are not text to show
		close(done)
	}()
	keys := c.o.Term.Keys()
	for {
		select {
		case <-done:
			// The terminal's own return and new line, not text: through c.out it would show as an escape (A-4347).
			fmt.Fprint(c.raw, "\r\n")
			return nil
		case r, ok := <-keys:
			if !ok {
				return errors.New("the terminal closed")
			}
			if err := writeFrame(conn, 'd', []byte(string(r))); err != nil {
				<-done
				return nil
			}
		}
	}
}

// relay opens the relay /system/shell and the tools' live output use: a POST on a connection of its
// own, which the core takes over with a 101, after which what comes down is the output and what goes
// up is frames. Any other answer is the error it says.
func (c *CLI) relay(target, upgrade string, body []byte) (net.Conn, *bufio.Reader, error) {
	conn, err := net.Dial("unix", c.c.Socket)
	if err != nil {
		return nil, nil, err
	}
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: flintwall\r\nX-Flintwall-Via: cli\r\nX-Flintwall-Session: %s\r\nUpgrade: %s\r\nConnection: Upgrade\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n",
		target, c.c.Session, upgrade, len(body))
	conn.Write(body)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		conn.Close()
		if err := fromResponse(Response{Status: resp.StatusCode, Body: data}); err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("the core answered %d where a relay was asked for", resp.StatusCode)
	}
	return conn, br, nil
}

// sizeEvery is how often a relayed shell's window size is looked at: a terminal's resize reaches the CLI as a new
// size, and the shell is told it within this (A-4346). Tests shorten it.
var sizeEvery = 250 * time.Millisecond

// watchSize tells the shell each new size of the terminal it is relayed to, as the core's 'w' frame (rows, then
// columns), until done: the shell was opened at the size of the moment, and a resize after that must reach it.
func watchSize(size func() (int, int), w, h int, send func(cols, rows int) error, done <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			nw, nh := size()
			if nw == w && nh == h {
				continue
			}
			w, h = nw, nh
			if send(w, h) != nil {
				return
			}
		}
	}
}

// windowPayload is the 'w' frame's payload: rows, then columns, two bytes each (internal/api/shell.go).
func windowPayload(rows, cols int) []byte {
	p := make([]byte, 4)
	binary.BigEndian.PutUint16(p, uint16(rows))
	binary.BigEndian.PutUint16(p[2:], uint16(cols))
	return p
}

func writeFrame(w io.Writer, kind byte, payload []byte) error {
	hdr := []byte{kind, 0, 0}
	binary.BigEndian.PutUint16(hdr[1:], uint16(len(payload)))
	if _, err := w.Write(append(hdr, payload...)); err != nil {
		return err
	}
	return nil
}

// shellCommand is /system/shell command="...": one command as root, its output on stdout,
// and its exit status as this command's.
func (c *CLI) shellCommand(o *Object, args []string) error {
	cmd := ""
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "command="); ok {
			cmd = v
		} else {
			return usageErr("/system/shell command=\"...\"")
		}
	}
	r, err := c.c.Do(http.MethodPost, RestPath(o.Path, "action", "command"), map[string]any{"command": cmd}, false)
	if err != nil {
		return err
	}
	if err := fromResponse(r); err != nil {
		return err
	}
	var out struct {
		Output    string `json:"output"`
		Status    int    `json:"exit-status"`
		Truncated bool   `json:"output-truncated"`
		Dropped   int64  `json:"dropped-bytes"`
	}
	r.JSON(&out)
	fmt.Fprint(c.out, out.Output)
	if out.Truncated {
		fmt.Fprintf(c.errw, "\n(the output was cut at %d bytes: %d more weren't kept)\n", len(out.Output), out.Dropped)
	}
	if out.Status != 0 {
		return &exitError{code: ExitError, msg: fmt.Sprintf("the command exited %d", out.Status)}
	}
	return nil
}
