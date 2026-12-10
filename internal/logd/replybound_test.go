package logd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The client reads a reply line up to a bound. A line past it is an error after reading no
// more than the bound plus what the socket and the reader buffer, and the connection is dropped.
// Controls: a line just under the bound is returned; a read reply may be longer than another.
func TestAReplyLineIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    int
		ok   bool
	}{{"just under", maxReplyLine - 4096, true}, {"over", maxReplyLine + 4096, false}} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "l.sock")
			ln, err := net.Listen("unix", path)
			if err != nil {
				t.Skipf("no unix sockets here: %v", err)
			}
			defer ln.Close()
			var sent atomic.Int64
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadBytes('\n')
				var req Request
				_ = json.Unmarshal(line, &req)
				head := fmt.Sprintf(`{"id":%d,"pad":"`, req.ID)
				pad := bytes.Repeat([]byte("x"), tc.n-len(head)-3)
				for _, part := range [][]byte{[]byte(head), pad, []byte("\"}\n")} {
					for len(part) > 0 {
						k := min(len(part), 1<<20)
						w, err := c.Write(part[:k])
						sent.Add(int64(w))
						if err != nil {
							return
						}
						part = part[k:]
					}
				}
			}()
			cl := &Client{Path: path, Timeout: 20 * time.Second}
			_, err = cl.call(context.Background(), Request{Op: "status"})
			if tc.ok {
				if err != nil {
					t.Fatalf("control: a line under the bound: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "longer than") {
				t.Fatalf("a line over the bound: %v", err)
			}
			// Logd answered, so this is not "not answering"
			if !errors.Is(err, ErrReplyTooBig) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("a line over the bound is a reply too big, not logd away: %v", err)
			}
			if got := sent.Load(); got > int64(maxReplyLine)+16<<20 {
				t.Fatalf("the peer was let send %d bytes", got)
			}
		})
	}
}
