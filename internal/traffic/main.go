package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

// Main is the helper's whole life (`flintwalld traffic`): read one JSON Spec from the first line of
// stdin, open the ring, write one JSON table per interval to stdout, and end at the duration, on a
// signal, or when stdin closes (the core went, or asked it to stop). It runs as the capture user with
// CAP_NET_RAW and nothing else, so a packet that breaks it breaks only this process (A-1537).
func Main(stdin io.Reader, stdout, stderr io.Writer) int {
	var sp Spec
	dec := json.NewDecoder(io.LimitReader(stdin, 64<<10))
	if err := dec.Decode(&sp); err != nil {
		fmt.Fprintln(stderr, "traffic: the run's settings can't be read:", err)
		return 2
	}
	if _, err := NewFilter(sp); err != nil {
		fmt.Fprintln(stderr, "traffic:", err)
		return 2
	}
	src, err := OpenSource(sp)
	if err != nil {
		fmt.Fprintln(stderr, "traffic:", err)
		return 1
	}
	defer src.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The core stopping the run closes stdin.
	go func() {
		io.Copy(io.Discard, stdin)
		stop()
	}()
	if err := Run(ctx, sp, src, stdout); err != nil {
		fmt.Fprintln(stderr, "traffic:", err)
		return 1
	}
	return 0
}
