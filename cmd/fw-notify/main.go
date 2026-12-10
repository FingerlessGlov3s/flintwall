// Command fw-notify sends one webhook for the core's triggers, or one alarm mail, as the
// flintwall-notify user: the request as JSON on stdin, the result as JSON on stdout. It holds no state
// and reads no file, so everything it can reach is what the firewall lets flintwall-notify reach.
package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"time"

	"flintwall.org/flintwall/internal/notify"
	"flintwall.org/flintwall/internal/trigger"
)

func main() {
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err == nil {
		os.Stdout.Write(answer(context.Background(), b, notify.SMTP(30*time.Second, nil)))
		return
	}
	json.NewEncoder(os.Stdout).Encode(trigger.Result{Error: "fw-notify: a request it couldn't read"})
}

// answer does the job in b: a mail job has a dest and a msg, and anything else is a webhook request.
func answer(ctx context.Context, b []byte, mail notify.Sender) []byte {
	var probe struct {
		Dest *json.RawMessage `json:"dest"`
	}
	if json.Unmarshal(b, &probe) == nil && probe.Dest != nil {
		return notify.Handle(ctx, b, mail)
	}
	var r trigger.Request
	res := trigger.Result{Error: "fw-notify: a request it couldn't read"}
	if json.Unmarshal(b, &r) == nil {
		res = trigger.Do(ctx, r)
	}
	out, _ := json.Marshal(res)
	return append(out, '\n')
}
