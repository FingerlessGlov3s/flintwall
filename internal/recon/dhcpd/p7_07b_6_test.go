package dhcpd

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// An answer from Kea's control socket that never ends is refused at a bound, well before
// the deadline. The control is a page of 2,000 leases (IPv4 and IPv6 forms), read whole.
func TestControlAnswerIsBounded(t *testing.T) {
	// An unending string: an opening of a JSON text and then filler, bigger than the small bound.
	filler := append([]byte(`{"result":0,"text":"`), bytes.Repeat([]byte("x"), answerLimitSmall+(1<<20))...)
	sock := bigKea(t, filler)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	_, err := Control{Socket: sock}.Call(ctx, "status-get", nil)
	if err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("an endless answer: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("took %v: the deadline stopped it, not the bound", time.Since(start))
	}
	for _, fam := range []int{4, 6} {
		var reply []byte
		if fam == 4 {
			reply = keaReply(t, scaleKea4(2000))
		} else {
			reply = keaReply(t, scaleKea6(2000))
		}
		sock := bigKea(t, reply)
		cmd := map[int]string{4: "lease4-get-page", 6: "lease6-get-page"}[fam]
		a, err := Control{Socket: sock}.Call(ctx, cmd, map[string]any{"from": "start", "limit": 2000})
		if err != nil || len(a.Arguments) < 1000 {
			t.Errorf("control v%d: a page of 2000 leases: %v (%d bytes)", fam, err, len(a.Arguments))
		}
	}
}
