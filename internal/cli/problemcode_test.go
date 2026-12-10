package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// The product's E- and W- codes are shown in the CLI's refusals: the typed refusals of the subsystems carry
// the code beside the message, and the CLI puts it first (P7C-3). A code the message already says is not said
// twice. Control: the same problem with no code prints the message alone.
func TestCLIShowsTheProductCodeOfARefusal(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"a typed refusal with no path", `{"status":409,"problems":[{"severity":"error","code":"E-UPDATE-BUSY","message":"an update is armed: cancel it first"}]}`,
			"E-UPDATE-BUSY: an update is armed: cancel it first"},
		{"a refusal naming a field", `{"problems":[{"severity":"error","code":"E-TYPE","path":"/system/update","field":"ack","message":"must be a word"}]}`,
			"E-TYPE /system/update ack: must be a word"},
		{"a warning", `{"problems":[{"severity":"warning","code":"W-UPDATE-TRIAL","path":"/system/update","message":"a trial is on"}]}`,
			"W-UPDATE-TRIAL /system/update: a trial is on"},
		{"a message that has the code", `{"problems":[{"severity":"error","code":"E-OLD","message":"E-OLD: said already"}]}`, "E-OLD: said already"},
		{"control: no code", `{"problems":[{"severity":"error","message":"plain"}]}`, "plain"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := ProblemText([]byte(c.body))
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if strings.Count(got, strings.Fields(c.want)[0]) > 1 && c.name == "a message that has the code" {
				t.Errorf("the code is said twice: %q", got)
			}
		})
	}
}

// A job that failed says its code too, as the install action of the update does when another is armed.
func TestCLIShowsTheProductCodeOfAFailedJob(t *testing.T) {
	var j jobView
	if err := json.Unmarshal([]byte(`{"action":"install","state":"failed","problems":[{"code":"E-UPDATE-BUSY","message":"an update is armed: cancel it first"}]}`), &j); err != nil {
		t.Fatal(err)
	}
	c := &CLI{}
	err := c.finishJob(j, false, nil)
	if err == nil || err.Error() != "E-UPDATE-BUSY: an update is armed: cancel it first" {
		t.Errorf("a failed job: %v", err)
	}
	j.Problems[0].Code = ""
	if err := c.finishJob(j, false, nil); err == nil || err.Error() != "an update is armed: cancel it first" {
		t.Errorf("control, no code: %v", err)
	}
}
