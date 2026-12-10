package box

import (
	"encoding/json"
	"os"
	"time"
)

// TimerResult is one watchdog driver's self-test.
type TimerResult struct {
	Driver string    `json:"driver"`
	Result string    `json:"result"` // reset, reset-unflagged, no-reset, not-found
	At     time.Time `json:"at"`
}

// SelfTest is the board self-test's record (A-344, D-79): whether the firmware honours BootNext, and
// which timer really resets the box.
type SelfTest struct {
	BootNext string        `json:"boot-next,omitempty"` // honoured or ignored
	Timers   []TimerResult `json:"timers,omitempty"`
	Proved   string        `json:"proved,omitempty"`
	// Unflagged is a timer whose driver reports no reset cause, after which the box restarted inside the
	// timer's timeout on a boot it calls unclean: very likely the timer's doing, not proved by it
	// (A-1745). It is shown in status and the preflight asks for the acknowledgement once; nothing is
	// recorded for the boot to use.
	Unflagged string `json:"unflagged,omitempty"`
	// UnflaggedResets is how many self-tests in a row saw Unflagged restart the box as the first did.
	// Two let the operator accept it (A-2375); a self-test where it does not reset forgets it.
	UnflaggedResets int `json:"unflagged-resets,omitempty"`
	// Accepted is a driver an operator accepted as the board's watchdog after two such self-tests,
	// with who and when; it is Proved by acceptance, not by the timer's own word (A-2375).
	Accepted   string    `json:"accepted,omitempty"`
	AcceptedBy string    `json:"accepted-by,omitempty"`
	AcceptedAt time.Time `json:"accepted-at,omitempty"`
	// Entry is the boot entry the BootNext proof asked for, and Error why a self-test could not finish.
	Entry string `json:"entry,omitempty"`
	Error string `json:"error,omitempty"`
	// Phase is where a self-test spanning reboots is: bootnext, then timer:<driver>.
	Phase   string    `json:"phase,omitempty"`
	Updated time.Time `json:"updated"`
}

func readSelftest(p Paths) (SelfTest, error) {
	var s SelfTest
	b, err := os.ReadFile(p.state(selftestFile))
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func writeSelftest(p Paths, s SelfTest) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p.state(selftestFile), b, 0o600)
}
