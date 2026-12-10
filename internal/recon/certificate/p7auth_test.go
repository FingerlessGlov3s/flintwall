package certificate

import (
	"context"
	"crypto"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// An ACME CA's Retry-After is bounded. Deny: ten years, and a value that overflows a duration, are
// held to a day and to the default hour; neither is "tried again on every pass". Controls: ordinary values
// (seconds and a date) are taken as sent, and an unreadable one is the hour.
func TestP7RetryAfterIsBounded(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"", time.Hour},
		{"120", 120 * time.Second},
		{now.Add(2 * time.Hour).Format(http.TimeFormat), 2 * time.Hour},
		{"315360000", 24 * time.Hour},           // ten years
		{"1000000000000", 24 * time.Hour},       // 10^12 seconds overflows a duration in nanoseconds
		{"9223372036854775807", 24 * time.Hour}, // the largest integer
		{"99999999999999999999999", time.Hour},  // not an integer any more: unreadable
		{"-5", time.Second},                     // never less than a second
		{"soon", time.Hour},
		{now.AddDate(10, 0, 0).Format(http.TimeFormat), 24 * time.Hour},
		{now.Add(-time.Hour).Format(http.TimeFormat), time.Second}, // a date already past
	} {
		if got := retryAfter(tc.in, now); got != tc.want {
			t.Errorf("Retry-After %q: %v, want %v", tc.in, got, tc.want)
		}
	}
}

// The alarm names the next try.
func TestP7AcmeAlarmNamesTheNextTry(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := newSub(t, memSecrets{}, &now)
	s.st.Runs["id1"] = &run{Failures: 2, LastError: "rate limited", RetryAfter: now.Add(6 * time.Hour)}
	s.st.Runs["id2"] = &run{Failures: 1, LastError: "no"}
	alerts := s.Alerts(context.Background(), State{Names: map[string]string{"id1": "web", "id2": "mail"}})
	var web, mail string
	for _, a := range alerts {
		switch a.Kind {
		case "certificate-acme-failed:web":
			web = a.Detail
		case "certificate-acme-failed:mail":
			mail = a.Detail
		}
	}
	if !strings.Contains(web, "the next try is after 2026-01-02T09:04:05Z") {
		t.Errorf("the alarm does not name the next try: %q", web)
	}
	if mail == "" || strings.Contains(mail, "next try") {
		t.Errorf("control: an order with no time to wait for says one: %q", mail)
	}
}

func accountWithKey(t *testing.T, s *Subsystem) (oldRef string) {
	t.Helper()
	k, err := accountKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	ref, err := s.storeKey(k)
	if err != nil {
		t.Fatal(err)
	}
	s.st.Accounts["acct"] = &account{Directory: "https://ca.example", URL: "https://ca.example/acct/1", KeyRef: ref, KeyAlg: "ecdsa-p256"}
	return ref
}

// A key store that cannot be written is found out before the CA is asked, so the CA never knows a key
// the box lacks. Deny: the store fails, the rollover is never called, and the account keeps its key. Control: a
// store that works gets the rollover, and the new key is then the account's, with nothing left pending. A CA that
// refuses leaves the old key and drops the pending one.
func TestP7RollKeyStoresBeforeTheCAIsAsked(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := newSub(t, memSecrets{}, &now)
	old := accountWithKey(t, s)
	asked := 0
	rollover := func(context.Context, crypto.Signer) error { asked++; return nil }
	if _, err := s.rollKey(context.Background(), "acct", "ecdsa-p384", func(crypto.Signer) (string, error) { return "", errors.New("locked") }, rollover); err == nil || asked != 0 {
		t.Fatalf("a store that fails: err %v, the CA asked %d times", err, asked)
	}
	if a := s.st.Accounts["acct"]; a.KeyRef != old || a.NextKeyRef != "" {
		t.Errorf("a failed store changed the account: %+v", a)
	}
	// A CA that refuses.
	if _, err := s.rollKey(context.Background(), "acct", "ecdsa-p384", s.storeKey, func(context.Context, crypto.Signer) error {
		return &acme.Error{StatusCode: 403, ProblemType: "urn:ietf:params:acme:error:unauthorized", Detail: "no"}
	}); err == nil {
		t.Fatal("a refusing CA gave no error")
	}
	if a := s.st.Accounts["acct"]; a.KeyRef != old || a.NextKeyRef != "" || a.KeyAlg != "ecdsa-p256" {
		t.Errorf("a refusing CA changed the account: %+v", a)
	}
	// A-3998: an answer lost (a timeout, a reset) may follow the CA taking the key, so the key stays
	// pending for settleKey to ask about, and the old one stays the account's until then.
	if _, err := s.rollKey(context.Background(), "acct", "ecdsa-p384", s.storeKey, func(context.Context, crypto.Signer) error {
		return context.DeadlineExceeded
	}); err == nil {
		t.Fatal("a lost answer gave no error")
	}
	if a := s.st.Accounts["acct"]; a.KeyRef != old || a.NextKeyRef == "" || a.NextKeyAlg != "ecdsa-p384" {
		t.Errorf("a lost answer dropped the pending key: %+v", a)
	} else if _, err := s.loadKey(a.NextKeyRef); err != nil {
		t.Errorf("the pending key is not in the store: %v", err)
	}
	s.st.Accounts["acct"].NextKeyRef, s.st.Accounts["acct"].NextKeyAlg = "", ""
	// Control.
	url, err := s.rollKey(context.Background(), "acct", "ecdsa-p384", s.storeKey, rollover)
	if err != nil || asked != 1 || url == "" {
		t.Fatalf("control: err %v, asked %d, url %q", err, asked, url)
	}
	if a := s.st.Accounts["acct"]; a.KeyRef == old || a.KeyAlg != "ecdsa-p384" || a.NextKeyRef != "" {
		t.Errorf("control: the account after a roll: %+v", a)
	}
}

// A roll the box did not finish (a stop, or a save that failed, after the CA agreed) is settled by asking
// the CA which key it answers to. Cases: only the new key answers (it becomes the account's), only the old key
// answers (the pending one is dropped), neither (an error, and both keys are kept).
func TestP7SettleKeyFindsTheKeyTheCAHas(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers string // "old", "new" or ""
	}{{"new", "new"}, {"old", "old"}, {"neither", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			s := newSub(t, memSecrets{}, &now)
			old := accountWithKey(t, s)
			nk, _ := accountKey("ecdsa-p384")
			ref, err := s.storeKey(nk)
			if err != nil {
				t.Fatal(err)
			}
			s.st.Accounts["acct"].NextKeyRef, s.st.Accounts["acct"].NextKeyAlg = ref, "ecdsa-p384"
			oldKey, _ := s.loadKey(old)
			probe := func(k crypto.Signer) error {
				if (tc.answers == "old" && k.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(oldKey.Public())) ||
					(tc.answers == "new" && k.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(nk.Public())) {
					return nil
				}
				return errors.New("unauthorized")
			}
			_, err = s.settleKey("acct", probe)
			a := s.st.Accounts["acct"]
			switch tc.answers {
			case "new":
				if err != nil || a.KeyRef != ref || a.KeyAlg != "ecdsa-p384" || a.NextKeyRef != "" {
					t.Errorf("err %v, account %+v", err, a)
				}
			case "old":
				if err != nil || a.KeyRef != old || a.NextKeyRef != "" {
					t.Errorf("err %v, account %+v", err, a)
				}
			default:
				if err == nil || a.KeyRef != old || a.NextKeyRef != ref {
					t.Errorf("err %v, account %+v", err, a)
				}
			}
		})
	}
}

// A deactivate whose save fails says so, and does not answer "deactivated". Control: the same call
// with a state that can be written answers and the state file says deactivated.
func TestDeactivateSaysWhenTheSaveFails(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := newSub(t, memSecrets{}, &now)
	accountWithKey(t, s)
	out, err := s.markDeactivated("acct", "https://ca.example/acct/1")
	if err != nil || out["deactivated"] != "https://ca.example/acct/1" {
		t.Fatalf("control: %v %v", out, err)
	}
	if data, _ := os.ReadFile(s.statePath()); !strings.Contains(string(data), `"deactivated": true`) {
		t.Errorf("control: the file does not say deactivated: %s", data)
	}
	// A directory where the file goes: the atomic write cannot replace it.
	os.Remove(s.statePath())
	if err := os.Mkdir(s.statePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.markDeactivated("acct", "https://ca.example/acct/1"); err == nil {
		t.Error("a failed save was answered as deactivated")
	}
}
