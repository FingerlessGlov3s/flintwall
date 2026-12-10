package certificate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

// A key stored for an account that isn't registered yet survives a collection run in between;
// a key nothing names and that is old goes (the control).
func TestKeyCollectionKeepsAYoungKey(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	s := newSub(t, memSecrets{}, &now)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := s.storeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	s.gcKeys() // the account's save hasn't happened
	if _, err := s.loadKey(ref); err != nil {
		t.Fatalf("a collection between the key's storing and its account's save took it: %v", err)
	}
	now = now.Add(2 * time.Hour)
	s.gcKeys()
	if _, err := s.loadKey(ref); err == nil {
		t.Error("control: an old key nothing names was kept")
	}
}

func hasAny(l []string, s string) bool { return slices.Contains(l, s) }

// Working on an account's record changes a copy. What the lock guards, which status and the
// state's save read, is replaced whole afterwards and never written to in between. Over IPv4 and IPv6.
func TestAccountRecordIsNotChangedInPlace(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			addr := "127.0.0.1:0"
			if network == "tcp6" {
				addr = "[::1]:0"
			}
			l, err := net.Listen(network, addr)
			if err != nil {
				t.Skipf("no %s here: %v", network, err)
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(`{"renewalInfo":"https://ca.example.org/ari","meta":{"termsOfService":"https://ca.example.org/tos","profiles":{"classic":"x"}}}`))
			}))
			srv.Listener.Close()
			srv.Listener = l
			srv.StartTLS()
			defer srv.Close()
			caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
			if !x509.NewCertPool().AppendCertsFromPEM([]byte(caPEM)) {
				t.Fatal("no PEM")
			}
			now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
			s := newSub(t, memSecrets{}, &now)
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			ref, err := s.storeKey(key)
			if err != nil {
				t.Fatal(err)
			}
			const id = "01J0000000000000000000AC01"
			old := &account{Directory: srv.URL, URL: "https://ca.example.org/acct/1", KeyRef: ref, KeyAlg: "es256",
				Profiles: []string{"old-profile"}, Contact: []string{"mailto:a@example.org"}, Terms: "old terms", LastError: "earlier"}
			s.mu.Lock()
			s.st.Accounts[id] = old
			s.mu.Unlock()
			held := old.Profiles // what a reader with the lock held a moment ago has
			spec := acctSpec{ID: id, Name: "a", Directory: srv.URL, KeyAlg: "es256", Trusted: []string{caPEM}, Terms: true, Contact: []string{"a@example.org"}}
			if _, _, err := s.client(context.Background(), spec, &rateNote{}); err != nil {
				t.Fatal(err)
			}
			if old.Terms != "old terms" || old.LastError != "earlier" || !hasAny(held, "old-profile") || len(held) != 1 {
				t.Errorf("the stored record was changed in place: terms %q, error %q, profiles %v", old.Terms, old.LastError, held)
			}
			s.mu.Lock()
			got := s.st.Accounts[id]
			s.mu.Unlock()
			if got == old || got.Terms != "https://ca.example.org/tos" || !slices.Equal(got.Profiles, []string{"classic"}) || got.LastError != "" || !got.ARI {
				t.Errorf("the new record isn't stored whole: %+v", got)
			}
		})
	}
}

// A wait ends when its context does, rather than sleeping on; a wait nobody cancels lasts its
// time (the control); and a local renewal that falls due during a long wait is asked for.
func TestDNSWaitsEndWithTheirContextAndKeepTheDuties(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	s := newSub(t, memSecrets{}, &now)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := s.wait(ctx, 30*time.Second); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("a wait of half a minute with a dead context: %v after %v", err, time.Since(start))
	}
	start = time.Now()
	if err := s.wait(context.Background(), 60*time.Millisecond); err != nil || time.Since(start) < 50*time.Millisecond {
		t.Errorf("control: an uncancelled wait: %v after %v", err, time.Since(start))
	}

	old := waitStep
	waitStep = 10 * time.Millisecond
	defer func() { waitStep = old }()
	var mu sync.Mutex
	var causes []string
	s.reconcile = func(cause string) { mu.Lock(); causes = append(causes, cause); mu.Unlock() }
	s.running = &State{}
	s.st.Certs = map[string]*issued{"01J0000000000000000000LC01": {RenewAt: now.Add(-time.Minute)}}
	if err := s.wait(context.Background(), 80*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	n := len(causes)
	mu.Unlock()
	if n == 0 {
		t.Error("a renewal that fell due during a long wait wasn't asked for")
	}
}

// An order has the time its own waits take, for each name, and no more than ten minutes when
// it makes none (http-01, the control).
func TestOrderTimeCoversTheDNSWaits(t *testing.T) {
	http01 := acmeSpec{Challenge: "http-01", Names: []string{"a.example.org"}}
	if got := orderTime(http01); got != 10*time.Minute {
		t.Errorf("control: http-01 %v", got)
	}
	dns := acmeSpec{Challenge: "dns-01", Names: []string{"a.example.org", "b.example.org"}, DNS: &dnsSpec{Delay: 15 * time.Minute}}
	if got := orderTime(dns); got < 10*time.Minute+2*15*time.Minute {
		t.Errorf("dns-01 with a 15 minute delay for two names: %v", got)
	}
	ctx, cancel := orderContext(context.Background(), dns)
	defer cancel()
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) < 10*time.Minute+2*15*time.Minute-time.Minute {
		t.Errorf("an order's context has the deadline %v", time.Until(dl))
	}
	dns.DNS.CheckVisible = true
	if got := orderTime(dns); got < 10*time.Minute+2*(15*time.Minute+5*time.Minute) {
		t.Errorf("dns-01 with a visibility check: %v", got)
	}
}
