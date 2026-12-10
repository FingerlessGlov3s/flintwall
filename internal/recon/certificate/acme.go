package certificate

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"flintwall.org/flintwall/internal/certs"
	"flintwall.org/flintwall/internal/certs/dnsupdate"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// The worker: local renewals as they fall due, ACME orders one at a time, and the CA's renewal
// information. An order runs outside the engine's lock, as an http-01 challenge needs a pass of its
// own to open port 80, and another to close it.

// Run is the worker. reconcile asks the engine for a pass, and returns once it's done.
func (s *Subsystem) Run(ctx context.Context, reconcile func(cause string)) {
	s.mu.Lock()
	s.reconcile = reconcile
	s.mu.Unlock()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	defer s.responder.stop()
	for {
		select {
		case <-ctx.Done():
			return
		case cause := <-s.kick:
			if !strings.HasPrefix(cause, "order ") {
				reconcile(cause)
			}
		case <-tick.C:
		}
		s.pass(ctx)
	}
}

func (s *Subsystem) pass(ctx context.Context) {
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if running == nil {
		return
	}
	if s.localDuties(running) {
		return
	}
	now := s.o.Now()
	ids := make([]string, 0, len(running.ACME))
	for id := range running.ACME {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		spec := running.ACME[id]
		s.mu.Lock()
		r, is := s.st.Runs[id], s.st.Certs[id]
		var need bool
		var because string
		var ariDue bool
		if r != nil {
			need, because = r.Queued, r.Because
			if is != nil && is.Revoked != "" {
				need, because = true, "revoked"
			}
			if !need && is != nil && !is.RenewAt.IsZero() && !now.Before(is.RenewAt) {
				need, because = true, "renewal due by "+is.RenewFrom
			}
			if need && now.Before(r.RetryAfter) {
				need = false
			}
			ariDue = is != nil && spec.ARI && !is.ARINext.IsZero() && !now.Before(is.ARINext)
		}
		s.mu.Unlock()
		if r == nil {
			continue
		}
		if need {
			s.order(ctx, spec, because)
			return // one order a pass
		}
		if ariDue {
			s.refreshARI(ctx, spec)
		}
	}
}

// localDuties is the part of a pass that is about the box's own certificates: the management
// certificate's addresses and the local renewals that have fallen due. It says true when it asked for a
// pass that makes the rest of this one stale. An order's long waits run it too, so waiting out
// a slow secondary doesn't leave a renumbered management port on its old certificate.
func (s *Subsystem) localDuties(running *State) (stale bool) {
	s.mu.Lock()
	now := s.o.Now()
	due := false
	for id, is := range s.st.Certs {
		if _, acme := s.st.Runs[id]; !acme && !is.RenewAt.IsZero() && !now.Before(is.RenewAt) {
			due = true
		}
	}
	s.mu.Unlock()
	// With no management address in the config the kernel's are used (A-1956), and the kernel is
	// the one that changes them: a DHCP or SLAAC address arriving after the boot's first pass makes
	// the CA, and a renumbered port the certificate, within one tick.
	if running.CA.FromKernel {
		if now := kernelMgmtAddresses(s.o.KernelPrefixes, running.CA.KernelIfaces); !slices.Equal(now, running.CA.Kernel) {
			s.reconcile("the management port's addresses changed")
			return true
		}
	}
	if due {
		s.reconcile("certificate renewal due")
	}
	return false
}

// waitStep is how often a long wait looks at the box's own duties.
var waitStep = 10 * time.Second

// wait sleeps for d, or until ctx ends, which it says by returning its error, and looks at the local
// duties every waitStep while it does.
func (s *Subsystem) wait(ctx context.Context, d time.Duration) error {
	for d > 0 {
		step := min(d, waitStep)
		t := time.NewTimer(step)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		d -= step
		if d > 0 {
			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if running != nil {
				s.localDuties(running)
			}
		}
	}
	return ctx.Err()
}

// orderTime is how long an order has: ten minutes, and for dns-01 the waits it makes itself (the
// server's visibility check of up to half a minute and the propagation delay, for each name), which a
// deadline of ten minutes alone ended in a dead context after the wait, every time.
func orderTime(spec acmeSpec) time.Duration {
	d := 10 * time.Minute
	if spec.Challenge == "dns-01" && spec.DNS != nil {
		per := spec.DNS.Delay
		if spec.DNS.CheckVisible {
			per += 5 * time.Minute // 30 lookups, each up to the exchange timeout
		}
		d += time.Duration(max(len(spec.Names), 1)) * per
	}
	return d
}

// orderContext is the context an order runs under, with orderTime's deadline.
func orderContext(ctx context.Context, spec acmeSpec) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, orderTime(spec))
}

// rateNote is what the CA said about its rate limit during one exchange.
type rateNote struct {
	mu    sync.Mutex
	until time.Time
}

// maxRetryAfter bounds what a CA may ask us to wait: a rate limit that says years is a fault or an attack, and
// a day is as long as the order is left alone before it asks again.
const maxRetryAfter = 24 * time.Hour

// retryAfter reads a Retry-After header: seconds or a date. An unreadable value, or one that would overflow
// a duration, is the default hour; anything is held to a day, and to at least a second.
func retryAfter(v string, now time.Time) time.Duration {
	wait := time.Hour
	if v != "" {
		if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
			wait = time.Duration(min(secs, int64(maxRetryAfter/time.Second))) * time.Second
		} else if t, err := http.ParseTime(v); err == nil {
			wait = t.Sub(now)
		}
	}
	return min(max(wait, time.Second), maxRetryAfter)
}

func (s *Subsystem) backoff(rl *rateNote) func(n int, r *http.Request, res *http.Response) time.Duration {
	return func(n int, r *http.Request, res *http.Response) time.Duration {
		if res != nil && res.StatusCode == http.StatusTooManyRequests {
			wait := retryAfter(res.Header.Get("Retry-After"), s.o.Now())
			rl.mu.Lock()
			rl.until = s.o.Now().Add(max(wait, time.Second))
			rl.mu.Unlock()
			return 0 // no retry now: the next attempt waits for the CA's time
		}
		if n > 4 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
}

// httpClient is the HTTPS client for a directory, trusting its trusted rows, or the system's.
func (s *Subsystem) httpClient(trusted []string) (*http.Client, error) {
	pool := x509.NewCertPool()
	if len(trusted) == 0 {
		if data, err := os.ReadFile(s.o.SystemBundle); err == nil {
			pool.AppendCertsFromPEM(data)
		} else if sys, err := x509.SystemCertPool(); err == nil {
			pool = sys
		}
	}
	for _, p := range trusted {
		if !pool.AppendCertsFromPEM([]byte(p)) {
			return nil, errors.New("a trusted-certs row is disabled, isn't a trusted row, or holds no certificate")
		}
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: nil,
		DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext, TLSHandshakeTimeout: 15 * time.Second}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}, nil
}

// dirInfo is what the directory says beyond what x/crypto reads: renewal information and profiles.
type dirInfo struct {
	RenewalInfo string `json:"renewalInfo"`
	Meta        struct {
		Terms       string            `json:"termsOfService"`
		Website     string            `json:"website"`
		EABRequired bool              `json:"externalAccountRequired"`
		Profiles    map[string]string `json:"profiles"`
	} `json:"meta"`
}

func (s *Subsystem) directory(ctx context.Context, hc *http.Client, url string) (dirInfo, error) {
	var d dirInfo
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return d, err
	}
	res, err := hc.Do(req)
	if err != nil {
		return d, fmt.Errorf("the ACME directory can't be reached: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return d, fmt.Errorf("the ACME directory answered %s", res.Status)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&d); err != nil {
		return d, fmt.Errorf("the ACME directory can't be read: %w", err)
	}
	return d, nil
}

func accountKey(alg string) (crypto.Signer, error) {
	switch alg {
	case "es384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rs256":
		return rsa.GenerateKey(rand.Reader, 2048)
	default:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
}

func (s *Subsystem) loadKey(ref string) (crypto.Signer, error) {
	plain, err := s.keys.Get(ref)
	if err != nil {
		return nil, err
	}
	return certs.ParseKey(plain, "")
}

func (s *Subsystem) storeKey(k crypto.Signer) (string, error) {
	p, err := certs.MarshalKey(k)
	if err != nil {
		return "", err
	}
	return s.keys.Put(p)
}

// rollKey changes an account's key in the order that can't strand it: the new key is stored, and named
// in the state as the next key, before the CA is asked to take it, and the state names it as the key only after
// the CA has. The old key stays in the store and in KeyRef until then. If the CA refuses, the next key is
// dropped; if the box stops, the save fails or the answer is lost after the CA may have agreed, settleKey finds
// out which key the CA has.
func (s *Subsystem) rollKey(ctx context.Context, id, alg string, store func(crypto.Signer) (string, error), rollover func(context.Context, crypto.Signer) error) (string, error) {
	nk, err := accountKey(alg)
	if err != nil {
		return "", err
	}
	ref, err := store(nk)
	if err != nil {
		return "", err // the CA was not asked
	}
	var url string
	if err := s.update(func(st *state) {
		if cur := st.Accounts[id]; cur != nil {
			cur.NextKeyRef, cur.NextKeyAlg = ref, alg
			url = cur.URL
		}
	}); err != nil {
		return "", err // nor was it asked when the state would not hold the new key
	}
	if err := rollover(ctx, nk); err != nil {
		// Only the CA's own refusal says it does not have the new key. Any other error (a timeout, a reset, an
		// answer lost) may come after the CA took it, so the key stays pending and settleKey asks the CA which
		// key it has before the account is next used (A-3998).
		var ae *acme.Error
		if errors.As(err, &ae) {
			_ = s.update(func(st *state) {
				if cur := st.Accounts[id]; cur != nil && cur.NextKeyRef == ref {
					cur.NextKeyRef, cur.NextKeyAlg = "", ""
				}
			})
		}
		return "", err
	}
	return url, s.update(func(st *state) {
		if cur := st.Accounts[id]; cur != nil && cur.NextKeyRef == ref {
			cur.KeyRef, cur.KeyAlg, cur.NextKeyRef, cur.NextKeyAlg = ref, alg, "", ""
		}
	})
}

// settleKey ends a roll that was not finished: probe asks the CA something with a key, and the account takes the
// key it answers to, the old one first. Neither answering is an error, and both keys are kept.
func (s *Subsystem) settleKey(id string, probe func(crypto.Signer) error) (crypto.Signer, error) {
	s.mu.Lock()
	cur := s.st.Accounts[id]
	if cur == nil || cur.NextKeyRef == "" {
		s.mu.Unlock()
		return nil, errors.New("no key roll is pending")
	}
	oldRef, nextRef, nextAlg := cur.KeyRef, cur.NextKeyRef, cur.NextKeyAlg
	s.mu.Unlock()
	old, oldErr := s.loadKey(oldRef)
	if oldErr == nil && probe(old) == nil {
		_ = s.update(func(st *state) {
			if c := st.Accounts[id]; c != nil && c.NextKeyRef == nextRef {
				c.NextKeyRef, c.NextKeyAlg = "", ""
			}
		})
		return old, nil
	}
	next, err := s.loadKey(nextRef)
	if err != nil {
		return nil, fmt.Errorf("the key being rolled to can't be read: %w", err)
	}
	if err := probe(next); err != nil {
		return nil, errors.New("the CA answers to neither the old key nor the one being rolled to")
	}
	return next, s.update(func(st *state) {
		if c := st.Accounts[id]; c != nil && c.NextKeyRef == nextRef {
			c.KeyRef, c.KeyAlg, c.NextKeyRef, c.NextKeyAlg = nextRef, nextAlg, "", ""
		}
	})
}

func mailto(list []string) []string {
	var out []string
	for _, c := range list {
		out = append(out, "mailto:"+c)
	}
	return out
}

// client gives an ACME client for an account, registering it first if it needs to be: a new
// account, a new directory, or one deactivated. A changed key algorithm rolls the key over, and
// changed contacts are sent.
func (s *Subsystem) client(ctx context.Context, a acctSpec, rl *rateNote) (*acme.Client, dirInfo, error) {
	if a.ID == "" {
		return nil, dirInfo{}, errors.New("its acme-account is disabled or gone")
	}
	hc, err := s.httpClient(a.Trusted)
	if err != nil {
		return nil, dirInfo{}, err
	}
	dir, err := s.directory(ctx, hc, a.Directory)
	if err != nil {
		return nil, dir, err
	}
	// The record is worked on as a copy and stored whole with s.update: status reads and state saves
	// hold the lock while they read the stored one, and a change made to it here, outside the lock,
	// is a data race a torn slice or string header could turn into a fatal fault.
	var acct *account
	s.mu.Lock()
	if cur := s.st.Accounts[a.ID]; cur != nil {
		cp := *cur
		cp.Contact, cp.Profiles = slices.Clone(cur.Contact), nil
		acct = &cp
	}
	s.mu.Unlock()
	fresh := acct == nil || acct.Directory != a.Directory || acct.Deactivated || acct.KeyRef == ""
	var key crypto.Signer
	if fresh {
		if !a.Terms {
			return nil, dir, errors.New("account " + a.Name + " hasn't agreed to the CA's terms (terms-agreed)")
		}
		if key, err = accountKey(a.KeyAlg); err != nil {
			return nil, dir, err
		}
		ref, err := s.storeKey(key)
		if err != nil {
			return nil, dir, err
		}
		acct = &account{Directory: a.Directory, KeyRef: ref, KeyAlg: a.KeyAlg}
	} else if key, err = s.loadKey(acct.KeyRef); err != nil {
		return nil, dir, fmt.Errorf("account %s's key can't be read: %w", a.Name, err)
	}
	acct.Terms, acct.Website, acct.EABRequired = dir.Meta.Terms, dir.Meta.Website, dir.Meta.EABRequired
	acct.ARI = dir.RenewalInfo != ""
	acct.Profiles = acct.Profiles[:0]
	for p := range dir.Meta.Profiles {
		acct.Profiles = append(acct.Profiles, p)
	}
	sort.Strings(acct.Profiles)
	c := &acme.Client{Key: key, DirectoryURL: a.Directory, HTTPClient: hc, UserAgent: "flintwall", RetryBackoff: s.backoff(rl)}
	keep := func(errText string) {
		acct.LastError = errText
		s.update(func(st *state) { st.Accounts[a.ID] = acct })
	}
	if fresh || acct.URL == "" {
		reg := &acme.Account{Contact: mailto(a.Contact)}
		if a.EABKeyID != "" {
			plain, err := s.o.Secrets.Get(a.EABKeyRef)
			if err != nil {
				return nil, dir, errors.New("the account's eab-hmac-key can't be read from the secret store")
			}
			mac, err := system.DecodeEAB(string(plain))
			if err != nil {
				return nil, dir, err
			}
			reg.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: a.EABKeyID, Key: mac}
		}
		got, err := c.Register(ctx, reg, acme.AcceptTOS)
		if err != nil {
			keep(acmeError(err))
			return nil, dir, fmt.Errorf("registering account %s: %s", a.Name, acmeError(err))
		}
		acct.URL, acct.Contact, acct.Registered, acct.Deactivated = got.URI, got.Contact, s.o.Now().UTC(), false
		s.o.Log.Info("ACME account registered", "account", a.Name, "url", got.URI)
	} else {
		c.KID = acme.KeyID(acct.URL)
		if acct.NextKeyRef != "" {
			k, err := s.settleKey(a.ID, func(k crypto.Signer) error {
				c.Key = k
				_, err := c.GetReg(ctx, acct.URL)
				return err
			})
			if err != nil {
				return nil, dir, fmt.Errorf("account %s: %w", a.Name, err)
			}
			c.Key = k
			s.mu.Lock()
			if cur := s.st.Accounts[a.ID]; cur != nil {
				acct.KeyRef, acct.KeyAlg, acct.NextKeyRef, acct.NextKeyAlg = cur.KeyRef, cur.KeyAlg, "", ""
			}
			s.mu.Unlock()
		}
	}
	if acct.KeyAlg != a.KeyAlg {
		if _, err := s.rollKey(ctx, a.ID, a.KeyAlg, s.storeKey, c.AccountKeyRollover); err != nil {
			keep(acmeError(err))
			return nil, dir, fmt.Errorf("rolling account %s's key over: %s", a.Name, acmeError(err))
		}
		s.mu.Lock()
		if cur := s.st.Accounts[a.ID]; cur != nil {
			acct.KeyRef, acct.KeyAlg, acct.NextKeyRef, acct.NextKeyAlg = cur.KeyRef, cur.KeyAlg, "", ""
		}
		s.mu.Unlock()
	}
	if want := mailto(a.Contact); !slices.Equal(want, acct.Contact) {
		if got, err := c.UpdateReg(ctx, &acme.Account{URI: acct.URL, Contact: want}); err == nil {
			acct.Contact = got.Contact
		}
	}
	keep("")
	return c, dir, nil
}

// acmeError says what a CA's error was: its problem type and detail.
func acmeError(err error) string {
	var ae *acme.Error
	if errors.As(err, &ae) {
		t := strings.TrimPrefix(ae.ProblemType, "urn:ietf:params:acme:error:")
		s := fmt.Sprintf("%d %s: %s", ae.StatusCode, t, ae.Detail)
		for _, sp := range ae.Subproblems {
			s += fmt.Sprintf("; %s: %s", strings.TrimPrefix(sp.Type, "urn:ietf:params:acme:error:"), sp.Detail)
		}
		return s
	}
	var oe *acme.OrderError
	if errors.As(err, &oe) {
		return "the order became " + oe.Status
	}
	var ze *acme.AuthorizationError
	if errors.As(err, &ze) {
		var parts []string
		for _, e := range ze.Errors {
			parts = append(parts, acmeError(e))
		}
		return "the CA couldn't validate " + ze.Identifier + ": " + strings.Join(parts, "; ")
	}
	return err.Error()
}

func (s *Subsystem) setRun(id string, f func(r *run)) {
	s.update(func(st *state) {
		if r := st.Runs[id]; r != nil {
			f(r)
		}
	})
}

// order orders one certificate, answering each authorization by its challenge.
func (s *Subsystem) order(ctx context.Context, spec acmeSpec, because string) {
	ctx, cancel := orderContext(ctx, spec)
	defer cancel()
	start := s.o.Now().UTC()
	s.setRun(spec.ID, func(r *run) { r.Status, r.LastAttempt = "ordering", start })
	rl := &rateNote{}
	err := s.orderOnce(ctx, spec, because, rl)
	rl.mu.Lock()
	limited := rl.until
	rl.mu.Unlock()
	s.setRun(spec.ID, func(r *run) {
		if err == nil {
			r.Status, r.Queued, r.LastResult, r.LastError, r.Failures, r.RetryAfter = "issued", false, "issued", "", 0, time.Time{}
			return
		}
		r.Failures++
		r.LastError = acmeError(err)
		r.LastResult = "failed"
		r.Status = "failed"
		r.RetryAfter = s.o.Now().Add(certs.Backoff(r.Failures))
		if !limited.IsZero() {
			r.Status, r.LastResult = "rate-limited", "rate-limited"
			// The CA's own time, rather than the backoff: it said when it will take another.
			r.RetryAfter = limited
		}
	})
	if err != nil {
		s.o.Log.Warn("ACME order failed", "certificate", spec.Name, "error", acmeError(err))
	} else {
		s.reconcile("certificate " + spec.Name + " issued by ACME")
	}
}

func identifiers(names []string) []acme.AuthzID {
	var out []acme.AuthzID
	for _, n := range names {
		if _, err := netip.ParseAddr(n); err == nil {
			out = append(out, acme.AuthzID{Type: "ip", Value: n})
		} else {
			out = append(out, acme.AuthzID{Type: "dns", Value: n})
		}
	}
	return out
}

func (s *Subsystem) orderOnce(ctx context.Context, spec acmeSpec, because string, rl *rateNote) error {
	c, dir, err := s.client(ctx, spec.Account, rl)
	if err != nil {
		return err
	}
	var opts []acme.OrderOption
	if spec.Profile != "" {
		opts = append(opts, acme.WithOrderIssuanceProfile(acme.ProfileName(spec.Profile)))
	}
	o, err := c.AuthorizeOrder(ctx, identifiers(spec.Names), opts...)
	if err != nil {
		return err
	}
	s.setRun(spec.ID, func(r *run) { r.Status = "challenge" })
	used := map[string]string{}
	for _, u := range o.AuthzURLs {
		z, err := c.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if z.Status == acme.StatusValid {
			used[z.Identifier.Value] = "already valid"
			continue
		}
		var chal *acme.Challenge
		for _, ch := range z.Challenges {
			if ch.Type == spec.Challenge {
				chal = ch
			}
		}
		if chal == nil {
			return fmt.Errorf("the CA offers no %s challenge for %s", spec.Challenge, z.Identifier.Value)
		}
		if spec.Challenge == "http-01" {
			err = s.answerHTTP(ctx, c, spec, z, chal)
		} else {
			err = s.answerDNS(ctx, c, spec, z, chal)
		}
		if err != nil {
			return err
		}
		used[z.Identifier.Value] = spec.Challenge
	}
	s.setRun(spec.ID, func(r *run) { r.Status = "finalizing" })
	if o, err = c.WaitOrder(ctx, o.URI); err != nil {
		return err
	}
	s.mu.Lock()
	old := s.st.Certs[spec.ID]
	s.mu.Unlock()
	var key crypto.Signer
	keyRef := ""
	if spec.ReuseKey && old != nil && old.KeyRef != "" {
		if plain, err := s.o.Secrets.Get(old.KeyRef); err == nil {
			if k, err := certs.ParseKey(plain, ""); err == nil && certs.SpecOf(k.Public()).String() == spec.Key.String() {
				key, keyRef = k, old.KeyRef
			}
		}
	}
	if key == nil {
		if key, err = certs.GenerateKey(spec.Key); err != nil {
			return err
		}
	}
	cn := ""
	for _, n := range spec.Names {
		if _, err := netip.ParseAddr(n); err != nil {
			cn = n
			break
		}
	}
	csr, err := certs.CSR(key, certs.Subject{CommonName: cn}, certs.SplitNames(spec.Names))
	if err != nil {
		return err
	}
	der, certURL, err := c.CreateOrderCert(ctx, o.FinalizeURL, csr, true)
	if err != nil {
		return err
	}
	chain, err := parseDER(der)
	if err != nil {
		return err
	}
	if spec.Preferred != "" && !endsAt(chain, spec.Preferred) {
		if alts, err := c.ListCertAlternates(ctx, certURL); err == nil {
			for _, alt := range alts {
				if d, err := c.FetchCert(ctx, alt, true); err == nil {
					if ch, err := parseDER(d); err == nil && endsAt(ch, spec.Preferred) {
						chain, certURL = ch, alt
						break
					}
				}
			}
		}
	}
	if !certs.KeyMatches(chain[0], key) {
		return errors.New("the CA's certificate isn't for the key that was sent")
	}
	if keyRef == "" {
		p, err := certs.MarshalKey(key)
		if err != nil {
			return err
		}
		if keyRef, err = s.o.Secrets.Put(p); err != nil {
			return err
		}
	}
	now := s.o.Now().UTC()
	is := &issued{Spec: spec.Spec, Chain: certs.EncodeCerts(chain), KeyRef: keyRef, Issued: now, Because: because, OrderURL: o.URI,
		CertURL: certURL, Challenges: used}
	is.RenewAt, is.RenewFrom = certs.FallbackRenewal(chain[0].NotBefore, chain[0].NotAfter, spec.RenewBefore), "renew-before"
	if spec.ARI && dir.RenewalInfo != "" {
		s.applyARI(ctx, c.HTTPClient, dir.RenewalInfo, chain[0], is)
	}
	if err := s.update(func(st *state) { st.Certs[spec.ID] = is }); err != nil {
		return err
	}
	s.o.Log.Info("ACME certificate issued", "certificate", spec.Name, "because", because, "fingerprint", certs.Fingerprint(chain[0]),
		"renew-at", is.RenewAt, "renew-from", is.RenewFrom)
	return nil
}

func parseDER(der [][]byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, d := range der {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("the CA sent no certificate")
	}
	return out, nil
}

// endsAt says whether a chain's top certificate was issued by, or is, a root with that name.
func endsAt(chain []*x509.Certificate, cn string) bool {
	top := chain[len(chain)-1]
	return top.Issuer.CommonName == cn || top.Subject.CommonName == cn
}

// applyARI asks the CA when to renew, and picks a time in its window. With no answer, the fallback
// stays, and it's asked again later.
func (s *Subsystem) applyARI(ctx context.Context, hc *http.Client, base string, leaf *x509.Certificate, is *issued) {
	id, err := certs.ARICertID(leaf)
	if err != nil {
		is.ARINext = time.Time{}
		return
	}
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(base, "/")+"/"+id, nil)
	if err != nil {
		return
	}
	now := s.o.Now()
	is.ARINext = now.Add(6 * time.Hour)
	res, err := hc.Do(req)
	if err != nil {
		return
	}
	defer res.Body.Close()
	if v := res.Header.Get("Retry-After"); v != "" {
		if secs, err := strconv.Atoi(v); err == nil {
			is.ARINext = now.Add(min(max(time.Duration(secs)*time.Second, time.Minute), 24*time.Hour))
		}
	}
	if res.StatusCode != 200 {
		return
	}
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	ri, err := certs.ParseRenewalInfo(body)
	if err != nil {
		return
	}
	if !ri.SuggestedWindow.Start.Equal(is.ARIStart) || !ri.SuggestedWindow.End.Equal(is.ARIEnd) || is.RenewFrom != "renewal-info" {
		is.ARIStart, is.ARIEnd = ri.SuggestedWindow.Start.UTC(), ri.SuggestedWindow.End.UTC()
		is.RenewAt = certs.PickInWindow(is.ARIStart, is.ARIEnd, nil)
		if is.RenewAt.Before(now) {
			is.RenewAt = now
		}
		is.RenewFrom = "renewal-info"
	}
	is.ARIExplain = ri.ExplanationURL
}

// refreshARI asks again, as the CA's Retry-After said to.
func (s *Subsystem) refreshARI(ctx context.Context, spec acmeSpec) {
	hc, err := s.httpClient(spec.Account.Trusted)
	if err != nil {
		return
	}
	dir, err := s.directory(ctx, hc, spec.Account.Directory)
	if err != nil || dir.RenewalInfo == "" {
		return
	}
	s.mu.Lock()
	is := s.st.Certs[spec.ID]
	var cp issued
	if is != nil {
		cp = *is
	}
	s.mu.Unlock()
	if is == nil {
		return
	}
	chain, err := certs.ParseCerts([]byte(cp.Chain))
	if err != nil {
		return
	}
	s.applyARI(ctx, hc, dir.RenewalInfo, chain[0], &cp)
	s.update(func(st *state) {
		if cur := st.Certs[spec.ID]; cur != nil && cur.Chain == cp.Chain {
			st.Certs[spec.ID] = &cp
		}
	})
}

// challenge is one open now.
type challenge struct {
	Cert, Identifier, Type, Record, State string
	Zones                                 []string
	Started                               time.Time
}

func (c challenge) fields() map[string]schema.Value {
	return map[string]schema.Value{
		"certificate": val(schema.String(256), c.Cert), "identifier": val(schema.String(256), c.Identifier), "type": val(schema.String(16), c.Type),
		"zones": val(schema.List(schema.String(64), 0), anyList(c.Zones)), "record": val(schema.String(256), c.Record), "state": val(schema.String(256), c.State),
		"started": val(schema.String(64), c.Started.Format(time.RFC3339)),
	}
}

func anyList(s []string) []any {
	out := []any{}
	for _, x := range s {
		out = append(out, x)
	}
	return out
}

func val(t schema.Type, in any) schema.Value {
	v, _ := t.Normalize(in)
	return v
}

func (s *Subsystem) openChallenge(id string, c challenge) {
	s.mu.Lock()
	s.challenges[id] = c
	s.mu.Unlock()
}

func (s *Subsystem) closeChallenge(id string) {
	s.mu.Lock()
	delete(s.challenges, id)
	s.mu.Unlock()
}

// answerHTTP answers http-01: the token on port 80, and an implicit firewall row giving the zones
// port 80 to the box, only until the CA has checked.
func (s *Subsystem) answerHTTP(ctx context.Context, c *acme.Client, spec acmeSpec, z *acme.Authorization, chal *acme.Challenge) error {
	keyAuth, err := c.HTTP01ChallengeResponse(chal.Token)
	if err != nil {
		return err
	}
	id := schema.NewID()
	if err := s.responder.add(chal.Token, keyAuth); err != nil {
		return fmt.Errorf("http-01 needs port %d, and it can't be listened on: %w", s.o.HTTPPort, err)
	}
	defer s.responder.remove(chal.Token)
	s.openChallenge(id, challenge{Cert: spec.Name, Identifier: z.Identifier.Value, Type: "http-01", Zones: spec.Zones, State: "port 80 open, waiting for the CA", Started: s.o.Now().UTC()})
	s.reconcile("acme http-01 challenge for " + spec.Name + " opens port 80 to " + strings.Join(spec.Zones, ", "))
	defer func() {
		s.closeChallenge(id)
		s.reconcile("acme http-01 challenge for " + spec.Name + " closed")
	}()
	if _, err := c.Accept(ctx, chal); err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	_, err = c.WaitAuthorization(wctx, z.URI)
	return err
}

// dnsServer is an update server, its secret resolved.
func (s *Subsystem) dnsServer(d *dnsSpec) (dnsupdate.Server, error) {
	if d == nil {
		return dnsupdate.Server{}, refused("E-CERT-36", "its acme-dns-update server is disabled or gone")
	}
	plain, err := s.o.Secrets.Get(d.SecretRef)
	if err != nil {
		return dnsupdate.Server{}, errors.New("the update server's tsig-secret can't be read from the secret store")
	}
	secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(plain)))
	if err != nil {
		return dnsupdate.Server{}, errors.New("the tsig-secret isn't base64")
	}
	return dnsupdate.Server{Addr: d.Server, Zone: d.Zone, KeyName: d.KeyName, Algorithm: d.Algorithm, Secret: secret, TCP: d.Transport == "tcp", Now: s.o.Now}, nil
}

// dnsStat counts what one update server did.
type dnsStat struct {
	Last              time.Time
	Result, LastError string
	Updates, Failures int
}

func (s *Subsystem) noteDNS(id string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.dnsStats[id]
	if st == nil {
		st = &dnsStat{}
		s.dnsStats[id] = st
	}
	st.Last = s.o.Now().UTC()
	st.Updates++
	if err != nil {
		st.Failures++
		st.Result, st.LastError = "failed", err.Error()
	} else {
		st.Result = "NOERROR"
	}
}

// answerDNS answers dns-01: a TXT record by dynamic update, checked at the server, and taken away
// again once the CA has looked.
func (s *Subsystem) answerDNS(ctx context.Context, c *acme.Client, spec acmeSpec, z *acme.Authorization, chal *acme.Challenge) error {
	srv, err := s.dnsServer(spec.DNS)
	if err != nil {
		return err
	}
	rec, err := c.DNS01ChallengeRecord(chal.Token)
	if err != nil {
		return err
	}
	name := "_acme-challenge." + strings.TrimPrefix(z.Identifier.Value, "*.")
	id := schema.NewID()
	s.openChallenge(id, challenge{Cert: spec.Name, Identifier: z.Identifier.Value, Type: "dns-01", Record: name, State: "updating " + spec.DNS.Name, Started: s.o.Now().UTC()})
	defer s.closeChallenge(id)
	err = srv.AddTXT(ctx, name, rec, spec.DNS.TTL)
	s.noteDNS(spec.DNS.ID, err)
	if err != nil {
		return fmt.Errorf("dns-01 for %s: %w", z.Identifier.Value, err)
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		err := srv.DeleteTXT(dctx, name, rec)
		s.noteDNS(spec.DNS.ID, err)
	}()
	if spec.DNS.CheckVisible {
		seen := false
		for i := 0; i < 30 && !seen; i++ {
			if got, err := srv.LookupTXT(ctx, name); err == nil && slices.Contains(got, rec) {
				seen = true
				break
			}
			if err := s.wait(ctx, time.Second); err != nil {
				return fmt.Errorf("dns-01 for %s: %w", z.Identifier.Value, err)
			}
		}
		if !seen {
			return fmt.Errorf("dns-01 for %s: the server took the update, and doesn't answer with the record", z.Identifier.Value)
		}
	}
	if spec.DNS.Delay > 0 {
		if err := s.wait(ctx, spec.DNS.Delay); err != nil {
			return fmt.Errorf("dns-01 for %s: waiting for the secondaries: %w", z.Identifier.Value, err)
		}
	}
	s.mu.Lock()
	if ch, ok := s.challenges[id]; ok {
		ch.State = "record in place, waiting for the CA"
		s.challenges[id] = ch
	}
	s.mu.Unlock()
	if _, err := c.Accept(ctx, chal); err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	_, err = c.WaitAuthorization(wctx, z.URI)
	return err
}

// responder answers http-01 on port 80 while a token is set, and listens on nothing otherwise.
// While the web service owns the port for its redirect it serves the same tokens through
// ChallengeResponse, and the core binds nothing.
type responder struct {
	mu     sync.Mutex
	port   int
	tokens map[string]string
	srv    *http.Server
	served int
	// external says the web service owns this port for its redirect and answers challenges itself, by
	// asking ChallengeResponse (A-1534): the responder then binds nothing, and only holds the tokens.
	external bool
}

const challengePrefix = "/.well-known/acme-challenge/"

func (r *responder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	tok, ok := strings.CutPrefix(req.URL.Path, challengePrefix)
	r.mu.Lock()
	ka, found := r.tokens[tok]
	if found && ok {
		r.served++
	}
	r.mu.Unlock()
	if !ok || !found || req.Method != http.MethodGet {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, ka)
}

func (r *responder) add(token, keyAuth string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.srv == nil && !r.external {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", r.port))
		if err != nil {
			return err
		}
		r.srv = &http.Server{Handler: r, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
		go r.srv.Serve(ln)
	}
	r.tokens[token] = keyAuth
	return nil
}

func (r *responder) remove(token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.tokens, token)
	if len(r.tokens) == 0 && r.srv != nil {
		r.srv.Close()
		r.srv = nil
	}
}

// setExternal says whether another listener serves the challenges. Turning it on closes a listener
// the responder had open, so the two never hold the port together.
func (r *responder) setExternal(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.external = on
	if on && r.srv != nil {
		r.srv.Close()
		r.srv = nil
	}
}

func (r *responder) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.srv != nil {
		r.srv.Close()
		r.srv = nil
	}
}

// ChallengeResponse is an open http-01 token's answer, for the web service that serves port 80
// itself.
func (s *Subsystem) ChallengeResponse(token string) (string, bool) {
	s.responder.mu.Lock()
	defer s.responder.mu.Unlock()
	ka, ok := s.responder.tokens[token]
	return ka, ok
}
