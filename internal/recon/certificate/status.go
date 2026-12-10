package certificate

import (
	"context"
	"crypto/x509"
	"fmt"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/certs"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{system.CertPath, system.CAPath, system.MgmtCertPath, system.ACMEAccountPath, system.DNSUpdatePath}
}

// left is time remaining, in days and hours.
func left(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	days := int(d / (24 * time.Hour))
	hours := int(d%(24*time.Hour)) / int(time.Hour)
	mins := int(d%time.Hour) / int(time.Minute)
	switch {
	case days > 0:
		return fmt.Sprintf("%dd%dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	return fmt.Sprintf("%dm%ds", mins, int(d%time.Minute)/int(time.Second))
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// describe fills the fields every certificate has from its chain.
func describe(out map[string]any, chainPEM string, roots []*x509.Certificate, now time.Time) bool {
	chain, err := certs.ParseCerts([]byte(chainPEM))
	if err != nil {
		return false
	}
	in := certs.Describe(chain, roots)
	out["fingerprint"], out["serial-number"], out["subject"], out["issuer"] = in.Fingerprint, in.Serial, in.Subject, in.Issuer
	out["names"] = append([]string{}, in.Names...)
	out["invalid-before"], out["invalid-after"] = ts(in.NotBefore), ts(in.NotAfter)
	out["expires-after"] = left(in.NotAfter.Sub(now))
	out["expired"] = yesNo(!now.Before(in.NotAfter))
	out["key-type"], out["authority"], out["akid"], out["skid"] = in.KeyType, yesNo(in.Authority), in.AKID, in.SKID
	out["chain-length"] = fmt.Sprint(len(chain))
	out["chain-expires-after"] = left(in.ChainNotAfter.Sub(now))
	out["chain-complete"] = yesNo(in.ChainComplete)
	return true
}

func trusted(e *schema.Effective) []*x509.Certificate {
	var out []*x509.Certificate
	for _, r := range e.Rows(system.CertPath) {
		if r.Get("trusted").Bool() && !r.Get("disabled").Bool() {
			if list, err := certs.ParseCerts([]byte(r.Get("certificate").Str())); err == nil {
				out = append(out, list...)
			}
		}
	}
	return out
}

// InUseBy lists what uses a certificate, by its row id or management, and whether each picks a new
// one up live or with a restart.
func InUseBy(e *schema.Effective, id string) []string {
	var out []string
	has := func(v schema.Value) bool {
		if v.Str() == id {
			return true
		}
		for _, it := range v.Items() {
			if it.Str() == id {
				return true
			}
		}
		return false
	}
	if r := e.Rows("/system/ntp/server"); len(r) > 0 && r[0].Get("nts-server").Bool() && has(r[0].Get("nts-certificate")) {
		out = append(out, "/system/ntp/server nts-certificate: restart, chronyd reads it at start")
	}
	if r := e.Rows("/system/ntp/client"); len(r) > 0 && has(r[0].Get("trusted-certs")) {
		out = append(out, "/system/ntp/client trusted-certs: restart")
	}
	for _, r := range e.Rows("/system/ntp/client/server") {
		if has(r.Get("trusted-certs")) {
			out = append(out, "/system/ntp/client/server "+r.Get("address").Str()+" trusted-certs: restart")
		}
	}
	for _, r := range e.Rows(system.ACMEAccountPath) {
		if has(r.Get("trusted-certs")) {
			out = append(out, system.ACMEAccountPath+" "+r.Get("name").Str()+" trusted-certs: live, at the next request")
		}
	}
	if r := e.Rows("/ip/dns"); len(r) > 0 && has(r[0].Get("trusted-certs")) {
		out = append(out, "/ip/dns trusted-certs: restart")
	}
	// The web and API services read the certificate as each handshake needs it, so a new one is
	// served at once; what names it is whatever the effective row says, the default included.
	for _, path := range []string{system.WebServicePath, system.APIServicePath} {
		if r := e.Rows(path); len(r) > 0 && has(r[0].Get("certificate")) {
			out = append(out, path+" certificate: live")
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	switch row.Path() {
	case system.CAPath:
		return s.caStatus(row), nil
	case system.MgmtCertPath:
		return s.mgmtStatus(row), nil
	case system.ACMEAccountPath:
		return s.accountStatus(row), nil
	case system.DNSUpdatePath:
		return s.dnsStatus(row), nil
	}
	return s.certStatus(row), nil
}

var certFields = []string{"state", "fingerprint", "serial-number", "subject", "issuer", "invalid-before", "invalid-after", "expires-after", "expired",
	"key-type", "private-key", "authority", "akid", "skid", "chain-length", "chain-expires-after", "chain-complete", "csr", "last-issued", "next-renewal",
	"renewal-from", "acme-status", "acme-order-url", "acme-last-attempt", "acme-last-result", "acme-last-error", "acme-challenge-used", "acme-retry-after",
	"acme-failures", "acme-renewal-window", "acme-renewal-explanation", "revoked"}

func (s *Subsystem) certStatus(row schema.EffRow) map[string]any {
	out := map[string]any{"names": []string{}}
	for _, f := range certFields {
		out[f] = ""
	}
	e := row.Effective()
	out["in-use-by"] = InUseBy(e, row.ID)
	now := s.o.Now()
	src := row.Get("source").Str()
	s.mu.Lock()
	is := s.st.Certs[row.ID]
	r := s.st.Runs[row.ID]
	var isCopy issued
	if is != nil {
		isCopy = *is
	}
	var runCopy run
	if r != nil {
		runCopy = *r
	}
	s.mu.Unlock()
	chainPEM := row.Get("certificate").Str()
	keyRef := row.Get("private-key").Str()
	out["private-key"] = map[bool]string{true: "is-set", false: "not-set"}[keyRef != ""]
	has := chainPEM != "" && describe(out, chainPEM, trusted(e), now)
	switch {
	case row.Get("disabled").Bool():
		out["state"] = "disabled"
	case !has && src == "csr":
		out["state"] = "waiting: the signed certificate comes back with import-signed"
	case !has && src == "acme":
		out["state"] = "waiting: being ordered"
		if runCopy.LastError != "" {
			out["state"] = "failed: " + runCopy.LastError
		}
	case !has:
		out["state"] = "no-certificate"
	case isCopy.Revoked != "":
		out["state"] = "revoked: " + isCopy.Revoked
	case out["expired"] == "yes":
		out["state"] = "expired"
	default:
		out["state"] = "ok"
	}
	if is != nil {
		out["last-issued"], out["next-renewal"], out["renewal-from"] = ts(isCopy.Issued), ts(isCopy.RenewAt), isCopy.RenewFrom
		if isCopy.Revoked != "" {
			out["revoked"] = "yes: " + isCopy.Revoked
		} else {
			out["revoked"] = "no"
		}
	}
	if src == "csr" && keyRef != "" {
		out["csr"] = s.csrFor(row, keyRef)
	}
	if src != "acme" {
		if out["renewal-from"] == "" {
			out["renewal-from"] = "none"
		}
		return out
	}
	out["acme-status"] = "idle"
	if r != nil {
		out["acme-status"], out["acme-last-attempt"], out["acme-last-result"], out["acme-last-error"] = runCopy.Status, ts(runCopy.LastAttempt), runCopy.LastResult, runCopy.LastError
		out["acme-retry-after"], out["acme-failures"] = ts(runCopy.RetryAfter), fmt.Sprint(runCopy.Failures)
		if runCopy.Queued && runCopy.Status == "issued" {
			out["acme-status"] = "queued"
		}
	}
	if is != nil {
		out["acme-order-url"] = isCopy.OrderURL
		var used []string
		for k, v := range isCopy.Challenges {
			used = append(used, k+" "+v)
		}
		sort.Strings(used)
		out["acme-challenge-used"] = strings.Join(used, ", ")
		if !isCopy.ARIStart.IsZero() {
			out["acme-renewal-window"] = ts(isCopy.ARIStart) + " to " + ts(isCopy.ARIEnd)
		}
		out["acme-renewal-explanation"] = isCopy.ARIExplain
		if isCopy.Revoked != "" {
			out["acme-status"] = "revoked"
		}
	}
	return out
}

// csrFor makes the request for a csr row's key, once per key.
func (s *Subsystem) csrFor(row schema.EffRow, keyRef string) string {
	sans := strs(row.Get("subject-alt-name"))
	subj := subjectOf(row, sans)
	cacheKey := hashOf(keyRef, subj, sans)
	s.mu.Lock()
	c, ok := s.csrCache[cacheKey]
	s.mu.Unlock()
	if ok {
		return c
	}
	plain, err := s.o.Secrets.Get(keyRef)
	if err != nil {
		return ""
	}
	key, err := certs.ParseKey(plain, "")
	if err != nil {
		return ""
	}
	der, err := certs.CSR(key, subj, certs.SplitNames(sans))
	if err != nil {
		return ""
	}
	c = certs.CSRPEM(der)
	s.mu.Lock()
	s.csrCache[cacheKey] = c
	s.mu.Unlock()
	return c
}

func (s *Subsystem) caStatus(row schema.EffRow) map[string]any {
	out := map[string]any{"fingerprint": "", "subject": "", "serial-number": "", "invalid-before": "", "invalid-after": "", "expires-after": "",
		"key-type": "", "constrained": "", "permitted": []string{}, "certificate": "", "differs-from-config": "", "issued": "0", "created": ""}
	s.mu.Lock()
	ca := s.st.CA
	var chain string
	var spec string
	var created time.Time
	if ca != nil {
		chain, spec, created = ca.Chain, ca.Spec, ca.Created
	}
	fp := ""
	if c, err := certs.ParseCerts([]byte(chain)); err == nil {
		fp = certs.Fingerprint(c[0])
	}
	n := 0
	for _, is := range s.st.Certs {
		if is.CA != "" && is.CA == fp {
			n++
		}
	}
	s.mu.Unlock()
	if ca == nil {
		out["differs-from-config"] = "there's no CA yet"
		return out
	}
	list, _ := certs.ParseCerts([]byte(chain))
	c := list[0]
	now := s.o.Now()
	out["fingerprint"], out["subject"], out["serial-number"] = certs.Fingerprint(c), c.Subject.String(), certs.Describe(list, nil).Serial
	out["invalid-before"], out["invalid-after"], out["expires-after"] = ts(c.NotBefore), ts(c.NotAfter), left(c.NotAfter.Sub(now))
	out["key-type"], out["certificate"], out["issued"], out["created"] = certs.SpecOf(c.PublicKey).String(), chain, fmt.Sprint(n), ts(created)
	cons, ok := certs.ConstraintsOf(c)
	out["constrained"] = yesNo(ok)
	if ok {
		var p []string
		p = append(p, cons.DNS...)
		for _, x := range cons.Prefixes {
			p = append(p, x.String())
		}
		out["permitted"] = p
	}
	d, _ := s.Desired(row.Effective())
	if want := d.(State).CA.Spec; want != spec {
		out["differs-from-config"] = "yes: the settings here take effect at rotate"
	} else {
		out["differs-from-config"] = "no"
	}
	return out
}

func (s *Subsystem) mgmtStatus(row schema.EffRow) map[string]any {
	out := map[string]any{"state": "", "fingerprint": "", "serial-number": "", "subject": "", "issuer": "", "names": []string{}, "uncovered": []string{},
		"invalid-before": "", "invalid-after": "", "expires-after": "", "key-type": "", "certificate": "", "last-issued": "", "issued-because": "",
		"next-renewal": ""}
	out["in-use-by"] = InUseBy(row.Effective(), system.Management)
	s.mu.Lock()
	is := s.st.Certs[system.Management]
	var cp issued
	if is != nil {
		cp = *is
	}
	s.mu.Unlock()
	if is == nil {
		out["state"] = "waiting: the box CA is made once a zone with management has an address of the box's, in the config or on its interface"
		return out
	}
	tmp := map[string]any{}
	if !describe(tmp, cp.Chain, nil, s.o.Now()) {
		out["state"] = "unreadable"
		return out
	}
	for _, k := range []string{"fingerprint", "serial-number", "subject", "issuer", "names", "invalid-before", "invalid-after", "expires-after", "key-type"} {
		out[k] = tmp[k]
	}
	out["certificate"], out["last-issued"], out["issued-because"], out["next-renewal"] = cp.Chain, ts(cp.Issued), cp.Because, ts(cp.RenewAt)
	if cp.Uncovered != nil {
		out["uncovered"] = cp.Uncovered
	}
	out["state"] = "ok"
	if tmp["expired"] == "yes" {
		out["state"] = "expired"
	}
	return out
}

func (s *Subsystem) accountStatus(row schema.EffRow) map[string]any {
	out := map[string]any{"state": "unregistered", "account-url": "", "contact": []string{}, "terms-of-service": "", "website": "", "profiles": []string{},
		"renewal-info": "", "external-account-required": "", "key-algorithm": "", "registered": "", "last-error": ""}
	s.mu.Lock()
	a := s.st.Accounts[row.ID]
	var cp account
	if a != nil {
		cp = *a
	}
	s.mu.Unlock()
	if a == nil {
		return out
	}
	switch {
	case cp.Deactivated:
		out["state"] = "deactivated"
	case cp.URL != "" && cp.Directory == row.Get("directory-url").Str():
		out["state"] = "valid"
	case cp.LastError != "":
		out["state"] = "failed: " + cp.LastError
	}
	out["account-url"], out["terms-of-service"], out["website"] = cp.URL, cp.Terms, cp.Website
	out["contact"] = append([]string{}, cp.Contact...)
	out["profiles"] = append([]string{}, cp.Profiles...)
	out["renewal-info"], out["external-account-required"] = yesNo(cp.ARI), yesNo(cp.EABRequired)
	out["key-algorithm"], out["registered"], out["last-error"] = cp.KeyAlg, ts(cp.Registered), cp.LastError
	return out
}

func (s *Subsystem) dnsStatus(row schema.EffRow) map[string]any {
	out := map[string]any{"last-update": "", "last-result": "", "last-error": "", "updates": "0", "failures": "0"}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.dnsStats[row.ID]; st != nil {
		out["last-update"], out["last-result"], out["last-error"] = ts(st.Last), st.Result, st.LastError
		out["updates"], out["failures"] = fmt.Sprint(st.Updates), fmt.Sprint(st.Failures)
	}
	return out
}

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string { return []string{system.ChallengePath} }

// View implements recon.ViewSource: the challenges open now.
func (s *Subsystem) View(_ context.Context, _ string, _ map[string]string) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]any{}
	ids := make([]string, 0, len(s.challenges))
	for id := range s.challenges {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		c := s.challenges[id]
		zones := append([]string{}, c.Zones...)
		out = append(out, map[string]any{"id": id, "certificate": c.Cert, "identifier": c.Identifier, "type": c.Type, "zones": zones,
			"record": c.Record, "state": c.State, "started": ts(c.Started)})
	}
	return out, nil
}
