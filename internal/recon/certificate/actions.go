package certificate

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"flintwall.org/flintwall/internal/certs"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string {
	return []string{system.CertPath, system.CAPath, system.MgmtCertPath, system.ACMEAccountPath, system.DNSUpdatePath}
}

func str(args map[string]any, k string) string {
	v, _ := args[k].(string)
	return v
}

// Action implements recon.ActionSource. Nothing an action is given is logged: a key, a bundle and a
// passphrase reach only the secret store.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	switch path + " " + name {
	case system.CertPath + " import":
		return s.importCert(ctx, args)
	case system.CertPath + " create-csr":
		return s.createCSR(ctx, args)
	case system.CertPath + " import-signed":
		return s.importSigned(ctx, row, selector, args)
	case system.CertPath + " export":
		return s.exportCert(row, args)
	case system.CertPath + " renew":
		return s.renew(row)
	case system.CertPath + " revoke":
		return s.revoke(ctx, row, args)
	case system.CAPath + " rotate":
		return s.rotate(ctx)
	case system.CAPath + " export":
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.st.CA == nil {
			return nil, refused("E-CERT-27", "there's no box CA yet")
		}
		return map[string]any{"certificate": s.st.CA.Chain}, nil
	case system.MgmtCertPath + " renew":
		if err := s.update(func(st *state) {
			if is := st.Certs[system.Management]; is != nil {
				is.Spec = "asked for"
			}
		}); err != nil {
			return nil, err
		}
		return s.reconcileNow(ctx, "management certificate renew asked for")
	case system.MgmtCertPath + " export":
		s.mu.Lock()
		defer s.mu.Unlock()
		is := s.st.Certs[system.Management]
		if is == nil {
			return nil, refused("E-CERT-28", "the management certificate isn't made yet")
		}
		return map[string]any{"certificate": is.Chain}, nil
	case system.ACMEAccountPath + " deactivate":
		return s.deactivate(ctx, row)
	case system.ACMEAccountPath + " rotate-key":
		return s.rotateKey(ctx, row)
	case system.DNSUpdatePath + " test":
		return s.testDNS(ctx, row)
	}
	return nil, recon.ErrNoAction
}

func (s *Subsystem) reconcileNow(ctx context.Context, cause string) (map[string]any, error) {
	if env := recon.ActionEnvFrom(ctx); env != nil && env.Reconcile != nil {
		if err := env.Reconcile(ctx, cause); err != nil {
			return nil, err
		}
		return map[string]any{"result": "done"}, nil
	}
	s.poke(cause)
	return map[string]any{"result": "queued"}, nil
}

// importCert reads what it's given, checks the key is the certificate's and the chain's links hold,
// and stages an imported row with them.
func (s *Subsystem) importCert(ctx context.Context, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.Stage == nil {
		return nil, errors.New("no candidate to stage in")
	}
	pass := str(args, "passphrase")
	var chain []*x509.Certificate
	var key crypto.Signer
	switch {
	case str(args, "pkcs12") != "":
		data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(str(args, "pkcs12")), ""))
		if err != nil {
			return nil, badArg("pkcs12", "E-CERT-16", "pkcs12 must be the bundle in base64")
		}
		k, c, err := certs.DecodePKCS12Context(ctx, data, pass)
		if err != nil {
			return nil, badArg("pkcs12", "E-CERT-17", "the PKCS#12 bundle: %v", err)
		}
		chain, key = c, k
	case str(args, "certificate") != "":
		text := str(args, "certificate")
		list, err := certs.ParseCerts([]byte(text))
		if err != nil {
			// DER, given as base64.
			if der, berr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), "")); berr == nil {
				list, err = certs.ParseCerts(der)
			}
		}
		if err != nil {
			return nil, badArg("certificate", "E-CERT-18", "the certificate: %v", err)
		}
		if k := str(args, "private-key"); k != "" {
			if key, err = certs.ParseKey([]byte(k), pass); err != nil {
				return nil, badArg("private-key", "E-CERT-19", "the private key: %v", err)
			}
		}
		if chain, err = certs.Order(list, key); err != nil {
			return nil, badArg("certificate", "E-CERT-20", "%v", err)
		}
	default:
		return nil, badArg("certificate", "E-CERT-21", "give certificate, with private-key if it's to be served, or pkcs12")
	}
	if err := certs.CheckLinks(chain); err != nil {
		return nil, badArg("certificate", "E-CERT-6", "%v", err)
	}
	if key != nil && !certs.KeyMatches(chain[0], key) {
		return nil, badArg("private-key", "E-CERT-5", "the private key isn't the certificate's")
	}
	fields := map[string]any{"name": str(args, "name"), "source": "imported", "certificate": certs.EncodeCerts(chain)}
	if t, ok := args["trusted"].(bool); ok && t {
		fields["trusted"] = true
	}
	if key != nil {
		p, err := certs.MarshalKey(key)
		if err != nil {
			return nil, err
		}
		fields["private-key"] = string(p)
	}
	if err := env.Stage(str(args, "candidate"), system.CertPath, fields); err != nil {
		return nil, err
	}
	return map[string]any{"staged": str(args, "name"), "fingerprint": certs.Fingerprint(chain[0]), "chain-length": len(chain),
		"private-key": key != nil}, nil
}

// createCSR makes a key and stages a csr row holding it. The request is in the row's status, and
// returned here.
func (s *Subsystem) createCSR(ctx context.Context, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.Stage == nil {
		return nil, errors.New("no candidate to stage in")
	}
	ks := certs.KeySpec{Type: str(args, "key-type"), Size: str(args, "key-size")}
	if ks.Type == "" {
		ks.Type = "ec"
	}
	if err := ks.Check(); err != nil {
		return nil, badArg("key-type", "E-CERT-22", "%v", err)
	}
	var sans []string
	if l, ok := args["subject-alt-name"].([]any); ok {
		for _, v := range l {
			n, err := certs.CheckName(fmt.Sprint(v))
			if err != nil {
				return nil, badArg("subject-alt-name", "E-CERT-23", "%v: %v", v, err)
			}
			sans = append(sans, n)
		}
	}
	cn := str(args, "common-name")
	if cn == "" && len(sans) == 0 {
		return nil, badArg("common-name", "E-CERT-3", "a request needs a common-name or a subject-alt-name")
	}
	key, err := certs.GenerateKey(ks)
	if err != nil {
		return nil, err
	}
	der, err := certs.CSR(key, certs.Subject{CommonName: firstOr(cn, sans)}, certs.SplitNames(sans))
	if err != nil {
		return nil, err
	}
	p, err := certs.MarshalKey(key)
	if err != nil {
		return nil, err
	}
	fields := map[string]any{"name": str(args, "name"), "source": "csr", "private-key": string(p), "key-type": ks.Type}
	if ks.Size != "" {
		fields["key-size"] = ks.Size
	}
	if cn != "" {
		fields["common-name"] = cn
	}
	if len(sans) > 0 {
		l := make([]any, len(sans))
		for i, n := range sans {
			l[i] = n
		}
		fields["subject-alt-name"] = l
	}
	if err := env.Stage(str(args, "candidate"), system.CertPath, fields); err != nil {
		return nil, err
	}
	return map[string]any{"staged": str(args, "name"), "csr": certs.CSRPEM(der)}, nil
}

func firstOr(s string, list []string) string {
	if s != "" || len(list) == 0 {
		return s
	}
	return list[0]
}

func (s *Subsystem) importSigned(ctx context.Context, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	if row == nil || row.Get("source").Str() != "csr" {
		return nil, refused("E-CERT-24", "import-signed is for a csr row")
	}
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.StageSet == nil {
		return nil, errors.New("no candidate to stage in")
	}
	list, err := certs.ParseCerts([]byte(str(args, "certificate")))
	if err != nil {
		return nil, badArg("certificate", "E-CERT-18", "the certificate: %v", err)
	}
	plain, err := s.o.Secrets.Get(row.Get("private-key").Str())
	if err != nil {
		return nil, errors.New("the row's key can't be read from the secret store")
	}
	key, err := certs.ParseKey(plain, "")
	if err != nil {
		return nil, err
	}
	chain, err := certs.Order(list, key)
	if err != nil {
		return nil, badArg("certificate", "E-CERT-5", "the certificate isn't for this request's key")
	}
	if err := certs.CheckLinks(chain); err != nil {
		return nil, badArg("certificate", "E-CERT-6", "%v", err)
	}
	if err := env.StageSet(str(args, "candidate"), system.CertPath, selector, map[string]any{"certificate": certs.EncodeCerts(chain)}); err != nil {
		return nil, err
	}
	return map[string]any{"staged": row.Get("name").Str(), "fingerprint": certs.Fingerprint(chain[0])}, nil
}

// exportCert gives the chain, and with a passphrase the key, encrypted under it. The engine has
// already asked for backup-secrets when there's a passphrase.
func (s *Subsystem) exportCert(row *schema.EffRow, args map[string]any) (map[string]any, error) {
	if row == nil {
		return nil, errors.New("export is for one certificate")
	}
	chain := row.Get("certificate").Str()
	if chain == "" {
		return nil, refused("E-CERT-25", "there's no certificate yet")
	}
	out := map[string]any{"certificate": chain}
	if pass := str(args, "passphrase"); pass != "" {
		ref := row.Get("private-key").Str()
		if ref == "" {
			return nil, refused("E-CERT-26", "there's no key to export")
		}
		plain, err := s.o.Secrets.Get(ref)
		if err != nil {
			return nil, errors.New("the key can't be read from the secret store")
		}
		key, err := certs.ParseKey(plain, "")
		if err != nil {
			return nil, err
		}
		enc, err := certs.EncryptKey(key, pass)
		if err != nil {
			return nil, err
		}
		out["private-key"] = string(enc)
	}
	return out, nil
}

func (s *Subsystem) renew(row *schema.EffRow) (map[string]any, error) {
	if row == nil {
		return nil, errors.New("renew is for one certificate")
	}
	src := row.Get("source").Str()
	switch src {
	case "imported", "csr":
		return nil, refused("E-CERT-29", "an %s certificate is renewed by importing a new one", src)
	case "acme":
		if err := s.update(func(st *state) {
			if r := st.Runs[row.ID]; r != nil {
				r.Queued, r.Because, r.RetryAfter = true, "renew asked for", time.Time{}
			}
		}); err != nil {
			return nil, err
		}
		s.poke("order " + row.Get("name").Str())
		return map[string]any{"result": "queued: status says how it goes"}, nil
	}
	if err := s.update(func(st *state) {
		if is := st.Certs[row.ID]; is != nil {
			is.Spec = "asked for"
		}
	}); err != nil {
		return nil, err
	}
	s.poke("certificate " + row.Get("name").Str() + " renew asked for")
	return map[string]any{"result": "queued"}, nil
}

var reasons = map[string]acme.CRLReasonCode{"unspecified": acme.CRLReasonUnspecified, "key-compromise": acme.CRLReasonKeyCompromise,
	"superseded": acme.CRLReasonSuperseded, "cessation-of-operation": acme.CRLReasonCessationOfOperation}

func (s *Subsystem) revoke(ctx context.Context, row *schema.EffRow, args map[string]any) (map[string]any, error) {
	if row == nil || row.Get("source").Str() != "acme" {
		return nil, refused("E-CERT-30", "revoke is for an acme certificate")
	}
	s.mu.Lock()
	running := s.running
	is := s.st.Certs[row.ID]
	var chainPEM string
	if is != nil {
		chainPEM = is.Chain
	}
	s.mu.Unlock()
	if is == nil || running == nil {
		return nil, refused("E-CERT-31", "there's no certificate to revoke")
	}
	spec, ok := running.ACME[row.ID]
	if !ok {
		return nil, refused("E-CERT-32", "the certificate isn't in the running config")
	}
	chain, err := certs.ParseCerts([]byte(chainPEM))
	if err != nil {
		return nil, err
	}
	reason := str(args, "reason")
	if reason == "" {
		reason = "unspecified"
	}
	c, _, err := s.client(ctx, spec.Account, &rateNote{})
	if err != nil {
		return nil, err
	}
	if err := c.RevokeCert(ctx, nil, chain[0].Raw, reasons[reason]); err != nil {
		return nil, errors.New("the CA refused: " + acmeError(err))
	}
	if err := s.update(func(st *state) {
		if cur := st.Certs[row.ID]; cur != nil {
			cur.Revoked = reason
		}
		if r := st.Runs[row.ID]; r != nil {
			r.Queued, r.Because, r.RetryAfter = true, "revoked", time.Time{}
		}
	}); err != nil {
		return nil, err
	}
	s.o.Log.Info("ACME certificate revoked", "certificate", row.Get("name").Str(), "reason", reason, "serial", certs.Describe(chain, nil).Serial)
	s.poke("certificate " + row.Get("name").Str() + " revoked")
	return map[string]any{"revoked": certs.Describe(chain, nil).Serial, "reason": reason, "result": "a new one is ordered now"}, nil
}

// rotate makes a new box CA, and the next pass issues everything it signs again.
func (s *Subsystem) rotate(ctx context.Context) (map[string]any, error) {
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if running == nil {
		return nil, refused("E-CERT-33", "the running config isn't applied yet")
	}
	if err := s.makeCA(running.CA); err != nil {
		return nil, err
	}
	res, err := s.reconcileNow(ctx, "box CA rotated")
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	res["fingerprint"] = ""
	if c, err := certs.ParseCerts([]byte(s.st.CA.Chain)); err == nil {
		res["fingerprint"] = certs.Fingerprint(c[0])
	}
	s.mu.Unlock()
	return res, nil
}

func (s *Subsystem) accountSpec(row *schema.EffRow) (acctSpec, error) {
	if row == nil {
		return acctSpec{}, errors.New("this is for one account")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running == nil {
		return acctSpec{}, refused("E-CERT-33", "the running config isn't applied yet")
	}
	a, ok := s.running.Accounts[row.ID]
	if !ok {
		return acctSpec{}, refused("E-CERT-34", "the account is disabled")
	}
	return a, nil
}

func (s *Subsystem) deactivate(ctx context.Context, row *schema.EffRow) (map[string]any, error) {
	a, err := s.accountSpec(row)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	acct := s.st.Accounts[row.ID]
	s.mu.Unlock()
	if acct == nil || acct.URL == "" {
		return nil, refused("E-CERT-35", "the account isn't registered")
	}
	c, _, err := s.client(ctx, a, &rateNote{})
	if err != nil {
		return nil, err
	}
	if err := c.DeactivateReg(ctx); err != nil {
		return nil, errors.New("the CA refused: " + acmeError(err))
	}
	return s.markDeactivated(row.ID, acct.URL)
}

// markDeactivated records that the CA closed the account. A save that fails is an error: the answer
// "deactivated" would be false of the file, and the box would go on ordering with a closed account.
func (s *Subsystem) markDeactivated(id, url string) (map[string]any, error) {
	if err := s.update(func(st *state) {
		if cur := st.Accounts[id]; cur != nil {
			cur.Deactivated = true
		}
	}); err != nil {
		return nil, fmt.Errorf("the CA closed the account, but this box could not save that, so the account is still listed as in use after a restart: %w", err)
	}
	return map[string]any{"deactivated": url}, nil
}

func (s *Subsystem) rotateKey(ctx context.Context, row *schema.EffRow) (map[string]any, error) {
	a, err := s.accountSpec(row)
	if err != nil {
		return nil, err
	}
	c, _, err := s.client(ctx, a, &rateNote{})
	if err != nil {
		return nil, err
	}
	url, err := s.rollKey(ctx, row.ID, a.KeyAlg, s.storeKey, func(ctx context.Context, nk crypto.Signer) error {
		if err := c.AccountKeyRollover(ctx, nk); err != nil {
			return errors.New("the CA refused: " + acmeError(err))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.gcKeys()
	return map[string]any{"rotated": url}, nil
}

// keyMinAge is how long a key nothing names yet is kept, as the main secret store does.
const keyMinAge = time.Hour

// gcKeys removes CA and account keys nothing refers to any more.
func (s *Subsystem) gcKeys() {
	s.mu.Lock()
	keep := map[string]bool{}
	if s.st.CA != nil {
		keep[s.st.CA.KeyRef] = true
	}
	for _, a := range s.st.Accounts {
		keep[a.KeyRef] = true
		keep[a.NextKeyRef] = true // a roll not yet settled
	}
	s.mu.Unlock()
	// Not a key made in the last hour: a new account's key is stored before its registration, which
	// takes network time, and is named in st.Accounts only when that is done.
	s.keys.CollectGarbage(keep, keyMinAge)
}

func (s *Subsystem) testDNS(ctx context.Context, row *schema.EffRow) (map[string]any, error) {
	if row == nil {
		return nil, errors.New("test is for one server")
	}
	s.mu.Lock()
	var d *dnsSpec
	if s.running != nil {
		if x, ok := s.running.DNS[row.ID]; ok {
			d = &x
		}
	}
	s.mu.Unlock()
	srv, err := s.dnsServer(d)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 8)
	rand.Read(b)
	val := "flintwall-test-" + hex.EncodeToString(b)
	name := "_flintwall-test." + d.Zone
	err = srv.AddTXT(ctx, name, val, d.TTL)
	s.noteDNS(row.ID, err)
	if err != nil {
		return nil, err
	}
	got, lerr := srv.LookupTXT(ctx, name)
	derr := srv.DeleteTXT(ctx, name, val)
	s.noteDNS(row.ID, derr)
	out := map[string]any{"added": name, "seen": slices.Contains(got, val), "removed": derr == nil}
	if lerr != nil {
		out["lookup-error"] = lerr.Error()
	}
	if derr != nil {
		return out, derr
	}
	return out, nil
}
