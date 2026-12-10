//go:build linux

package nettest

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// T-CERT-1 to T-CERT-3: the box CA, the management certificate, imported certificates and requests,
// expiry, and NTS against trusted rows, on both families. Everything is read with OpenSSL and chrony,
// never with the product's own code: a certificate is checked with openssl verify, a fingerprint with
// openssl x509, a key's half with openssl pkey, and NTS with chronyc's authdata.

// docHost is a namespace cabled to the box on documentation ranges: n 0, 1 and 2 are 192.0.2.0/24,
// 198.51.100.0/24 and 203.0.113.0/24, with 2001:db8:c0d0::/64, c0d1 and c0d2 beside them.
type docHost struct {
	ns                       *NS
	boxDev                   string
	addr4, addr6, gw4, gw6   string
	prefix4, prefix6, prefix string
}

var docNets = []string{"192.0.2", "198.51.100", "203.0.113"}

func newDocHost(t *testing.T, b *Box, name string, n int) *docHost {
	t.Helper()
	ns := newNS(t, name)
	veth(t, b.NS, name, ns, "e0")
	h := &docHost{ns: ns, boxDev: name, addr4: docNets[n] + ".2", gw4: docNets[n] + ".1",
		addr6: fmt.Sprintf("2001:db8:c0d%d::2", n), gw6: fmt.Sprintf("2001:db8:c0d%d::1", n),
		prefix4: docNets[n] + ".0/24", prefix6: fmt.Sprintf("2001:db8:c0d%d::/64", n)}
	ns.IP("addr", "add", h.addr4+"/24", "dev", "e0")
	ns.IP("-6", "addr", "add", h.addr6+"/64", "dev", "e0", "nodad")
	ns.IP("route", "add", "default", "via", h.gw4)
	ns.IP("-6", "route", "add", "default", "via", h.gw6)
	return h
}

func (h *docHost) rows(x *Tx) {
	x.Add("/ip/address", obj{"address": h.gw4 + "/24", "interface": h.boxDev})
	x.Add("/ipv6/address", obj{"address": h.gw6 + "/64", "interface": h.boxDev, "no-dad": true})
}

// certBox is a box whose chronyd doesn't set the clock, with its NTS keys in a directory of the
// test's, as /run would be on the image.
func certBox(t *testing.T, firewall bool) *Box {
	t.Helper()
	var b *Box
	if firewall {
		b = newFWBox(t, "fw")
	} else {
		b = newBox(t, "fw")
	}
	b.Args = append(b.Args, "--ntp-no-clock", "--reconcile-interval", "2s", "--ntp-key-dir", filepath.Join(b.dir, "run-ntp"))
	return b
}

// tmpdir is a directory the test's daemons, dropping to their own users, can read.
func tmpdir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "fwcert")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(d, 0o755)
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func write(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// openssl runs OpenSSL in the VM's own namespace: none of it needs the network.
func openssl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("openssl", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func opensslOK(args ...string) (string, bool) {
	out, err := exec.Command("openssl", args...).CombinedOutput()
	return string(out), err == nil
}

// testCA makes a CA with OpenSSL, independently of the product.
func testCA(t *testing.T, dir, name string) (cert, key string) {
	t.Helper()
	file := strings.ReplaceAll(name, " ", "-")
	cert, key = filepath.Join(dir, file+".pem"), filepath.Join(dir, file+".key")
	openssl(t, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", cert, "-days", "3650",
		"-subj", "/CN="+name, "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
	return
}

// testLeaf makes a leaf signed by a CA, for SANs like DNS:a.example.test,IP:192.0.2.1.
func testLeaf(t *testing.T, dir, name, ca, caKey, sans string, days int) (cert, key string) {
	t.Helper()
	cert, key = filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key")
	csr := filepath.Join(dir, name+".csr")
	openssl(t, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN="+name)
	ext := write(t, filepath.Join(dir, name+".ext"), "subjectAltName="+sans+"\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n")
	openssl(t, "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", caKey, "-CAcreateserial", "-out", cert, "-days", fmt.Sprint(days), "-extfile", ext)
	os.Chmod(key, 0o644)
	return
}

// fingerprint is OpenSSL's SHA-256 of a certificate, in the product's form.
func fingerprint(t *testing.T, cert string) string {
	t.Helper()
	out := openssl(t, "x509", "-in", cert, "-noout", "-fingerprint", "-sha256")
	return strings.TrimSpace(out[strings.Index(out, "=")+1:])
}

// firstPEM is the first certificate of a chain, as openssl verify reads one.
func firstPEM(chain string) string {
	b, _ := pem.Decode([]byte(chain))
	if b == nil {
		return ""
	}
	return string(pem.EncodeToMemory(b))
}

func certWait(t *testing.T, d time.Duration, what string, f func() bool, more func() string) {
	t.Helper()
	if !eventually2(d, f) {
		t.Fatalf("%s: not within %s\n%s", what, d, more())
	}
}

func list(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, fmt.Sprint(x))
		}
	}
	return out
}

// verify checks a leaf with openssl verify against a CA, for an address or a name.
func verifyLeaf(t *testing.T, dir, ca, leaf, target string) (string, bool) {
	t.Helper()
	lf := write(t, filepath.Join(dir, fmt.Sprintf("leaf-%d.pem", time.Now().UnixNano())), leaf)
	flag := "-verify_hostname"
	if strings.Contains(target, ":") || regexp.MustCompile(`^[0-9.]+$`).MatchString(target) {
		flag = "-verify_ip"
	}
	return opensslOK("verify", "-CAfile", ca, flag, target, "-purpose", "sslserver", lf)
}

func (b *Box) runAction(path string, args obj) (int, obj) {
	b.t.Helper()
	code, data := b.do("POST", path, "", args)
	var out obj
	if err := json.Unmarshal(data, &out); err != nil || out == nil {
		out = obj{"raw": string(data)}
	}
	return code, out
}

// TestBoxCAAndManagementCertificate: T-CERT-1's box CA half (A-322, A-470). The CA is made on first
// start, constrained to the box's names and its management addresses' blocks, read from the
// certificate by OpenSSL. The management certificate it issues verifies with openssl for the
// host name and the address of each family, and not for another address. Renumbering out of the
// constraints leaves the new address out, with its alarm; permitting it and rotating makes a new
// CA, which the new certificate verifies under and the old CA doesn't. A host name change makes a
// new certificate. A local-ca row verifies too. No key is in any file the core keeps, or its log.
func TestBoxCAAndManagementCertificate(t *testing.T) {
	b := certBox(t, false)
	lan := newDocHost(t, b, "lan0", 0)
	other := newDocHost(t, b, "lan1", 1)
	b.Start()
	dir := tmpdir(t)
	x := b.Begin()
	lan.rows(x)
	// lan1 has its addresses from the start, in no zone, so none of them is a management address.
	other.rows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}, "management": []string{"ssh"}})
	x.Commit()
	mgmt := func() obj { return b.Status("/system/certificate/management", "") }
	certWait(t, 20*time.Second, "the management certificate for both addresses", func() bool {
		n := list(mgmt()["names"])
		return contains(n, lan.gw4) && contains(n, lan.gw6) && contains(n, "flintwall")
	}, func() string { return fmt.Sprint(mgmt(), "\n", b.Log()) })
	if n := list(mgmt()["names"]); contains(n, other.gw4) {
		t.Errorf("an address in no management zone is named: %v", n)
	}
	ca := b.Status("/system/certificate/authority", "")
	caPEM := write(t, filepath.Join(dir, "box-ca.pem"), fmt.Sprint(ca["certificate"]))
	if got := fingerprint(t, caPEM); got != ca["fingerprint"] {
		t.Errorf("the CA's fingerprint: openssl says %s, status %v", got, ca["fingerprint"])
	}
	if code, exp := b.runAction("/rest/system/certificate/authority/action/export", obj{}); code != 200 || exp["certificate"] != ca["certificate"] || strings.Contains(fmt.Sprint(exp), "PRIVATE") {
		t.Errorf("export: %d %v", code, exp)
	}
	// The constraints, read from the certificate by OpenSSL.
	nc := openssl(t, "x509", "-in", caPEM, "-noout", "-ext", "nameConstraints,basicConstraints")
	for _, want := range []string{"Permitted:", "DNS:flintwall", "DNS:home.arpa", "IP:192.0.2.0/255.255.255.0", "IP:2001:DB8:C0D0:0:0:0:0:0/FFFF:FFFF:FFFF:FFFF:0:0:0:0", "pathlen:0"} {
		if !strings.Contains(nc, want) {
			t.Errorf("the CA's constraints, from openssl, have no %s:\n%s", want, nc)
		}
	}
	if strings.Contains(nc, "198.51.100") {
		t.Errorf("the CA permits an address of no management zone:\n%s", nc)
	}
	leaf := firstPEM(fmt.Sprint(mgmt()["certificate"]))
	for _, target := range []string{lan.gw4, lan.gw6, "flintwall"} {
		if out, ok := verifyLeaf(t, dir, caPEM, leaf, target); !ok {
			t.Errorf("openssl verify for %s: %s", target, out)
		}
	}
	// The control: the same certificate for an address it doesn't name.
	if out, ok := verifyLeaf(t, dir, caPEM, leaf, other.gw4); ok {
		t.Errorf("openssl verify passes for %s, which the certificate doesn't name: %s", other.gw4, out)
	}

	// Renumbered out of the constraints: the address the CA can't cover is left out, and said so.
	x = b.Begin()
	x.Set("/firewall/zone", "LAN", obj{"interfaces": []string{"lan0", "lan1"}})
	x.Commit()
	certWait(t, 20*time.Second, "the uncovered address", func() bool { return contains(list(mgmt()["uncovered"]), other.gw4) },
		func() string { return fmt.Sprint(mgmt()) })
	if n := list(mgmt()["names"]); contains(n, other.gw4) || !contains(n, lan.gw4) {
		t.Errorf("names with an uncovered address: %v", n)
	}
	eventually(t, 10*time.Second, "the certificate-uncovered alarm", func() bool { return contains(b.alarms(), "certificate-uncovered:management") })
	// Permitted, and rotated: a new CA.
	x = b.Begin()
	x.Set("/system/certificate/authority", "", obj{"permitted-names": []string{other.prefix4, other.prefix6}})
	x.Commit()
	eventually(t, 10*time.Second, "the certificate-ca-pending alarm", func() bool { return contains(b.alarms(), "certificate-ca-pending") })
	if code, out := b.runAction("/rest/system/certificate/authority/action/rotate", obj{}); code != 200 || out["fingerprint"] == ca["fingerprint"] {
		t.Fatalf("rotate: %d %v", code, out)
	}
	newCA := write(t, filepath.Join(dir, "box-ca2.pem"), fmt.Sprint(b.Status("/system/certificate/authority", "")["certificate"]))
	certWait(t, 20*time.Second, "the management certificate under the new CA, with the new address", func() bool {
		return contains(list(mgmt()["names"]), other.gw4) && contains(list(mgmt()["names"]), other.gw6)
	}, func() string { return fmt.Sprint(mgmt()) })
	leaf = firstPEM(fmt.Sprint(mgmt()["certificate"]))
	for _, target := range []string{other.gw4, other.gw6, lan.gw6} {
		if out, ok := verifyLeaf(t, dir, newCA, leaf, target); !ok {
			t.Errorf("under the new CA, for %s: %s", target, out)
		}
	}
	if out, ok := verifyLeaf(t, dir, caPEM, leaf, lan.gw4); ok {
		t.Errorf("the new certificate verifies under the old CA: %s", out)
	}
	eventually(t, 10*time.Second, "the uncovered and pending alarms to clear", func() bool {
		a := b.alarms()
		return !contains(a, "certificate-uncovered:management") && !contains(a, "certificate-ca-pending")
	})

	// A new host name: a new certificate. The bare name is outside the constraints the CA was made
	// with, so it's left out and said so (A-470), and the name under home.arpa, which the CA always
	// permits, is in it and verifies.
	x = b.Begin()
	x.Set("/system/identity", "", obj{"name": "fwcert"})
	x.Set("/system/certificate/management", "", obj{"extra-names": []string{"fwcert.home.arpa"}})
	x.Commit()
	certWait(t, 20*time.Second, "the new host name", func() bool {
		return contains(list(mgmt()["names"]), "fwcert.home.arpa") && contains(list(mgmt()["uncovered"]), "fwcert")
	}, func() string { return fmt.Sprint(mgmt()) })
	if st := mgmt(); !strings.Contains(fmt.Sprint(st["issued-because"]), "changed") {
		t.Errorf("issued-because: %v", st["issued-because"])
	}
	if out, ok := verifyLeaf(t, dir, newCA, firstPEM(fmt.Sprint(mgmt()["certificate"])), "fwcert.home.arpa"); !ok {
		t.Errorf("for the new name: %s", out)
	}
	if out, ok := verifyLeaf(t, dir, newCA, firstPEM(fmt.Sprint(mgmt()["certificate"])), "flintwall"); ok {
		t.Errorf("the old name still verifies: %s", out)
	}

	// A local-ca row, for a name of its own and an address of each family.
	x = b.Begin()
	id := x.Add("/system/certificate", obj{"name": "svc", "subject-alt-name": []string{"svc.home.arpa", lan.gw4, lan.gw6}, "key-type": "rsa", "key-size": "3072", "days-valid": 90})
	x.Commit()
	st := func() obj { return b.Status("/system/certificate", id) }
	certWait(t, 20*time.Second, "the local-ca row", func() bool { return st()["state"] == "ok" }, func() string { return fmt.Sprint(st()) })
	row := b.Get("/rest/system/certificate/" + id)
	svc := firstPEM(b.certPEM(id))
	for _, target := range []string{lan.gw4, lan.gw6} {
		if out, ok := verifyLeaf(t, dir, newCA, svc, target); !ok {
			t.Errorf("the local-ca row for %s: %s", target, out)
		}
	}
	text := openssl(t, "x509", "-noout", "-text", "-in", write(t, filepath.Join(dir, "svc.pem"), svc))
	if !strings.Contains(text, "Public-Key: (3072 bit)") || st()["key-type"] != "rsa 3072" || st()["private-key"] != "is-set" {
		t.Errorf("the key: status %v %v\n%s", st()["key-type"], st()["private-key"], text)
	}
	if strings.Contains(fmt.Sprint(row["private-key"]), "PRIVATE") {
		t.Errorf("the row's key reads back: %v", row["private-key"])
	}
	// Keys are in files the core keeps only encrypted, and never in its log.
	if b.onDisk("PRIVATE KEY") || strings.Contains(b.Log(), "PRIVATE KEY") {
		t.Error("a private key is on disk in the clear, or in the log")
	}
}


// TestImportedCertificates: T-CERT-1's import half. A PEM chain and key, a PKCS#12 bundle as
// OpenSSL 3 writes it by default and with -legacy, and an encrypted PKCS#8 key, each read back as
// OpenSSL reads the same files. A key that isn't the certificate's is refused at import and at
// commit, with its own key as the control; a wrong passphrase is refused. A request made on the box
// is signed by an OpenSSL CA and taken back, and another key's certificate isn't. Export with a
// passphrase gives a key OpenSSL opens, whose public half is the certificate's. A certificate
// ending in two days raises the alarm and one ending in a year doesn't.
func TestImportedCertificates(t *testing.T) {
	b := certBox(t, false)
	b.Start()
	dir := tmpdir(t)
	ca, caKey := testCA(t, dir, "Import Test CA")
	leaf, key := testLeaf(t, dir, "imp", ca, caKey, "DNS:imp.example.test,IP:192.0.2.80,IP:2001:db8::80", 365)
	_, otherKey := testLeaf(t, dir, "other", ca, caKey, "DNS:other.example.test", 365)
	chain := read(t, leaf) + read(t, ca)
	importRow := func(args obj) (int, obj, *Tx) {
		x := b.Begin()
		args["candidate"] = x.id
		code, out := b.runAction("/rest/system/certificate/action/import", args)
		return code, out, x
	}
	status := func(name string) obj {
		for _, r := range b.Rows("/rest/system/certificate") {
			if r["name"] == name {
				return b.Status("/system/certificate", fmt.Sprint(r["id"]))
			}
		}
		return obj{}
	}
	want := fingerprint(t, leaf)

	// A key that isn't the certificate's, at import.
	if code, out, _ := importRow(obj{"name": "bad", "certificate": chain, "private-key": read(t, otherKey)}); code == 200 || !strings.Contains(fmt.Sprint(out), "isn't the key of any certificate") {
		t.Errorf("a mismatched key at import: %d %v", code, out)
	}
	// And set by hand, which only the commit's check can catch.
	x := b.Begin()
	x.Add("/system/certificate", obj{"name": "bad2", "source": "imported", "certificate": chain, "private-key": read(t, otherKey)})
	if r := x.commitAcked(); r.Status == "applied" || !strings.Contains(r.raw, "E-CERT-5") {
		t.Errorf("a mismatched key by hand: %s", r)
	}
	// The control: its own key, as PEM.
	code, out, x := importRow(obj{"name": "pem", "certificate": chain, "private-key": read(t, key)})
	if code != 200 || out["fingerprint"] != want {
		t.Fatalf("import: %d %v", code, out)
	}
	x.Commit()
	st := status("pem")
	if st["state"] != "ok" || st["fingerprint"] != want || st["chain-length"] != "2" || st["chain-complete"] != "yes" || st["private-key"] != "is-set" {
		t.Errorf("the PEM row's status: %v", st)
	}
	if n := list(st["names"]); !contains(n, "imp.example.test") || !contains(n, "192.0.2.80") || !contains(n, "2001:db8::80") {
		t.Errorf("names %v", n)
	}
	// PKCS#12, as OpenSSL writes it now and with -legacy.
	for _, mode := range []string{"modern", "legacy"} {
		p12 := filepath.Join(dir, mode+".p12")
		args := []string{"pkcs12", "-export", "-inkey", key, "-in", leaf, "-certfile", ca, "-passout", "pass:p12-test", "-out", p12}
		if mode == "legacy" {
			args = append(args, "-legacy")
		}
		openssl(t, args...)
		data, _ := os.ReadFile(p12)
		enc := base64.StdEncoding.EncodeToString(data)
		if code, out, _ := importRow(obj{"name": "p12" + mode, "pkcs12": enc, "passphrase": "wrong"}); code == 200 || !strings.Contains(fmt.Sprint(out), "passphrase") {
			t.Errorf("%s with a wrong passphrase: %d %v", mode, code, out)
		}
		code, out, x := importRow(obj{"name": "p12" + mode, "pkcs12": enc, "passphrase": "p12-test"})
		if code != 200 || out["fingerprint"] != want || fmt.Sprint(out["chain-length"]) != "2" {
			t.Fatalf("%s: %d %v", mode, code, out)
		}
		x.Commit()
		if st := status("p12" + mode); st["fingerprint"] != want || st["private-key"] != "is-set" {
			t.Errorf("%s: %v", mode, st)
		}
	}
	// An encrypted PKCS#8 key.
	encKey := filepath.Join(dir, "enc.key")
	openssl(t, "pkcs8", "-topk8", "-in", key, "-v2", "aes-256-cbc", "-passout", "pass:pk8-test", "-out", encKey)
	if code, out, x := importRow(obj{"name": "enc", "certificate": read(t, leaf), "private-key": read(t, encKey), "passphrase": "pk8-test"}); code != 200 {
		t.Errorf("an encrypted key: %d %v", code, out)
	} else {
		x.Commit()
	}
	// A trusted CA, no key.
	if code, out, x := importRow(obj{"name": "importca", "certificate": read(t, ca), "trusted": true}); code != 200 {
		t.Errorf("a CA: %d %v", code, out)
	} else {
		x.Commit()
		if st := status("importca"); st["authority"] != "yes" || st["private-key"] != "not-set" {
			t.Errorf("the CA row: %v", st)
		}
	}

	// Export with a passphrase: a key OpenSSL opens, with the certificate's public half.
	var pemID string
	for _, r := range b.Rows("/rest/system/certificate") {
		if r["name"] == "pem" {
			pemID = fmt.Sprint(r["id"])
		}
	}
	code, exp := b.runAction("/rest/system/certificate/"+pemID+"/action/export", obj{"passphrase": "export-test"})
	if code != 200 {
		t.Fatalf("export: %d %v", code, exp)
	}
	ek := write(t, filepath.Join(dir, "exported.key"), fmt.Sprint(exp["private-key"]))
	if !strings.Contains(read(t, ek), "ENCRYPTED PRIVATE KEY") {
		t.Errorf("the exported key isn't encrypted")
	}
	pubOut := openssl(t, "pkey", "-in", ek, "-passin", "pass:export-test", "-pubout")
	if want := openssl(t, "x509", "-in", leaf, "-noout", "-pubkey"); pubOut != want {
		t.Errorf("the exported key's public half isn't the certificate's:\n%s\n%s", pubOut, want)
	}
	if _, ok := opensslOK("pkey", "-in", ek, "-passin", "pass:not-it", "-noout"); ok {
		t.Error("the exported key opens with another passphrase")
	}
	if code, plain := b.runAction("/rest/system/certificate/"+pemID+"/action/export", obj{}); code != 200 || plain["private-key"] != nil {
		t.Errorf("export with no passphrase: %d %v", code, plain)
	}

	// A request made on the box, signed by OpenSSL's CA, and taken back.
	x = b.Begin()
	code, csrOut := b.runAction("/rest/system/certificate/action/create-csr", obj{"candidate": x.id, "name": "req", "subject-alt-name": []string{"req.example.test", "2001:db8::81"}})
	if code != 200 {
		t.Fatalf("create-csr: %d %v", code, csrOut)
	}
	x.Commit()
	var reqID string
	for _, r := range b.Rows("/rest/system/certificate") {
		if r["name"] == "req" {
			reqID = fmt.Sprint(r["id"])
		}
	}
	csrPEM := fmt.Sprint(b.Status("/system/certificate", reqID)["csr"])
	csrFile := write(t, filepath.Join(dir, "box.csr"), csrPEM)
	if out := openssl(t, "req", "-in", csrFile, "-noout", "-verify", "-text"); !strings.Contains(out, "DNS:req.example.test") || !strings.Contains(out, "IP Address:2001:DB8:0:0:0:0:0:81") {
		t.Errorf("the request, read by OpenSSL:\n%s", out)
	}
	if st := b.Status("/system/certificate", reqID); !strings.HasPrefix(fmt.Sprint(st["state"]), "waiting") {
		t.Errorf("a request with no certificate: %v", st["state"])
	}
	signed := filepath.Join(dir, "signed.pem")
	ext := write(t, filepath.Join(dir, "signed.ext"), "subjectAltName=DNS:req.example.test,IP:2001:db8::81\nextendedKeyUsage=serverAuth\n")
	openssl(t, "x509", "-req", "-in", csrFile, "-CA", ca, "-CAkey", caKey, "-CAcreateserial", "-out", signed, "-days", "30", "-extfile", ext)
	x = b.Begin()
	if code, out := b.runAction("/rest/system/certificate/"+reqID+"/action/import-signed", obj{"candidate": x.id, "certificate": read(t, leaf)}); code == 200 {
		t.Errorf("another key's certificate taken for the request: %v", out)
	}
	if code, out := b.runAction("/rest/system/certificate/"+reqID+"/action/import-signed", obj{"candidate": x.id, "certificate": read(t, signed) + read(t, ca)}); code != 200 {
		t.Fatalf("import-signed: %d %v", code, out)
	}
	x.Commit()
	if st := b.Status("/system/certificate", reqID); st["state"] != "ok" || st["fingerprint"] != fingerprint(t, signed) {
		t.Errorf("the signed request: %v", st)
	}

	// Expiry: two days left raises the alarm, a year doesn't.
	soon, soonKey := testLeaf(t, dir, "soon", ca, caKey, "DNS:soon.example.test", 2)
	code, _, x = importRow(obj{"name": "soon", "certificate": read(t, soon), "private-key": read(t, soonKey)})
	if code != 200 {
		t.Fatal("import soon")
	}
	if r := x.CommitRaw(); r.Status != "needs-ack" || !strings.Contains(r.raw, "W-CERT-1") {
		t.Errorf("no W-CERT-1 for a certificate ending in two days: %s", r)
	}
	x.Commit()
	eventually(t, 20*time.Second, "certificate-expiring:soon", func() bool { return contains(b.alarms(), "certificate-expiring:soon") })
	if a := b.alarms(); contains(a, "certificate-expiring:pem") {
		t.Errorf("an alarm for a certificate with a year left: %v", a)
	}
	// No key is on disk in the clear: the middle of each key file.
	for _, k := range []string{key, soonKey} {
		lines := strings.Split(strings.TrimSpace(read(t, k)), "\n")
		if b.onDisk(lines[1]) || strings.Contains(b.Log(), lines[1]) {
			t.Errorf("%s's key is in a file the core keeps, or in its log", k)
		}
	}
}

// ntsUpstream is a chronyd in a namespace serving NTS with a certificate an OpenSSL CA signed, for
// both of the host's addresses.
func ntsUpstream(t *testing.T, h *docHost, dir, ca, caKey string) {
	t.Helper()
	cert, key := testLeaf(t, dir, "nts-"+h.addr4, ca, caKey, "IP:"+h.addr4+",IP:"+h.addr6, 365)
	exec.Command("chown", "chrony", key).Run()
	os.Chmod(key, 0o400)
	d := filepath.Join(dir, "up-"+h.addr4)
	os.Mkdir(d, 0o750)
	exec.Command("chown", "chrony:chrony", d).Run()
	conf := fmt.Sprintf("pidfile %s/pid\nbindcmdaddress %s/sock\ncmdport 0\nlocal stratum 3\nallow all\ndriftfile %s/drift\nntsdumpdir %s\nntsservercert %s\nntsserverkey %s\n", d, d, d, d, cert, key)
	write(t, filepath.Join(d, "chrony.conf"), conf)
	h.ns.Run("chronyd", "-x", "-l", filepath.Join(d, "log"), "-f", filepath.Join(d, "chrony.conf"))
	if !eventually2(5*time.Second, func() bool { _, err := os.Stat(filepath.Join(d, "sock")); return err == nil }) {
		t.Fatalf("the NTS upstream didn't start: %s", read(t, filepath.Join(d, "log")))
	}
	t.Cleanup(func() {
		if pid, err := os.ReadFile(filepath.Join(d, "pid")); err == nil {
			var p int
			fmt.Sscan(string(pid), &p)
			syscall.Kill(p, syscall.SIGTERM)
		}
	})
}

// authdata is chronyc's authdata line for a source, by address: mode, key id, type, key length,
// last, attempts, NAKs, cookies, cookie length.
func (b *Box) authdata(addr string) []string {
	for _, l := range strings.Split(b.chronyc("-n", "authdata"), "\n") {
		f := strings.Split(strings.TrimSpace(l), ",")
		if len(f) >= 9 && f[0] == addr {
			return f
		}
	}
	return nil
}

func ntsUp(f []string) bool { return len(f) >= 9 && f[1] == "NTS" && f[8] != "0" }

// TestNTSClientTrustsItsRows: T-CERT-3 and T-NTP-1's NTS half, on both families. An NTS upstream
// with a certificate from a private CA gets no cookies while that CA isn't trusted, as the control,
// and does once the client's trusted-certs holds it, read from chronyc authdata. A source with
// trusted-certs of its own, and nosystemcert, gets a set of its own and authenticates over IPv6.
func TestNTSClientTrustsItsRows(t *testing.T) {
	b := certBox(t, false)
	up := newDocHost(t, b, "up0", 2)
	b.Start()
	dir := tmpdir(t)
	ca, caKey := testCA(t, dir, "NTS Test CA")
	ntsUpstream(t, up, dir, ca, caKey)
	x := b.Begin()
	up.rows(x)
	caRow := x.Add("/system/certificate", obj{"name": "ntsca", "source": "imported", "certificate": read(t, ca), "trusted": true})
	src4 := x.Add("/system/ntp/client/server", obj{"address": up.addr4, "nts": true, "minpoll": -2, "maxpoll": 0})
	x.Commit()
	// The control: not trusted, so NTS-KE fails and there are no cookies.
	time.Sleep(8 * time.Second)
	if a := b.authdata(up.addr4); ntsUp(a) {
		t.Fatalf("NTS came up with the CA not trusted: %v", a)
	}
	x = b.Begin()
	x.Set("/system/ntp/client", "", obj{"trusted-certs": []string{caRow}})
	x.Commit()
	conf := read(t, filepath.Join(b.dir, "root", "ntp", "chrony.conf"))
	if !strings.Contains(conf, "ntstrustedcerts 0 ") {
		t.Errorf("no set 0 in chrony.conf:\n%s", conf)
	}
	certWait(t, 40*time.Second, "NTS cookies from the IPv4 upstream", func() bool { return ntsUp(b.authdata(up.addr4)) },
		func() string { return b.chronyc("-n", "authdata") + "\n" + read(t, filepath.Join(b.dir, "root", "ntp", "chronyd.log")) })
	if st := b.Status("/system/ntp/client/server", src4); !strings.Contains(fmt.Sprint(st["nts-state"]), "NTS") {
		t.Errorf("status nts-state: %v", st["nts-state"])
	}
	if in := b.Status("/system/certificate", caRow)["in-use-by"]; !strings.Contains(fmt.Sprint(in), "/system/ntp/client trusted-certs") {
		t.Errorf("in-use-by: %v", in)
	}
	// IPv6, with a set of its own, and the client's set 0 emptied of everything but the system's.
	x = b.Begin()
	x.Del("/system/ntp/client/server", src4)
	x.Set("/system/ntp/client", "", obj{"trusted-certs": []string{}, "nosystemcert": true})
	x.Add("/system/ntp/client/server", obj{"address": up.addr6, "nts": true, "minpoll": -2, "maxpoll": 0, "trusted-certs": []string{caRow}})
	x.Commit()
	conf = read(t, filepath.Join(b.dir, "root", "ntp", "chrony.conf"))
	srcs := read(t, filepath.Join(b.dir, "root", "ntp", "sources", "flintwall.sources"))
	if !strings.Contains(conf, "ntstrustedcerts 1 ") || !strings.Contains(conf, "nosystemcert") || !strings.Contains(srcs, "certset 1") {
		t.Errorf("the source's own set:\n%s\n%s", conf, srcs)
	}
	certWait(t, 40*time.Second, "NTS cookies from the IPv6 upstream", func() bool { return ntsUp(b.authdata(up.addr6)) },
		func() string { return b.chronyc("-n", "authdata") })
}

// TestNTSServerOnTheBox: the NTS server, serving the management certificate (A-475), on both
// families. A chronyd client trusting the box CA gets cookies, read from its own authdata, and one
// trusting another CA doesn't, as the control. The key chronyd reads is on the key directory, mode
// 0400 and chrony's, and the fingerprint served is the management certificate's. A renewal of the
// certificate restarts chronyd with the new one.
func TestNTSServerOnTheBox(t *testing.T) {
	b := certBox(t, false)
	cl := newDocHost(t, b, "cl0", 0)
	b.Start()
	dir := tmpdir(t)
	x := b.Begin()
	cl.rows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"cl0"}, "management": []string{"ssh"}})
	x.Set("/system/ntp/server", "", obj{"disabled": false, "allowed-prefixes": []string{cl.prefix4, cl.prefix6}, "local-clock": true, "nts-server": true})
	x.Commit()
	mgmt := func() obj { return b.Status("/system/certificate/management", "") }
	certWait(t, 20*time.Second, "the management certificate", func() bool { return contains(list(mgmt()["names"]), cl.gw6) }, func() string { return fmt.Sprint(mgmt()) })
	srv := func() obj { return b.Status("/system/ntp/server", "") }
	certWait(t, 20*time.Second, "chronyd serving the management certificate", func() bool { return srv()["nts-certificate-fingerprint"] == mgmt()["fingerprint"] },
		func() string { return fmt.Sprint(srv(), mgmt(), b.Log()) })
	keyFile := filepath.Join(b.dir, "run-ntp", "nts-server.key")
	fi, err := os.Stat(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o400 {
		t.Errorf("the key's mode: %v", fi.Mode().Perm())
	}
	if own, _ := try("stat", "-c", "%U", keyFile); strings.TrimSpace(own) != "chrony" {
		t.Errorf("the key's owner: %s", own)
	}
	caPEM := write(t, filepath.Join(dir, "box-ca.pem"), fmt.Sprint(b.Status("/system/certificate/authority", "")["certificate"]))
	other, _ := testCA(t, dir, "Other CA")
	client := func(name, ca string) func(addr string) []string {
		d := filepath.Join(dir, name)
		os.Mkdir(d, 0o750)
		exec.Command("chown", "chrony:chrony", d).Run()
		conf := fmt.Sprintf("pidfile %s/pid\nbindcmdaddress %s/sock\ncmdport 0\nport 0\ndriftfile %s/drift\nntsdumpdir %s\nnosystemcert\nntstrustedcerts %s\nserver %s iburst nts minpoll -2 maxpoll 0\nserver %s iburst nts minpoll -2 maxpoll 0\n",
			d, d, d, d, ca, cl.gw4, cl.gw6)
		write(t, filepath.Join(d, "chrony.conf"), conf)
		cl.ns.Run("chronyd", "-x", "-l", filepath.Join(d, "log"), "-f", filepath.Join(d, "chrony.conf"))
		t.Cleanup(func() {
			if pid, err := os.ReadFile(filepath.Join(d, "pid")); err == nil {
				var p int
				fmt.Sscan(string(pid), &p)
				syscall.Kill(p, syscall.SIGTERM)
			}
		})
		return func(addr string) []string {
			out, _ := cl.ns.Try("chronyc", "-h", filepath.Join(d, "sock"), "-c", "-n", "authdata")
			for _, l := range strings.Split(out, "\n") {
				if f := strings.Split(strings.TrimSpace(l), ","); len(f) >= 9 && f[0] == addr {
					return f
				}
			}
			return nil
		}
	}
	good, bad := client("good", caPEM), client("bad", other)
	for _, a := range []string{cl.gw4, cl.gw6} {
		certWait(t, 40*time.Second, "NTS from the box over "+a, func() bool { return ntsUp(good(a)) }, func() string { return fmt.Sprint(good(a), srv()) })
	}
	if num(srv()["nts-connections"]) == 0 {
		t.Errorf("no NTS-KE connections counted: %v", srv())
	}
	for _, a := range []string{cl.gw4, cl.gw6} {
		if f := bad(a); ntsUp(f) {
			t.Errorf("a client trusting another CA got NTS over %s: %v", a, f)
		}
	}
	// A renewal: chronyd is restarted with the new certificate.
	before := mgmt()["fingerprint"]
	pid := b.chronydPID()
	if code, out := b.runAction("/rest/system/certificate/management/action/renew", obj{}); code != 200 {
		t.Fatalf("renew: %d %v", code, out)
	}
	certWait(t, 30*time.Second, "chronyd with the renewed certificate", func() bool {
		return mgmt()["fingerprint"] != before && srv()["nts-certificate-fingerprint"] == mgmt()["fingerprint"]
	}, func() string { return fmt.Sprint(mgmt(), srv()) })
	if b.chronydPID() == pid {
		t.Error("chronyd wasn't restarted for the new certificate")
	}
	if b.onDisk("PRIVATE KEY") {
		t.Error("the NTS key is in the core's state in the clear")
	}
}

// randB64 is a TSIG secret.
func randB64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}
