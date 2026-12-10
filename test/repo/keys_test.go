package repotest

import (
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Test key material is tracked on purpose. It has to say so, sit where a scanner can be told
// to skip it, and not be a real key or a real certificate.

// pemPrivateKey is a whole private key block: the header, a body, the footer. A line that only
// mentions the words, as a regular expression or an error message does, is not one.
var pemPrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=:,\-\s]{40,}?-----END [A-Z ]*PRIVATE KEY-----`)

// keyProblems says what is wrong with a file that holds private key blocks, given the files beside it.
func keyProblems(rel string, siblingNote string) string {
	dir := filepath.ToSlash(filepath.Dir(rel))
	if !strings.Contains("/"+dir+"/", "/testdata/") {
		return rel + " holds a private key outside a testdata directory"
	}
	if !strings.Contains(strings.ToLower(siblingNote), "test-only") {
		return dir + " holds private keys, and has no README.md that says they are test-only"
	}
	return ""
}

// certProblem says what is wrong with a certificate that is committed: its subject and issuer must be
// a test CA or a name under a reserved example domain.
func certProblem(c *x509.Certificate) string {
	ok := func(n string) bool {
		n = strings.ToLower(n)
		return strings.HasPrefix(n, "test") || n == "example.org" || strings.HasSuffix(n, ".example.org") ||
			n == "example.com" || strings.HasSuffix(n, ".example.com") || strings.HasSuffix(n, ".example") || strings.HasSuffix(n, ".test")
	}
	if !ok(c.Subject.CommonName) {
		return "subject " + c.Subject.CommonName + " is not a test name"
	}
	if !ok(c.Issuer.CommonName) {
		return "issuer " + c.Issuer.CommonName + " is not a test CA"
	}
	return ""
}

func walkRepo(t testing.TB, visit func(rel string, b []byte)) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if localBuildTree(p) {
				return filepath.SkipDir
			}
			switch d.Name() {
			case ".git", "vendor", "target", "node_modules", "maxmind":
				return filepath.SkipDir
			}
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > 4<<20 {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		visit(filepath.ToSlash(rel), b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPrivateKeysAreMarkedTestOnly(t *testing.T) {
	found := 0
	walkRepo(t, func(rel string, b []byte) {
		if !pemPrivateKey.Match(b) || strings.HasSuffix(rel, "keys_test.go") {
			return
		}
		found++
		note, _ := os.ReadFile(filepath.Join(root, filepath.FromSlash(filepath.Dir(rel)), "README.md"))
		if p := keyProblems(rel, string(note)); p != "" {
			t.Error(p)
		}
	})
	if found == 0 {
		t.Error("found no private key blocks at all: the scan is looking at the wrong thing")
	}
}

func TestCommittedCertificatesAreTestOnes(t *testing.T) {
	found := 0
	walkRepo(t, func(rel string, b []byte) {
		for rest := b; ; {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				continue
			}
			found++
			if p := certProblem(c); p != "" {
				t.Errorf("%s: %s", rel, p)
			}
		}
	})
	if found == 0 {
		t.Error("found no certificates: the scan is looking at the wrong thing")
	}
}

func TestKeyChecksCanFail(t *testing.T) {
	block := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n", 3) + "-----END PRIVATE KEY-----\n"
	if !pemPrivateKey.MatchString(block) {
		t.Fatal("a whole block should match")
	}
	for _, not := range []string{"-----BEGIN [A-Z ]*PRIVATE KEY-----", `strings.Contains(err.Error(), "PRIVATE KEY")`, "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----"} {
		if pemPrivateKey.MatchString(not) {
			t.Errorf("%q is not a key", not)
		}
	}
	if keyProblems("internal/x/key.pem", "") == "" {
		t.Error("a key outside testdata should fail")
	}
	if keyProblems("internal/x/testdata/key.pem", "keys for tests") == "" {
		t.Error("a testdata directory without the note should fail")
	}
	if keyProblems("internal/x/testdata/key.pem", "These are **test-only** keys.") != "" {
		t.Error("positive control: a marked testdata directory should pass")
	}
	real := &x509.Certificate{}
	real.Subject.CommonName = "vpn.corp.invalid-looking.net"
	real.Issuer.CommonName = "Some Real CA"
	if certProblem(real) == "" {
		t.Error("a real-looking subject should fail")
	}
	good := &x509.Certificate{}
	good.Subject.CommonName = "pkcs12.example.org"
	good.Issuer.CommonName = "Test Root"
	if p := certProblem(good); p != "" {
		t.Errorf("positive control: %s", p)
	}
}
