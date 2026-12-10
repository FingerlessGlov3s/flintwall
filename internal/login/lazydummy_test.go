package login

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The dummy hash of an unknown user is made when a check first needs it, not when the package
// loads. flint, flint-auth (sshd's key helpers, run for a key a client only offers) and the core all load
// this package, and a hash at load cost each of them 64 MiB before any login. The probe is a second run of
// this test binary: a process that has only loaded the package and reports how many hashes it made.
func TestPackageLoadMakesNoHash(t *testing.T) {
	if os.Getenv("FW_LOGIN_PROBE") == "1" {
		os.Stdout.WriteString("hashes at load: " + itoa(hashesMade.Load()) + "\n")
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPackageLoadMakesNoHash$", "-test.v")
	cmd.Env = append(os.Environ(), "FW_LOGIN_PROBE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "hashes at load: 0\n") {
		t.Errorf("the package made a hash when it loaded:\n%s", out)
	}
	// Control: the probe reads the counter that a hash raises, so a hash made at load would show.
	before := hashesMade.Load()
	if _, err := HashPassword([]byte("control")); err != nil {
		t.Fatal(err)
	}
	if hashesMade.Load() != before+1 {
		t.Errorf("control: HashPassword did not count")
	}
	// And the dummy is still a real hash once asked for.
	if d := dummy(); len(d) == 0 || !strings.HasPrefix(string(d), "$argon2id$") {
		t.Errorf("the dummy hash is %q", d)
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
