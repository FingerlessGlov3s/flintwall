package repotest

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
)

// A user row with the name of an account in the image's account files would clash with the base file
// the core writes users after. Every name the image's build script puts there, or checks for in the
// base, must be a name a user cannot take.
func TestEveryImageAccountNameIsReserved(t *testing.T) {
	script := readRepo(t, "image", "build", "build-rootfs.sh")
	names := map[string]bool{}
	// The loop that checks the base has each account.
	loop := regexp.MustCompile(`(?m)^for u in ([^;\n]*); do\n\tgrep -q "\^\$u:" "\$A/passwd"`).FindStringSubmatch(script)
	if loop == nil {
		t.Fatal("the base account loop in build-rootfs.sh isn't where this test looks for it")
	}
	for _, w := range strings.Fields(loop[1]) {
		if w == "$withbird" {
			w = "bird"
		}
		names[w] = true
	}
	// The accounts the script writes itself, to the passwd and group files and to the base's.
	for _, m := range regexp.MustCompile(`echo ["']([a-z][a-z0-9_-]*):x:`).FindAllStringSubmatch(script, -1) {
		names[m[1]] = true
	}
	// The packages' accounts whose ids are held.
	for _, m := range regexp.MustCompile(`(?m)for want in ([^;\n]*); do`).FindAllStringSubmatch(script, -1) {
		for _, w := range strings.Fields(m[1]) {
			names[strings.SplitN(w, ":", 2)[0]] = true
		}
	}
	// Controls: the test sees the names it should, so an empty or changed match fails here and not silently.
	for _, must := range []string{"sshd", "flintauth", "flintiperf", "flintwall-notify", "flintwall-update", "flintwall", "dhcpcd", "bird"} {
		if !names[must] {
			t.Errorf("the test did not find %s in build-rootfs.sh: %v", must, names)
		}
	}
	for n := range names {
		if !slices.Contains(system.Reserved, n) {
			t.Errorf("the image has an account %q that a user could be given: add it to system.Reserved", n)
		}
	}
}
