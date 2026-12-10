//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// A child's ru_maxrss on Linux starts from the resident size of the process that forked it: exec keeps the
// old image's peak, and Go forks with a shared address space. So a test binary holding 115 MiB read every
// nft it ran as 115 MiB, even a 2 ms one-chain replace (T-ALIAS-6, A-2230). Re-running the test binary as
// a helper doesn't cure it, as that binary is itself about 100 MiB resident. GNU time starts small and
// reads the rusage of its own child, so it is the helper. Its peak is that of the command alone.

// peakOf runs a command, with the given stdin, and returns its peak resident size in KiB, its output and
// its error. The test fails if GNU time isn't there (apk add time), as no number is better than a wrong one.
func peakOf(stdin string, name string, args ...string) (kb int, out []byte, err error) {
	f, err := os.CreateTemp("", "peak")
	if err != nil {
		return 0, nil, err
	}
	f.Close()
	defer os.Remove(f.Name())
	cmd := exec.Command("/usr/bin/time", append([]string{"-f", "%M", "-o", f.Name(), name}, args...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err = cmd.CombinedOutput()
	data, _ := os.ReadFile(f.Name())
	lines := strings.Fields(string(data))
	if len(lines) == 0 {
		return 0, out, fmt.Errorf("no peak was reported (is /usr/bin/time, GNU time, installed?): %v", err)
	}
	// With a failing command, time writes its own note before the number.
	kb, perr := strconv.Atoi(lines[len(lines)-1])
	if perr != nil {
		return 0, out, fmt.Errorf("the peak %q: %v", data, perr)
	}
	return kb, out, err
}

// The measurement can fail: a child that holds a known amount reads about that, and a trivial one reads
// next to nothing, while this process holds far more than either. The direct read of the same trivial
// child is shown to be inflated, which is what peakOf is there to avoid.
func TestPeakOfMeasuresTheChildAlone(t *testing.T) {
	if _, err := os.Stat("/usr/bin/time"); err != nil {
		prereq(t, "needs GNU time at /usr/bin/time: %v", err)
	}
	hold := make([]byte, 200<<20)
	for i := 0; i < len(hold); i += 4096 {
		hold[i] = 1
	}
	trivial, _, err := peakOf("", "true")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a trivial child, with this process holding 200 MiB: %d MiB (%d KiB)", trivial>>10, trivial)
	if trivial > 10<<10 {
		t.Errorf("a trivial child reads %d MiB: the parent's size is in it", trivial>>10)
	}
	for _, want := range []int{64, 150} {
		got, _, err := peakOf("", "perl", "-e", `$x = "a" x ($ARGV[0] << 20); print length($x)`, strconv.Itoa(want))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("a child that holds %d MiB: %d MiB", want, got>>10)
		if got>>10 < want || got>>10 > want+20 {
			t.Errorf("a child holding %d MiB reads %d MiB", want, got>>10)
		}
	}
	// A command that fails still reports, and its error comes back.
	if _, _, err := peakOf("", "false"); err == nil {
		t.Errorf("a failing command's error was lost")
	}
	// The direct read, to prove the artifact is real here: the claim above would be empty without it.
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	naive := int(cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss >> 10)
	t.Logf("the same trivial child read directly: %d MiB (inflated by this process: the artifact)", naive)
	if naive < 150 {
		t.Errorf("the direct read of a trivial child is %d MiB: the artifact isn't there, so this control proves nothing", naive)
	}
}
