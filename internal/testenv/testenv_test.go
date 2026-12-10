package testenv

import (
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

// rec stands in for the test being decided about, and records how it ended.
type rec struct {
	testing.TB
	skipped, failed bool
	msg             string
}

func (r *rec) Helper() {}
func (r *rec) Skipf(f string, a ...any) {
	r.skipped = true
	r.msg = f
	runtime.Goexit()
}
func (r *rec) Skip(a ...any) {
	r.skipped = true
	runtime.Goexit()
}
func (r *rec) Fatalf(f string, a ...any) {
	r.failed = true
	r.msg = f
	runtime.Goexit()
}

// do runs f as the test body, in a goroutine, as Goexit ends it.
func do(f func(t testing.TB)) *rec {
	r := &rec{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); f(r) }()
	wg.Wait()
	return r
}

func TestMissingRequirementSkipsByDefaultAndFailsInStrictMode(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-fixture.json")

	t.Setenv(Env, "")
	if r := do(func(t testing.TB) { NeedFixture(t, missing) }); !r.skipped || r.failed {
		t.Errorf("without the variable a missing fixture should skip: %+v", r)
	}
	if r := do(func(t testing.TB) { NeedBinary(t, "no-such-program-flintwall") }); !r.skipped || r.failed {
		t.Errorf("without the variable a missing program should skip: %+v", r)
	}

	t.Setenv(Env, "1")
	if r := do(func(t testing.TB) { NeedFixture(t, missing) }); !r.failed || r.skipped {
		t.Errorf("in strict mode a missing fixture should fail: %+v", r)
	}
	if r := do(func(t testing.TB) { NeedBinary(t, "no-such-program-flintwall") }); !r.failed || r.skipped {
		t.Errorf("in strict mode a missing program should fail: %+v", r)
	}
}

func TestPresentRequirementPasses(t *testing.T) {
	// The control: what is there neither skips nor fails, in either mode.
	present := filepath.Join(t.TempDir(), "here.json")
	if err := writeFile(present); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"", "1"} {
		t.Setenv(Env, mode)
		if r := do(func(t testing.TB) { NeedFixture(t, present) }); r.skipped || r.failed {
			t.Errorf("mode %q: a present fixture should pass: %+v", mode, r)
		}
		if r := do(func(t testing.TB) { NeedWritable(t, filepath.Dir(present)) }); r.skipped || r.failed {
			t.Errorf("mode %q: a writable directory should pass: %+v", mode, r)
		}
	}
}

func TestHardwareSkipsEvenInStrictMode(t *testing.T) {
	for _, mode := range []string{"", "1"} {
		t.Setenv(Env, mode)
		if r := do(func(t testing.TB) { Hardware(t, "a physical network card") }); !r.skipped || r.failed {
			t.Errorf("mode %q: a hardware requirement should always skip: %+v", mode, r)
		}
	}
}

func TestRootCheckAgreesWithTheUser(t *testing.T) {
	t.Setenv(Env, "")
	r := do(func(t testing.TB) { NeedRoot(t, "to test") })
	if isRoot() != (!r.skipped && !r.failed) {
		t.Errorf("root=%v but NeedRoot gave %+v", isRoot(), r)
	}
	n := do(func(t testing.TB) { NeedNotRoot(t, "to test") })
	if isRoot() != n.skipped {
		t.Errorf("root=%v but NeedNotRoot gave %+v", isRoot(), n)
	}
}
