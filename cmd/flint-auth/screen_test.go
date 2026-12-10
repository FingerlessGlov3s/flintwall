package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The login screen is the version and name, the core's state, the banner, and the prompt with the
// box's name: nothing else. Green running, red not running, and plain when there's no colour.
func TestLoginScreen(t *testing.T) {
	var b bytes.Buffer
	screen{Version: "1.0.0", Host: "fw-test", Banner: "Authorised use only.\n", Core: coreRunning}.write(&b)
	want := "\nFlintwall 1.0.0  ·  fw-test\nCore: running\nAuthorised use only.\n\nfw-test login: "
	if b.String() != want {
		t.Errorf("%q\nwant %q", b.String(), want)
	}
	b.Reset()
	screen{Version: "1.0.0", Host: "fw-test", Core: coreNotRunning, Colour: true}.write(&b)
	if !strings.Contains(b.String(), "Core: \033[1;31mnot running\033[0m\n") || strings.Contains(b.String(), "Authorised") {
		t.Errorf("%q", b.String())
	}
	b.Reset()
	screen{Version: "1.0.0", Host: "fw-test", Core: coreRunning, Colour: true}.write(&b)
	if !strings.Contains(b.String(), "Core: \033[1;32mrunning\033[0m\n") {
		t.Errorf("%q", b.String())
	}
	// A name with a control character in it doesn't reach the terminal as one.
	b.Reset()
	screen{Version: "1.0.0\033[2J", Host: "fw\ntest", Core: coreStarting}.write(&b)
	if strings.Contains(b.String(), "\033") || !strings.HasSuffix(b.String(), "fw test login: ") {
		t.Errorf("%q", b.String())
	}
}

// The core's state from a process list and its socket: no process is not running, a process with no
// socket answering is starting, and both is running.
func TestCoreState(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Unix socket in a temporary directory")
	}
	dir := t.TempDir()
	proc := filepath.Join(dir, "proc")
	os.MkdirAll(filepath.Join(proc, "41"), 0o755)
	os.WriteFile(filepath.Join(proc, "41", "comm"), []byte("getty\n"), 0o644)
	sock := filepath.Join(dir, "api.sock")
	if got := coreStateOf(proc, sock); got != coreNotRunning {
		t.Errorf("no core: %s", got)
	}
	os.MkdirAll(filepath.Join(proc, "42"), 0o755)
	os.WriteFile(filepath.Join(proc, "42", "comm"), []byte("flintwalld\n"), 0o644)
	if got := coreStateOf(proc, sock); got != coreStarting {
		t.Errorf("no socket: %s", got)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if got := coreStateOf(proc, sock); got != coreRunning {
		t.Errorf("both: %s", got)
	}
}

func TestImageVersion(t *testing.T) {
	f := filepath.Join(t.TempDir(), "manifest")
	if got := imageVersion(f); got != "(version unknown)" {
		t.Error(got)
	}
	os.WriteFile(f, []byte("version=1.2.3\ncommit=abc\n"), 0o644)
	if got := imageVersion(f); got != "1.2.3" {
		t.Error(got)
	}
}

// The banner is text an administrator typed and an unauthenticated viewer sees, so an
// escape sequence in it is shown, not obeyed. The control is a plain multi-line banner, which
// comes through as it was, newlines and tabs included.
func TestLoginBannerHasNoTerminalControls(t *testing.T) {
	var b bytes.Buffer
	screen{Version: "1.0.0", Host: "fw-test", Banner: "Line one\n\tindented\n", Core: coreRunning}.write(&b)
	if !strings.Contains(b.String(), "Line one\n\tindented\n") {
		t.Errorf("control: banner changed: %q", b.String())
	}
	b.Reset()
	screen{Version: "1.0.0", Host: "fw-test", Banner: "hi\033[2J\033]0;x\a\r\u202eevil\x9b", Core: coreRunning}.write(&b)
	out := b.String()
	for _, bad := range []string{"\033", "\a", "\r", "\u202e", "\x9b"} {
		if strings.Contains(out, bad) {
			t.Errorf("banner passed %q: %q", bad, out)
		}
	}
	if !strings.Contains(out, `\x1b[2J`) {
		t.Errorf("the escape isn't shown visibly: %q", out)
	}
}
