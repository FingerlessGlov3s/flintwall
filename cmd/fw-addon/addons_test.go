package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The repository's own addons pack as addons/pack.sh packs them: each built static for the box,
// beside its manifest, signed with a project key and verified as flintwall's. A package the
// checks refuse, such as a binary that isn't static ELF for x86_64, would fail here first.
func TestRepoAddonsPack(t *testing.T) {
	if testing.Short() {
		t.Skip("builds three binaries")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "project")
	var w bytes.Buffer
	if err := run([]string{"keygen", "-o", key}, &w); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ddns", "port-mapping", "vpn-manager"} {
		t.Run(name, func(t *testing.T) {
			src := filepath.Join(dir, name)
			bin := filepath.Join(src, "bin", "x86_64")
			if err := os.MkdirAll(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			m, err := os.ReadFile(filepath.Join("..", "..", "addons", name, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(src, "manifest.json"), m, 0o644)
			build := exec.Command("go", "build", "-trimpath", "-ldflags=-buildid=", "-o", filepath.Join(bin, name), "../../addons/"+name)
			build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
			if out, err := build.CombinedOutput(); err != nil {
				t.Fatalf("build: %v\n%s", err, out)
			}
			out := filepath.Join(dir, name+".fwa")
			w.Reset()
			if err := run([]string{"pack", "-key", key + ".key", "-o", out, src}, &w); err != nil {
				t.Fatal(err)
			}
			if err := run([]string{"verify", "-pub", key + ".pub", out}, &w); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(w.String(), "good: flintwall/"+name) {
				t.Fatalf("verify said %q", w.String())
			}
		})
	}
}
