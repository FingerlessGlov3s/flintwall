package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// deps lists a command's packages as Linux builds it.
func deps(t *testing.T, pkg string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}} {{.Dir}}", pkg)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Skip("go list isn't available:", err)
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

// TestManagerHasNoFirewallCode: nothing flintwall-ctr is built from can write the firewall. No
// nftables or iptables package, none of Flintwall's firewall code, and no source that runs nft or
// iptables (settings/containers.md, "How the runtime is kept from touching nftables").
func TestManagerHasNoFirewallCode(t *testing.T) {
	// The schema packages declare settings and write nothing, so the container schema's use of the
	// firewall's declarations in its validation is no way in. The compiler and every reconciler are.
	banned := regexp.MustCompile(`nftables|iptables|/compile/nft|/recon/|ti-mo/netfilter|go-nflog`)
	execs := regexp.MustCompile(`exec\.Command(Context)?\([^)]*"(nft|iptables|ip6tables|iptables-restore|nft-restore)"`)
	for _, l := range deps(t, "flintwall.org/flintwall/cmd/flintwall-ctr") {
		path, dir, _ := strings.Cut(l, " ")
		if banned.MatchString(path) {
			t.Errorf("flintwall-ctr is built from %s", path)
		}
		if !strings.HasPrefix(path, "flintwall.org/") {
			continue
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			if execs.Match(b) {
				t.Errorf("%s runs a firewall command", f)
			}
		}
	}
}

// TestBaseHasNoContainerRuntime: the core carries the schema, the spec and the component verifier,
// and nothing that unpacks an image or runs a container, so the base image doesn't grow (A-680).
func TestBaseHasNoContainerRuntime(t *testing.T) {
	banned := regexp.MustCompile(`internal/container/(oci|layer|image|sign|registry|pull|fetch|manager|host|netattach|lifecycle|logrelay)$|klauspost/compress`)
	for _, l := range deps(t, "flintwall.org/flintwall/cmd/flintwalld") {
		path, _, _ := strings.Cut(l, " ")
		if banned.MatchString(path) {
			t.Errorf("flintwalld is built from %s", path)
		}
	}
}

// TestManagerLinksNoCorePackages: flintwall-ctr runs in a 64 MiB cgroup and has no reporter, store or config
// of the core's. The reconciler framework (the package itself, which TestManagerHasNoFirewallCode's pattern
// does not name), the stores, the backup and paging code and the clock guard stay out of it. Control:
// the packages it does need are in the list, so the test reads a real one.
func TestManagerLinksNoCorePackages(t *testing.T) {
	banned := regexp.MustCompile(`flintwall\.dev/flintwall/internal/(recon|store|backup|paging|clockguard)(/|$)`)
	var seen bool
	for _, l := range deps(t, "flintwall.org/flintwall/cmd/flintwall-ctr") {
		path, _, _ := strings.Cut(l, " ")
		if banned.MatchString(path) {
			t.Errorf("flintwall-ctr is built from %s", path)
		}
		if strings.HasSuffix(path, "/internal/container/pull") {
			seen = true
		}
	}
	if !seen {
		t.Error("control: the pull package is not in flintwall-ctr's packages, so this read none")
	}
}
