//go:build linux

package nettest

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"encoding/base64"
	"encoding/json"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/component"
	"golang.org/x/crypto/blake2b"
)

// The container lab (M13). It runs the real core with the real component on the VM's own ZFS pool
// zroot, cgroup2 and crun, with the peers in namespaces and a registry in the WAN peer's. The lab
// pieces are prepared on the VM, as test/lab/setup-container-box.sh and setup-container-registry.sh
// make them: FW_CT_REG is the registry's directory (data, CA, server certificate, signing keys,
// digests.txt), FW_CT_CRUN a static crun, taken from a built component.
//
// Everything here reads the kernel with iproute2, nft, zfs and /proc, never with the product's own
// code, so a check reads the value it claims to check.

const (
	ctPool      = "zroot/data/container"
	ctRunDir    = "/run/flintwall/ctr"
	ctKeyDir    = "/usr/share/flintwall/keys/component"
	ctWAN4      = "198.51.100.10"
	ctWAN6      = "2001:db8:100::10"
	ctWANGW4    = "198.51.100.1"
	ctWANGW6    = "2001:db8:100::1"
	ctLAN4      = "203.0.113.10"
	ctLAN6      = "2001:db8:2::10"
	ctLANGW4    = "203.0.113.1"
	ctLANGW6    = "2001:db8:2::1"
	ctApps4     = "192.0.2.0/24"
	ctApps6     = "2001:db8:1::/64"
	ctAppsGW4   = "192.0.2.1"
	ctAppsGW6   = "2001:db8:1::1"
	ctApps2GW4  = "198.18.0.1" // a second container network, in the benchmarking range
	ctApps2GW6  = "2001:db8:3::1"
	ctReference = "apps/tool-v2:v1" // good: its /bin/sleep is busybox; apps/tool:v1 was later pushed with a failing one
	// The registry's names. Each has one address family only, so a pull by it shows that family works;
	// the third has both.
	ctReg4 = "reg4.example.net"
	ctReg6 = "reg6.example.net"
	ctReg  = "registry.example.net"
	// The token servers of the auth-hosts test (CT-AUTHHOSTS-1): one name for each family, on the WAN peer.
	ctAuth4 = "auth4.example.net"
	ctAuth6 = "auth6.example.net"
)

// ctCA makes a certificate authority and a server certificate for the registry's names, so the test
// owns the trust it hands the core. The files go in dir; the CA's certificate is returned as PEM.
func ctCA(t testing.TB, dir string) string {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Net test registry CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: ctReg},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{ctReg, ctReg4, ctReg6, ctAuth4, ctAuth6}, IPAddresses: []net.IP{net.ParseIP(ctWAN4), net.ParseIP(ctWAN6)}}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTpl, ca, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(srvKey)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	for f, b := range map[string][]byte{"ca.pem": caPEM, "srv.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		"srv.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return string(caPEM)
}

// ctKey is a throwaway minisign key pair, made for one test.
type ctKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	id   [8]byte
}

func newCTKey(t testing.TB) ctKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := ctKey{pub: pub, priv: priv}
	if _, err := rand.Read(k.id[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

// publicFile is the key as minisign writes a .pub file.
func (k ctKey) publicFile() string {
	raw := append(append([]byte("Ed"), k.id[:]...), k.pub...)
	return "untrusted comment: minisign public key (net test)\n" + base64.StdEncoding.EncodeToString(raw) + "\n"
}

// sign signs as minisign does: the prehashed form, and a trusted comment covered by a second signature.
func (k ctKey) sign(data []byte, trusted string) []byte {
	h := blake2b.Sum512(data)
	sig := ed25519.Sign(k.priv, h[:])
	line := base64.StdEncoding.EncodeToString(append(append([]byte("ED"), k.id[:]...), sig...))
	global := ed25519.Sign(k.priv, append(append([]byte{}, sig...), []byte(trusted)...))
	return []byte("untrusted comment: net test\n" + line + "\ntrusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
}

// ctBundleParts are the three files a component carries.
type ctBundleParts struct{ crun, ctr, seccomp []byte }

// ctParts reads crun from FW_CT_CRUN and the manager from FLINTWALL_BIN, which the runner builds from
// this tree, and asks the manager for the profile it writes.
func ctParts(t testing.TB) ctBundleParts {
	t.Helper()
	crunPath := os.Getenv("FW_CT_CRUN")
	if crunPath == "" {
		crunPath = "/root/ctlab/crun"
	}
	crun, err := os.ReadFile(crunPath)
	if err != nil {
		prereq(t, "no static crun at %s (FW_CT_CRUN; test/lab/setup-container-registry.sh says how to take one from a built component): %v", crunPath, err)
	}
	ctrPath := filepath.Join(os.Getenv("FLINTWALL_BIN"), "flintwall-ctr")
	ctr, err := os.ReadFile(ctrPath)
	if err != nil {
		prereq(t, "no flintwall-ctr in FLINTWALL_BIN (test/lab/run-net-tests.sh builds it): %v", err)
	}
	seccomp, err := exec.Command(ctrPath, "seccomp").Output()
	if err != nil {
		t.Fatalf("flintwall-ctr seccomp: %v", err)
	}
	return ctBundleParts{crun: crun, ctr: ctr, seccomp: seccomp}
}

// ctBundle packs a component: the signed index first, then its signature, then the files.
func ctBundle(t testing.TB, k ctKey, version string, p ctBundleParts) []byte {
	return ctBundleWith(t, k, version, p, nil)
}

// ctBundleWith packs a component whose members are swapped for other bytes after the index is made,
// so the index still names what they were.
func ctBundleWith(t testing.TB, k ctKey, version string, p ctBundleParts, swap map[string][]byte) []byte {
	t.Helper()
	ix := component.Index{Name: component.Name, Version: version, Arch: component.Arch, MinCore: "0.0.0", MaxCore: "9.9.99"}
	files := []struct {
		path string
		mode int64
		data []byte
	}{{"bin/crun", 0o755, p.crun}, {"bin/flintwall-ctr", 0o755, p.ctr}, {"share/seccomp.json", 0o644, p.seccomp}}
	for _, f := range files {
		h := sha256.Sum256(f.data)
		ix.Entries = append(ix.Entries, component.Entry{Path: f.path, Size: int64(len(f.data)), Mode: f.mode, Hash: hex.EncodeToString(h[:])})
	}
	idx := ix.Encode()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	add := func(name string, mode int64, data []byte) {
		if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(data)), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	add("INDEX", 0o644, idx)
	add("INDEX.minisig", 0o644, k.sign(idx, "name containers version "+version))
	for _, f := range files {
		if d, ok := swap[f.path]; ok {
			f.data = d
		}
		add(f.path, f.mode, f.data)
	}
	w.Close()
	return buf.Bytes()
}

// zfsNames lists the datasets under the pool's container dataset, from zfs itself.
func zfsNames(t testing.TB) []string {
	t.Helper()
	out, err := exec.Command("zfs", "list", "-H", "-r", "-t", "all", "-o", "name", ctPool).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "does not exist") {
			return nil
		}
		t.Fatalf("zfs list: %v\n%s", err, out)
	}
	return strings.Fields(string(out))
}

// ctForceClean puts the VM back as the lab had it: the manager's processes gone, the component's
// mounts and namespaces unmounted, the container datasets destroyed. It is for a lab VM that only a
// test run uses, so it names the processes by what they are.
func ctForceClean(t testing.TB) {
	t.Helper()
	for i := 0; i < 3; i++ {
		for _, name := range []string{"flintwall-ctr", "crun"} {
			if out, _ := exec.Command("pidof", name).Output(); len(strings.Fields(string(out))) > 0 {
				exec.Command("kill", append([]string{"-9"}, strings.Fields(string(out))...)...).Run()
			}
		}
		// What runs inside a container's cgroup, which holds its datasets mounted.
		exec.Command("sh", "-c", "for f in /sys/fs/cgroup/flintwall-containers*/*/cgroup.procs; do for p in $(cat $f 2>/dev/null); do kill -9 $p; done; done").Run()
		time.Sleep(200 * time.Millisecond)
	}
	// Mounts under the runtime directory, deepest first.
	mi, _ := os.ReadFile("/proc/self/mountinfo")
	var mounts []string
	for _, l := range strings.Split(string(mi), "\n") {
		f := strings.Fields(l)
		if len(f) > 4 && (strings.HasPrefix(f[4], "/run/flintwall/ctr") || strings.HasPrefix(f[4], "/run/flintwall/ctns") || strings.HasPrefix(f[4], "/run/netns/fw-")) {
			mounts = append(mounts, f[4])
		}
	}
	for i := len(mounts) - 1; i >= 0; i-- {
		exec.Command("umount", "-l", mounts[i]).Run()
	}
	if out, _ := exec.Command("sh", "-c", "ls /run/netns 2>/dev/null | grep '^fw-' || true").Output(); len(out) > 0 {
		for _, n := range strings.Fields(string(out)) {
			exec.Command("ip", "netns", "del", n).Run()
		}
	}
	// The pair test's cores keep their own datasets and directories (container_ha_linux_test.go).
	for _, ds := range []string{ctPool, "zroot/data/ct-a", "zroot/data/ct-b"} {
		if exec.Command("zfs", "list", "-H", ds).Run() != nil {
			continue
		}
		for i := 0; i < 20; i++ {
			if out, err := exec.Command("zfs", "destroy", "-r", "-f", ds).CombinedOutput(); err == nil {
				break
			} else if i == 19 {
				t.Logf("zfs destroy %s: %v\n%s", ds, err, out)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	for _, d := range []string{ctRunDir, "/run/flintwall/ctr-component", ctRunDir + "-a", ctRunDir + "-b", ctRunDir + "-a-component", ctRunDir + "-b-component", "/run/flintwall/ctns-a", "/run/flintwall/ctns-b"} {
		os.RemoveAll(d)
	}
	for _, g := range []string{"flintwall-containers-a", "flintwall-containers-b"} {
		exec.Command("rmdir", "/sys/fs/cgroup/"+g+"/manager").Run()
		exec.Command("rmdir", "/sys/fs/cgroup/"+g).Run()
	}
	exec.Command("rmdir", "/sys/fs/cgroup/flintwall-containers/manager").Run()
	exec.Command("rmdir", "/sys/fs/cgroup/flintwall-containers").Run()
	exec.Command("sysctl", "-qw", "user.max_user_namespaces=0").Run()
}

// ctLab is a running core with the component's lab around it.
type ctLab struct {
	t        *testing.T
	b        *Box
	wan, lan *NS
	regDir   string            // the copy of the registry's directory this test serves
	digests  map[string]string // "apps/tool:v1" to its digest, as the registry gives it
	tags     []string
	trusted  string            // cosign.pub, PEM
	other    string            // the other key's, which no row trusts
	caPEM    string
	key      ctKey
	upload   string
	regSrc   string
	parts    ctBundleParts
	// maxUnpacked, when set, is the registry rows' max-unpacked-size.
	maxUnpacked string
}

var digestLine = regexp.MustCompile(`^(\S+)\s+(sha256:[0-9a-f]{64})$`)

// newCTLab starts a firewall box with the peers cabled and the registry served from the WAN peer.
// It does not install the component: T-CT-1 does that itself.
func newCTLab(t *testing.T) *ctLab {
	t.Helper()
	bin := requireLab(t)
	_ = bin
	regSrc := os.Getenv("FW_CT_REG")
	if regSrc == "" {
		regSrc = "/root/reg"
	}
	if out, err := exec.Command("zpool", "list", "-H", "-o", "name", "zroot").Output(); err != nil || strings.TrimSpace(string(out)) != "zroot" {
		// A pool lost with a reboot comes back from its file.
		exec.Command("zpool", "import", "-d", "/var/lib", "zroot").Run()
		if out, err := exec.Command("zpool", "list", "-H", "-o", "name", "zroot").Output(); err != nil || strings.TrimSpace(string(out)) != "zroot" {
			prereq(t, "no ZFS pool zroot (test/lab/setup-container-box.sh makes one): %v", err)
		}
	}
	for _, tool := range []string{"docker-registry", "crun", "nft", "zfs"} {
		if tool == "crun" {
			continue // the component brings its own
		}
		if _, err := exec.LookPath(tool); err != nil {
			prereq(t, "no %s on this VM", tool)
		}
	}
	for _, f := range []string{"data", "cosign.pub", "other.pub", "digests.txt"} {
		if _, err := os.Stat(filepath.Join(regSrc, f)); err != nil {
			prereq(t, "the registry's directory %s lacks %s (test/lab/setup-container-registry.sh makes it)", regSrc, f)
		}
	}
	parts := ctParts(t)
	ctForceClean(t)
	// After a VM boot /run/flintwall does not exist, and a directory made here is root-only: the manager's unprivileged
	// fetch child then can't reach its binary ("permission denied"). The image gives it 0755.
	if err := os.MkdirAll("/run/flintwall", 0o755); err == nil {
		os.Chmod("/run/flintwall", 0o755)
	}

	l := &ctLab{t: t, regSrc: regSrc, parts: parts, key: newCTKey(t), digests: map[string]string{}}
	b := newFWBox(t, "ct")
	b.Pre = "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup"
	l.b = b
	// The registry is served from a copy, so a test that damages a blob damages its own.
	l.regDir = filepath.Join(b.dir, "reg")
	run(t, "cp", "-a", regSrc, l.regDir)
	run(t, "rm", "-rf", filepath.Join(l.regDir, "img"))
	rd := func(n string) string {
		d, err := os.ReadFile(filepath.Join(l.regDir, n))
		if err != nil {
			t.Fatal(err)
		}
		return string(d)
	}
	l.trusted, l.other = rd("cosign.pub"), rd("other.pub")
	l.caPEM = ctCA(t, l.regDir)
	// The tags the lab registry holds (digests.txt names them; its digests are from when it was made,
	// and a tag pushed again since moved), with the digests the registry itself gives now.
	l.tags = nil
	for _, ln := range strings.Split(rd("digests.txt"), "\n") {
		if f := strings.Fields(ln); len(f) == 2 {
			l.tags = append(l.tags, f[0])
		}
	}

	l.wan = newNS(t, "wan")
	l.lan = newNS(t, "lan")
	// The registry's names, for the box only: ip netns exec puts a namespace's own /etc files over
	// the host's. Two names with one family each, and one with both.
	hostsDir := "/etc/netns/" + b.NS.Name
	if err := os.MkdirAll(hostsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(hostsDir) })
	hosts := fmt.Sprintf("127.0.0.1 localhost\n::1 localhost\n%s %s\n%s %s\n%s %s\n%s %s\n%s %s\n%s %s\n", ctWAN4, ctReg4, ctWAN6, ctReg6, ctWAN4, ctReg, ctWAN6, ctReg, ctWAN4, ctAuth4, ctWAN6, ctAuth6)
	if err := os.WriteFile(filepath.Join(hostsDir, "hosts"), []byte(hosts), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, h := range []struct {
		ns          *NS
		dev         string
		a4, a6      string
		gw4, gw6    string
		len4, len6  string
		boxDev      string
		route4, via string
	}{
		{l.wan, "e0", ctWAN4, ctWAN6, ctWANGW4, ctWANGW6, "24", "64", "wan0", "", ""},
		{l.lan, "e0", ctLAN4, ctLAN6, ctLANGW4, ctLANGW6, "25", "64", "lan0", "", ""},
	} {
		veth(t, b.NS, h.boxDev, h.ns, h.dev)
		h.ns.IP("addr", "add", h.a4+"/"+h.len4, "dev", h.dev)
		h.ns.IP("-6", "addr", "add", h.a6+"/"+h.len6, "dev", h.dev, "nodad")
		h.ns.IP("route", "add", "default", "via", h.gw4)
		h.ns.IP("-6", "route", "add", "default", "via", h.gw6)
	}
	// Container addresses are routed, not translated: the peers reach them through the box.
	for _, ns := range []*NS{l.wan, l.lan} {
		gw4, gw6 := ctWANGW4, ctWANGW6
		if ns == l.lan {
			gw4, gw6 = ctLANGW4, ctLANGW6
		}
		ns.IP("route", "add", ctApps4, "via", gw4)
		ns.IP("-6", "route", "add", ctApps6, "via", gw6)
		ns.IP("route", "add", "198.18.0.0/24", "via", gw4)
		ns.IP("-6", "route", "add", "2001:db8:3::/64", "via", gw6)
	}
	// The registry, from the WAN peer, over TLS on both families.
	cfg := fmt.Sprintf("version: 0.1\nstorage:\n  filesystem:\n    rootdirectory: %s\n  delete:\n    enabled: true\nhttp:\n  addr: :443\n  tls:\n    certificate: %s\n    key: %s\n",
		filepath.Join(l.regDir, "data"), filepath.Join(l.regDir, "srv.pem"), filepath.Join(l.regDir, "srv.key"))
	cfgPath := filepath.Join(l.regDir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := exec.Command("ip", "netns", "exec", l.wan.Name, "docker-registry", "serve", cfgPath)
	var regLog lockedBuffer
	reg.Stdout, reg.Stderr = &regLog, &regLog
	if err := reg.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reg.Process.Kill(); reg.Wait() })
	eventually(t, 15*time.Second, "the registry answers on both families", func() bool {
		for _, a := range []string{ctWAN4, "[" + ctWAN6 + "]"} {
			if _, err := l.wan.Try("curl", "-sS", "--max-time", "2", "--cacert", filepath.Join(l.regDir, "ca.pem"), "--resolve", ctReg+":443:"+strings.Trim(a, "[]"), "https://"+ctReg+"/v2/"); err != nil {
				return false
			}
		}
		return true
	})

	for _, tag := range l.tags {
		l.digests[tag] = l.registryDigest(tag)
	}
	if l.digests[ctReference] == "" {
		t.Fatalf("the registry has no %s: %v", ctReference, l.tags)
	}

	// The trust for the component, and the upload directory.
	if err := os.MkdirAll(ctKeyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(ctKeyDir, "fwnet-"+runTag+"ct.pub")
	if err := os.WriteFile(keyFile, []byte(l.key.publicFile()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(keyFile) })
	l.upload = filepath.Join(b.dir, "root", "upload", "container")
	if err := os.MkdirAll(l.upload, 0o755); err != nil {
		t.Fatal(err)
	}

	// Teardown, run before the core stops (cleanups run last in, first out): the API's way first, then
	// whatever it left.
	t.Cleanup(func() {
		if t.Failed() && os.Getenv("FW_CT_KEEP") != "" {
			t.Logf("FW_CT_KEEP: left running for a while, box dir %s, netns %s, socket %s", b.dir, b.NS.Name, b.socket)
			n, _ := strconv.Atoi(os.Getenv("FW_CT_KEEP"))
			time.Sleep(time.Duration(n) * time.Second)
		}
		if b.cmd != nil {
			if t.Failed() {
				t.Logf("container manager and core log tail:\n%s", ctTail(b.Log(), 3000))
			}
			x := b.Begin()
			x.Set("/container/settings", "", obj{"disabled": true})
			x.commitAcked()
			for i := 0; i < 30 && pidAlive("flintwall-ctr"); i++ {
				time.Sleep(500 * time.Millisecond)
			}
		}
		b.Stop()
		ctForceClean(t)
	})
	b.Start()
	return l
}

func ctTail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func pidAlive(name string) bool {
	out, _ := exec.Command("pidof", name).Output()
	return len(strings.Fields(string(out))) > 0
}

// writeBundle writes a signed component into the upload directory under this name.
func (l *ctLab) writeBundle(name, version string, k ctKey) {
	l.t.Helper()
	data := ctBundle(l.t, k, version, l.parts)
	if err := os.WriteFile(filepath.Join(l.upload, name), data, 0o644); err != nil {
		l.t.Fatal(err)
	}
}

// install uploads the lab's own component and installs it.
func (l *ctLab) install(version string) {
	l.t.Helper()
	name := "containers-" + version + ".fwc"
	l.writeBundle(name, version, l.key)
	if code, out := l.b.runAction("/rest/container/settings/action/install", obj{"file": name}); code != 200 {
		l.t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
}

// baseConfig is the firewall and the peers' side of it: zones, the policy that lets the box out to the
// registry, and the bridge the containers attach to, in its own zone with no policy to anywhere.
func (l *ctLab) baseConfig(x *Tx) {
	x.Set("/ip/settings", "", obj{"forward": true})
	x.Set("/ipv6/settings", "", obj{"forward": true})
	x.Add("/interface/bridge", obj{"name": "ctnet-apps"})
	x.Add("/ip/address", obj{"address": ctAppsGW4 + "/24", "interface": "ctnet-apps"})
	x.Add("/ipv6/address", obj{"address": ctAppsGW6 + "/64", "interface": "ctnet-apps", "no-dad": true})
	x.Add("/ip/address", obj{"address": ctWANGW4 + "/24", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": ctWANGW6 + "/64", "interface": "wan0", "no-dad": true})
	x.Add("/ip/address", obj{"address": ctLANGW4 + "/25", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": ctLANGW6 + "/64", "interface": "lan0", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "APPS", "interfaces": []string{"ctnet-apps"}})
	x.Add("/firewall/policy", obj{"from": "self", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "self", "default-action": "drop"})
	x.Add("/firewall/rule", obj{"name": "ping-box", "from": "WAN", "to": "self", "protocol": []string{"icmp", "ipv6-icmp"}})
	x.Add("/system/certificate", obj{"name": "lab-ca", "source": "imported", "certificate": l.caPEM, "trusted": true})
	for _, h := range []struct{ name, host string }{{"lab4", ctReg4}, {"lab6", ctReg6}, {"lab", ctReg}} {
		row := obj{"name": h.name, "host": h.host, "trusted-key": []string{strings.TrimSpace(l.trusted)}, "ca-certificate": "lab-ca"}
		if l.maxUnpacked != "" {
			row["max-unpacked-size"] = l.maxUnpacked
		}
		x.Add("/container/registry", row)
	}
	x.Add("/container/network", obj{"name": "apps", "interface": "ctnet-apps"})
}

// ref names an image in the lab registry on one family.
func (l *ctLab) ref(f family, repoTag string) string {
	return f.pick(ctReg4, ctReg6) + "/" + repoTag
}

// pinned is the reference with its digest, as a container row wants it.
func (l *ctLab) pinned(f family, repoTag string) string {
	d := l.digests[repoTag]
	if d == "" {
		l.t.Fatalf("no digest for %s", repoTag)
	}
	return l.ref(f, repoTag) + "@" + d
}

// pull runs an image pull into a candidate and returns the action's answer.
func (l *ctLab) pull(x *Tx, ref string) (int, obj) {
	l.t.Helper()
	code, data := l.b.do("POST", "/rest/container/image/action/pull", x.id, obj{"reference": ref, "candidate": x.id})
	out := obj{"raw": string(data)}
	if err := jsonInto(data, &out); err != nil {
		out = obj{"raw": string(data)}
	}
	return code, out
}

// status reads one container's live status.
func (l *ctLab) cstatus(id string) obj { return l.b.Status("/container", id) }

// ctState waits for a state and returns the status.
func (l *ctLab) waitState(id, want string, d time.Duration) obj {
	l.t.Helper()
	var st obj
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		st = l.cstatus(id)
		if fmt.Sprint(st["state"]) == want {
			l.t.Logf("container %s is %s", id, want)
			return st
		}
		time.Sleep(100 * time.Millisecond)
	}
	l.dump()
	l.t.Fatalf("container %s is not %s within %s: %v", id, want, d, st)
	return nil
}

// crunID is the name crun knows a container by.
func crunID(id string) string { return "fw-" + id }

// exec runs a command inside a container with crun, the way the doc's steps do. The lab's crun is
// the one in the component the core mounted.
func (l *ctLab) exec(id string, argv ...string) (string, error) {
	l.t.Helper()
	crun := l.crunPath()
	args := append([]string{"--root", ctRunDir + "/crun", "exec", crunID(id)}, argv...)
	return try(crun, args...)
}

// ctRunDirCrun is the lab's own copy of crun. The component is mounted in the core's mount namespace,
// which ip netns exec made private, so the test cannot see it; the same crun, from the same file the
// component was packed from, drives the containers' runtime directory, which is on the shared /run.
func (l *ctLab) crunPath() string {
	p := filepath.Join(l.b.dir, "crun")
	if _, err := os.Stat(p); err != nil {
		if err := os.WriteFile(p, l.parts.crun, 0o755); err != nil {
			l.t.Fatal(err)
		}
	}
	return p
}

// enableConfig commits the component enabled with these container rows, after the base config. It
// returns the container ids by name.
func (l *ctLab) enable(rows map[string]obj, extra func(x *Tx)) map[string]string {
	l.t.Helper()
	x := l.b.Begin()
	l.baseConfig(x)
	if extra != nil {
		extra(x)
	}
	for _, d := range []string{ctReference} {
		x.Add("/container/image", obj{"digest": l.digests[d], "reference": l.ref(ipv4, d)})
	}
	ids := map[string]string{}
	for name, r := range rows {
		r["name"] = name
		ids[name] = x.Add("/container", r)
	}
	x.Set("/container/settings", "", obj{"disabled": false})
	r := x.commitAcked()
	if r.Status != "applied" && r.Status != "no-change" {
		l.t.Fatalf("commit: %s\n%s\n%s", r.Status, r.raw, l.b.Log())
	}
	return ids
}

func jsonInto(data []byte, v *obj) error { return json.Unmarshal(data, v) }

// registryDigest asks the registry for a tag's manifest digest, with curl from the WAN peer.
func (l *ctLab) registryDigest(repoTag string) string {
	l.t.Helper()
	repo, tag, _ := strings.Cut(repoTag, ":")
	out, err := l.wan.Try("curl", "-sSI", "--max-time", "5", "--cacert", filepath.Join(l.regDir, "ca.pem"), "--resolve", ctReg+":443:"+ctWAN4,
		"-H", "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json",
		"https://"+ctReg+"/v2/"+repo+"/manifests/"+tag)
	if err != nil {
		l.t.Fatalf("manifest of %s: %v\n%s", repoTag, err, out)
	}
	for _, ln := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(k, "docker-content-digest") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// dump logs what the kernel and the core know when a test is about to fail, so the failure says why.
func (l *ctLab) dump() {
	l.t.Helper()
	out, _ := exec.Command("zfs", "list", "-r", "-o", "name,used,mountpoint", ctPool).CombinedOutput()
	l.t.Logf("zfs:\n%s", out)
	out, _ = exec.Command("sh", "-c", "ps -eo pid,args | grep -E 'flintwall-ctr|crun' | grep -v grep").CombinedOutput()
	l.t.Logf("processes:\n%s", out)
	for _, im := range l.b.Rows("/rest/container/image") {
		l.t.Logf("image status: %v", l.b.Status("/container/image", fmt.Sprint(im["id"])))
	}
	l.t.Logf("settings status: %v", l.b.Status("/container/settings", ""))
	for _, ln := range strings.Split(l.b.Log(), "\n") {
		if strings.Contains(ln, "container") || strings.Contains(ln, "ctr") || strings.Contains(ln, "ERROR") {
			l.t.Log(ln)
		}
	}
}

// up installs the component, enables it with these containers, pulls the lab's image and waits for
// every container to run. The first start of a container waits for the periodic pass to put its
// source check in, so this takes up to half a minute.
func (l *ctLab) up(rows map[string]obj, extra func(x *Tx)) map[string]string {
	l.t.Helper()
	l.install("0.13.9")
	ids := l.enable(rows, extra)
	l.pullImage(ipv4, ctReference)
	for name, id := range ids {
		if want, _ := rows[name]["start-on-boot"].(bool); rows[name]["start-on-boot"] != nil && !want {
			continue
		}
		l.waitState(id, "running", 90*time.Second)
	}
	return ids
}

// cgroupDir is a container's cgroup, read from the kernel's own tree.
func ctCgroup(t testing.TB, id string) string {
	t.Helper()
	m, _ := filepath.Glob("/sys/fs/cgroup/flintwall-containers/*" + id + "*")
	if len(m) == 0 {
		t.Fatalf("no cgroup for container %s under flintwall-containers: %v", id, func() []string {
			e, _ := os.ReadDir("/sys/fs/cgroup/flintwall-containers")
			var n []string
			for _, x := range e {
				n = append(n, x.Name())
			}
			return n
		}())
	}
	return m[0]
}

// cgroupFile reads one of a cgroup's files into a map of its "key value" lines, or the first field of
// a one-line file under "".
func ctCgroupStat(t testing.TB, dir, file string) map[string]int64 {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(ln)
		if len(f) == 2 {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			out[f[0]] = n
		}
	}
	return out
}
