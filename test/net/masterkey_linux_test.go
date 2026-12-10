package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// tpmSim is ibmswtpm2's tpm_server in a box's namespace, on loopback, as a virtual TPM. The lab VM
// has no vTPM and its kernel no tpm_vtpm_proxy, so the master key is sealed to this over the
// reference implementation's TCP protocol, through the test build's --tpm-simulator. tpm2-tools,
// through its own mssim TCTI, powers it on and starts it as firmware would, and changes PCR 7.
type tpmSim struct {
	t    *testing.T
	ns   *NS
	dir  string
	port int
	cmd  *exec.Cmd
}

func newTPMSim(t *testing.T, ns *NS, port int) *tpmSim {
	t.Helper()
	if _, err := exec.LookPath("tpm_server"); err != nil {
		prereq(t, "tpm_server isn't installed: apk add ibmswtpm2 tpm2-tools tpm2-tss-tcti-mssim")
	}
	s := &tpmSim{t: t, ns: ns, dir: t.TempDir(), port: port}
	s.start()
	t.Cleanup(s.stop)
	return s
}

func (s *tpmSim) start() {
	s.t.Helper()
	s.cmd = exec.Command("ip", "netns", "exec", s.ns.Name, "tpm_server", "-port", fmt.Sprint(s.port))
	s.cmd.Dir = s.dir // its NVChip, which is the TPM's seeds: removing it is new hardware
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := s.cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	eventually(s.t, 10*time.Second, "tpm_server listening", func() bool {
		_, err := s.tool("tpm2_startup", "-c")
		return err == nil
	})
}

func (s *tpmSim) stop() {
	if s.cmd != nil {
		syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
		s.cmd.Wait()
		s.cmd = nil
	}
}

// newHardware is a different TPM: its seeds are gone, so its storage root key is another.
func (s *tpmSim) newHardware() {
	s.t.Helper()
	s.stop()
	if err := os.Remove(filepath.Join(s.dir, "NVChip")); err != nil {
		s.t.Fatal(err)
	}
	s.start()
}

func (s *tpmSim) tool(name string, args ...string) (string, error) {
	cmd := exec.Command("ip", append([]string{"netns", "exec", s.ns.Name, name}, args...)...)
	cmd.Env = append(os.Environ(), fmt.Sprintf("TPM2TOOLS_TCTI=mssim:host=127.0.0.1,port=%d", s.port))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// changeBootState extends PCR 7, as a changed Secure Boot state does, and reads it back.
func (s *tpmSim) changeBootState() string {
	s.t.Helper()
	before, _ := s.tool("tpm2_pcrread", "sha256:7")
	if out, err := s.tool("tpm2_pcrextend", "7:sha256="+strings.Repeat("ab", 32)); err != nil {
		s.t.Fatalf("tpm2_pcrextend: %v %s", err, out)
	}
	after, _ := s.tool("tpm2_pcrread", "sha256:7")
	if before == after {
		s.t.Fatalf("PCR 7 didn't change: %s", after)
	}
	return after
}

const mkPath = "/system/master-key"

func (b *Box) masterKey() obj { return b.Status(mkPath, "") }

func (b *Box) hasAlarm(kind string) bool { return slices.Contains(b.alarms(), kind) }

// TestMasterKeyTPM is T-SECRET-3's TPM half (D-14, A-500): the key sealed to a virtual TPM, with
// no policy surviving a changed boot state, pcr7 locking on one, recover with the recovery key,
// and new hardware. IPv4 and IPv6 don't come into it: nothing here is on the network.
func TestMasterKeyTPM(t *testing.T) {
	b := newBox(t, "mk")
	sim := newTPMSim(t, b.NS, 23210)
	b.Args = append(b.Args, "--tpm-simulator", "127.0.0.1:23210")
	b.Start()
	keys := filepath.Join(b.dir, "keys")

	st := b.masterKey()
	if st["mode"] != "tpm" || st["state"] != "unlocked" || st["tpm-policy-actual"] != "none" || st["recovery-key"] != false {
		t.Fatalf("a new box with a TPM: %v", st)
	}
	if _, err := os.Stat(filepath.Join(keys, "master.key")); err == nil {
		t.Error("a box with a TPM wrote a key file")
	}
	if !b.hasAlarm("master-key-no-recovery-key") {
		b.Action("/rest/system/drift/action/repair", obj{})
	}
	if !b.hasAlarm("master-key-no-recovery-key") {
		t.Errorf("no alarm for a sealed key with no recovery key: %v", b.alarms())
	}

	// A secret in the store, to check every unlock against.
	const planted = "Planted-pw-4417"
	x := b.Begin()
	x.Add("/system/user", obj{"name": "keeper", "group": "full", "allowed-address": []string{"192.0.2.0/24", "2001:db8::/32"}, "password": planted})
	x.Commit()
	if b.onDisk(planted) {
		t.Fatal("the password is on disk as it was typed")
	}
	exportOK := func() bool {
		code, _ := b.do("POST", "/rest/export", "", obj{"format": "json", "passphrase": "a long passphrase for the test"})
		return code == 200
	}
	if !exportOK() {
		t.Fatal("control: an export with secrets works while unlocked")
	}

	rk := b.Action("/rest"+mkPath+"/action/new-recovery-key", obj{})
	recovery, _ := rk["recovery-key"].(string)
	if len(recovery) != 39 {
		t.Fatalf("new-recovery-key gave %v", rk)
	}
	if b.onDisk(recovery) || strings.Contains(b.Log(), recovery) {
		t.Error("the recovery key is on disk or in the log")
	}
	audit := b.Get("/rest/audit")
	if strings.Contains(fmt.Sprint(audit), recovery) {
		t.Error("the recovery key is in the audit log")
	}
	if st := b.masterKey(); st["recovery-key"] != true {
		t.Errorf("status after new-recovery-key: %v", st)
	}
	b.Action("/rest/system/drift/action/repair", obj{})
	if b.hasAlarm("master-key-no-recovery-key") {
		t.Error("the no-recovery-key alarm stayed")
	}

	restart := func() {
		t.Helper()
		b.Stop()
		b.Start()
	}

	// Policy none: a changed boot state still unseals.
	sim.changeBootState()
	restart()
	if st := b.masterKey(); st["state"] != "unlocked" || !exportOK() {
		t.Fatalf("policy none after PCR 7 changed: %v", st)
	}

	// pcr7: a reseal, read back from the sealed file; then a changed boot state locks it.
	x = b.Begin()
	x.Set(mkPath, "", obj{"tpm-policy": "pcr7"})
	if rep := x.Commit(); !rep.Touches("master-key") {
		t.Errorf("the policy change made no op: %s", rep)
	}
	sealed, _ := os.ReadFile(filepath.Join(keys, "master.tpm"))
	if !strings.Contains(string(sealed), `"pcr7"`) || b.masterKey()["tpm-policy-actual"] != "pcr7" {
		t.Fatalf("not resealed to pcr7: %s", sealed)
	}
	restart()
	if st := b.masterKey(); st["state"] != "unlocked" {
		t.Fatalf("control: pcr7 with PCR 7 unchanged: %v", st)
	}
	sim.changeBootState()
	restart()
	st = b.masterKey()
	if st["state"] != "locked" || !strings.Contains(fmt.Sprint(st["locked-reason"]), "recover") {
		t.Fatalf("pcr7 after PCR 7 changed: %v", st)
	}
	b.Action("/rest/system/drift/action/repair", obj{}) // subsystems' alerts come with a pass
	if !b.hasAlarm("master-key-locked") || !b.hasAlarm("secrets") {
		t.Errorf("alarms while locked: %v", b.alarms())
	}
	if exportOK() {
		t.Error("an export with secrets worked with the key locked")
	}

	// A wrong recovery key is refused, and changes nothing.
	code, data := b.do("POST", "/rest"+mkPath+"/action/recover", "", obj{"recovery-key": "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"})
	if code == 200 || strings.Contains(string(data), "AAAA-AAAA") || b.masterKey()["state"] != "locked" {
		t.Fatalf("a wrong recovery key: %d %s", code, data)
	}
	b.Action("/rest"+mkPath+"/action/recover", obj{"recovery-key": strings.ToLower(recovery)})
	if st := b.masterKey(); st["state"] != "unlocked" || st["tpm-policy-actual"] != "pcr7" || !exportOK() {
		t.Fatalf("after recover: %v", st)
	}
	eventually(t, 10*time.Second, "the alarms to clear", func() bool {
		b.Action("/rest/system/drift/action/repair", obj{})
		return !b.hasAlarm("master-key-locked") && !b.hasAlarm("secrets")
	})
	restart()
	if st := b.masterKey(); st["state"] != "unlocked" {
		t.Fatalf("the start after recover, sealed to PCR 7 as it is now: %v", st)
	}

	// New hardware: another TPM, whose storage root key never sealed this.
	b.Stop()
	sim.newHardware()
	b.Start()
	if st := b.masterKey(); st["state"] != "locked" {
		t.Fatalf("on another TPM: %v", st)
	}
	b.Action("/rest"+mkPath+"/action/recover", obj{"recovery-key": recovery})
	restart()
	if st := b.masterKey(); st["state"] != "unlocked" || !exportOK() {
		t.Fatalf("the new TPM after recover: %v", st)
	}
	if strings.Contains(b.Log(), recovery) || strings.Contains(b.Log(), planted) {
		t.Error("the daemon's log holds the recovery key or the password")
	}
}

// TestMasterKeyFile is T-SECRET-3's key-file half: a box with no TPM keeps a root-only key file,
// which has no recovery key.
func TestMasterKeyFile(t *testing.T) {
	b := newBox(t, "mkf")
	b.Args = append(b.Args, "--tpm", "none")
	b.Start()
	st := b.masterKey()
	if st["mode"] != "file" || st["state"] != "unlocked" || st["tpm-present"] != false {
		t.Fatalf("a box with no TPM: %v", st)
	}
	fi, err := os.Stat(filepath.Join(b.dir, "keys", "master.key"))
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != 32 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if code, data := b.do("POST", "/rest"+mkPath+"/action/new-recovery-key", "", obj{}); code == 200 {
		t.Errorf("a key file box made a recovery key: %s", data)
	}
	b.Action("/rest/system/drift/action/repair", obj{})
	if b.hasAlarm("master-key-no-recovery-key") {
		t.Error("a key file box has the no-recovery-key alarm")
	}
}
