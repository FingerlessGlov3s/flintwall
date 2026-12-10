package nettest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/backup"
)

// M7 backups off the box (A-313, A-503): the box pushes to a real OpenSSH sftp-server and to MinIO,
// each in a namespace of its own, on both address families, and what is found there is read from the
// server's own disk, not through the product's client. Both servers are reached at an address on the
// server's loopback, which a route on each box leads to, so the same address works from two boxes.

const (
	bakPass   = "test passphrase 0123456789"
	svc4      = "192.0.2.250"
	svc6      = "2001:db8:b::250"
	minioUser = "bakkey"
	minioPass = "bak-secret-0123456789"
)

// bakLab is a server namespace and one or more boxes cabled to it.
type bakLab struct {
	t   *testing.T
	srv *NS
	dir string // the server's files: sftp, hostkeys, minio

	sshd *exec.Cmd
	mini *exec.Cmd
}

func newBakLab(t *testing.T) *bakLab {
	t.Helper()
	l := &bakLab{t: t, srv: newNS(t, "srv"), dir: t.TempDir()}
	l.srv.IP("addr", "add", svc4+"/32", "dev", "lo")
	l.srv.IP("addr", "add", svc6+"/128", "dev", "lo")
	t.Cleanup(l.stopAll)
	return l
}

var cableN int

// box makes a daemon cabled to the server, with its own subnets and a route to the service addresses.
func (l *bakLab) box(role string) *Box {
	l.t.Helper()
	cableN++
	b := newBox(l.t, role)
	v4 := fmt.Sprintf("198.51.%d", 100+cableN)
	v6 := fmt.Sprintf("2001:db8:%d", 0xa0+cableN)
	veth(l.t, b.NS, "eth0", l.srv, fmt.Sprintf("eth%d", cableN))
	b.NS.IP("addr", "add", v4+".1/24", "dev", "eth0")
	b.NS.IP("addr", "add", v6+"::1/64", "dev", "eth0")
	l.srv.IP("addr", "add", v4+".2/24", "dev", fmt.Sprintf("eth%d", cableN))
	l.srv.IP("addr", "add", v6+"::2/64", "dev", fmt.Sprintf("eth%d", cableN))
	b.NS.IP("route", "add", svc4+"/32", "via", v4+".2")
	b.NS.IP("-6", "route", "add", svc6+"/128", "via", v6+"::2")
	b.Start()
	return b
}

func (l *bakLab) stopAll() {
	for _, c := range []*exec.Cmd{l.sshd, l.mini} {
		if c != nil && c.Process != nil {
			syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
			c.Wait()
		}
	}
}

func (l *bakLab) listening(port string) {
	l.t.Helper()
	eventually(l.t, 20*time.Second, "port "+port+" listening", func() bool {
		out, _ := l.srv.Try("ss", "-ltnH")
		return strings.Contains(out, ":"+port+" ")
	})
}

// startSSHD runs OpenSSH's sshd with its own sftp-server, authorising whatever authorized_keys holds.
func (l *bakLab) startSSHD() {
	l.t.Helper()
	hk := filepath.Join(l.dir, "host_ed25519")
	if _, err := os.Stat(hk); err != nil {
		run(l.t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hk)
		os.WriteFile(filepath.Join(l.dir, "authorized_keys"), nil, 0o600)
		os.MkdirAll(filepath.Join(l.dir, "sftp"), 0o755)
	}
	cfg := fmt.Sprintf("Port 22\nListenAddress 0.0.0.0\nListenAddress ::\nHostKey %s\nPidFile none\nAuthorizedKeysFile %s\n"+
		"PermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nLogLevel ERROR\n"+
		"Subsystem sftp /usr/lib/ssh/sftp-server\n", hk, filepath.Join(l.dir, "authorized_keys"))
	conf := filepath.Join(l.dir, "sshd_config")
	if err := os.WriteFile(conf, []byte(cfg), 0o600); err != nil {
		l.t.Fatal(err)
	}
	l.sshd = exec.Command("ip", "netns", "exec", l.srv.Name, "/usr/sbin/sshd", "-D", "-e", "-f", conf)
	l.sshd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := l.sshd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.listening("22")
}

func (l *bakLab) stopSSHD() {
	l.t.Helper()
	syscall.Kill(-l.sshd.Process.Pid, syscall.SIGKILL)
	l.sshd.Wait()
	l.sshd = nil
	eventually(l.t, 10*time.Second, "sshd gone", func() bool {
		out, _ := l.srv.Try("ss", "-ltnH")
		return !strings.Contains(out, ":22 ")
	})
}

func (l *bakLab) hostKey() string {
	b, err := os.ReadFile(filepath.Join(l.dir, "host_ed25519.pub"))
	if err != nil {
		l.t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func (l *bakLab) authorize(pub string) {
	l.t.Helper()
	if err := os.WriteFile(filepath.Join(l.dir, "authorized_keys"), []byte(pub+"\n"), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

func (l *bakLab) sftpDir() string { return filepath.Join(l.dir, "sftp") }

// startMinio runs MinIO with one bucket, flintwall.
func (l *bakLab) startMinio() {
	l.t.Helper()
	if _, err := exec.LookPath("minio"); err != nil {
		prereq(l.t, "minio isn't installed: apk add minio")
	}
	data := filepath.Join(l.dir, "minio")
	if err := os.MkdirAll(filepath.Join(data, "flintwall"), 0o755); err != nil {
		l.t.Fatal(err)
	}
	l.mini = exec.Command("ip", "netns", "exec", l.srv.Name, "minio", "server", "--address", ":9000", "--console-address", ":9001", "--quiet", data)
	l.mini.Env = append(os.Environ(), "MINIO_ROOT_USER="+minioUser, "MINIO_ROOT_PASSWORD="+minioPass, "MINIO_BROWSER=off")
	l.mini.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := l.mini.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.listening("9000")
}

// objects are the names under a prefix, read from MinIO's own disk: an object is a directory.
func (l *bakLab) objects(prefix string) []string {
	ents, _ := os.ReadDir(filepath.Join(l.dir, "minio", "flintwall", prefix))
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}

// own is the backup files in a list that this box made.
func own(names []string) []string {
	var out []string
	for _, n := range names {
		if p, ok := backup.ParseName(n); ok && p.Box == "flintwall" {
			out = append(out, n)
		}
	}
	return out
}

// newestOf is the backup whose name says it was made last.
func newestOf(names []string) string {
	best, bt := "", time.Time{}
	for _, n := range names {
		if p, ok := backup.ParseName(n); ok && !p.Time.Before(bt) {
			best, bt = n, p.Time
		}
	}
	return best
}

func sftpFiles(dir string) []string {
	ents, _ := os.ReadDir(dir)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}

// act runs an action and gives the status code and the reply.
func act(b *Box, path string, args obj) (int, obj) {
	b.t.Helper()
	code, data := b.do("POST", path, "", args)
	var out obj
	json.Unmarshal(data, &out)
	if out == nil {
		out = obj{"raw": string(data)}
	}
	return code, out
}

func hasAlarm(b *Box, kind string) bool { return slices.Contains(b.alarms(), kind) }

func alarmGone(t *testing.T, b *Box, kind string) {
	t.Helper()
	eventually(t, 10*time.Second, "alarm "+kind+" cleared", func() bool { return !hasAlarm(b, kind) })
}

func alarmUp(t *testing.T, b *Box, kind string) {
	t.Helper()
	eventually(t, 10*time.Second, "alarm "+kind+" raised", func() bool { return hasAlarm(b, kind) })
}

// bump makes a commit, so the next backup has a revision of its own.
func bump(b *Box, n int) {
	b.t.Helper()
	x := b.Begin()
	x.Set("/system/backup", "", obj{"local-keep": 6 + n%2})
	x.Commit()
}

func TestBackupSFTP(t *testing.T) {
	for _, fam := range []struct{ name, addr string }{{"IPv4", svc4}, {"IPv6", svc6}} {
		t.Run(fam.name, func(t *testing.T) {
			l := newBakLab(t)
			l.startSSHD()
			b := l.box("a")
			x := b.Begin()
			x.Set("/system/backup", "", obj{"passphrase": bakPass, "local-keep": 5, "include-secrets": true})
			id := x.Add("/system/backup/target", obj{"name": "offsite", "type": "sftp", "sftp-host": fam.addr, "sftp-user": "root",
				"sftp-host-key": l.hostKey(), "sftp-path": l.sftpDir(), "keep": 2})
			x.Commit()
			tpath := "/rest/system/backup/target/" + id

			// The key was made on the box, and only its public half is shown.
			row := b.Get(tpath)
			key, _ := row["sftp-key"].(obj)
			pub, _ := key["fingerprint"].(string)
			if key["is-set"] != true || !strings.HasPrefix(pub, "ssh-ed25519 ") || strings.Contains(fmt.Sprint(row), "PRIVATE") {
				t.Fatalf("sftp-key reads as %v", row["sftp-key"])
			}

			// Control: the server doesn't know the key yet, so the push fails, says so, and raises an alarm.
			if code, out := act(b, "/rest/system/backup/action/run-now", obj{}); code == 200 {
				t.Fatalf("a push the server can't authenticate passed: %v", out)
			}
			alarmUp(t, b, "backup-target-failed:offsite")
			if st := b.Status("/system/backup/target", id); st["state"] != "failed" || !strings.Contains(fmt.Sprint(st["last-error"]), "authenticate") {
				t.Errorf("status %v", st)
			}
			if got := own(sftpFiles(l.sftpDir())); len(got) != 0 {
				t.Fatalf("files at the server after a failed push: %v", got)
			}

			// Authorised, it works, the alarm clears, and the file is a backup that opens.
			l.authorize(pub)
			if code, out := act(b, "/rest/system/backup/action/run-now", obj{}); code != 200 {
				t.Fatalf("run-now: %d %v\n%s", code, out, b.Log())
			}
			alarmGone(t, b, "backup-target-failed:offsite")
			files := own(sftpFiles(l.sftpDir()))
			if len(files) != 1 {
				t.Fatalf("server has %v", sftpFiles(l.sftpDir()))
			}
			data, _ := os.ReadFile(filepath.Join(l.sftpDir(), files[0]))
			h, p, err := backup.Open(data, bakPass)
			if err != nil || !h.HasSecrets || len(p.Config) == 0 {
				t.Fatalf("the file at the server: %+v %v", h, err)
			}
			if st := b.Status("/system/backup/target", id); st["state"] != "ok" || num(st["files"]) != 1 || st["last-file"] != files[0] {
				t.Errorf("status %v", st)
			}
			// The master key is not in it, in the clear or any way a search finds, and the control finds the key's
			// own length in a file it is in.
			mk, _ := os.ReadFile(filepath.Join(b.dir, "keys", "master.key"))
			if len(mk) < 16 || bytes.Contains(data, mk) {
				t.Errorf("master key (%d bytes) in the backup", len(mk))
			}
			if !bytes.Contains(append(append([]byte{}, mk...), data...), mk) {
				t.Error("the master key search can't find a key that is there")
			}

			// Retention: strays and another box's files are left, only ours go, and keep=2 holds.
			stray := filepath.Join(l.sftpDir(), "notes.txt")
			os.WriteFile(stray, []byte("not ours"), 0o644)
			otherBox := backup.Name("othernode", 3, time.Now().Add(-48*time.Hour))
			os.WriteFile(filepath.Join(l.sftpDir(), otherBox), []byte("not ours either"), 0o644)
			for i := 0; i < 4; i++ {
				bump(b, i)
				if code, out := act(b, "/rest/system/backup/action/run-now", obj{}); code != 200 {
					t.Fatalf("run %d: %d %v", i, code, out)
				}
			}
			files = own(sftpFiles(l.sftpDir()))
			if len(files) != 2 {
				t.Fatalf("keep=2 left %v", sftpFiles(l.sftpDir()))
			}
			all := sftpFiles(l.sftpDir())
			if !slices.Contains(all, "notes.txt") || !slices.Contains(all, otherBox) {
				t.Errorf("a file that isn't ours was removed: %v", all)
			}
			newest := newestOf(files)
			if pn, _ := backup.ParseName(newest); pn.Rev != b.revisions() {
				t.Errorf("newest %s, but the box is at revision %d", newest, b.revisions())
			}
			if local := own(sftpFiles(filepath.Join(b.dir, "root", "backup"))); len(local) < 5 || len(local) > 6 {
				t.Errorf("the box's own copies: %v", local)
			}
			if st := b.Status("/system/backup/target", id); num(st["files"]) != 2 || num(st["pruned"]) < 1 {
				t.Errorf("status %v", st)
			}

			// A server that presents another host key is refused, and the push fails with an alarm.
			wrong := filepath.Join(l.dir, "wrong")
			run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", wrong)
			wb, _ := os.ReadFile(wrong + ".pub")
			x = b.Begin()
			x.Set("/system/backup/target", id, obj{"sftp-host-key": strings.TrimSpace(string(wb))})
			x.Commit()
			code, out := act(b, "/rest/system/backup/action/run-now", obj{})
			if code == 200 {
				t.Fatalf("a push to a server with the wrong host key passed: %v", out)
			}
			alarmUp(t, b, "backup-target-failed:offsite")
			if st := b.Status("/system/backup/target", id); !strings.Contains(fmt.Sprint(st["last-error"]), "host key") {
				t.Errorf("status %v", st)
			}
			x = b.Begin()
			x.Set("/system/backup/target", id, obj{"sftp-host-key": l.hostKey()})
			x.Commit()
			if code, out := act(b, "/rest/system/backup/action/run-now", obj{}); code != 200 {
				t.Fatalf("after the host key is right: %d %v", code, out)
			}
			alarmGone(t, b, "backup-target-failed:offsite")

			// The server goes away: the failure is an alarm, and it clears when the server returns.
			l.stopSSHD()
			if code, _ := act(b, "/rest/system/backup/target/"+id+"/action/test", obj{}); code == 200 {
				t.Fatal("test passed with the server down")
			}
			bump(b, 9)
			if code, _ := act(b, "/rest/system/backup/action/run-now", obj{}); code == 200 {
				t.Fatal("a push with the server down passed")
			}
			alarmUp(t, b, "backup-target-failed:offsite")
			l.startSSHD()
			if code, out := act(b, "/rest/system/backup/target/"+id+"/action/test", obj{}); code != 200 || out["ok"] != true {
				t.Fatalf("test after it returned: %d %v", code, out)
			}
			if code, _ := act(b, "/rest/system/backup/action/run-now", obj{}); code != 200 {
				t.Fatal("run-now after it returned")
			}
			alarmGone(t, b, "backup-target-failed:offsite")
			for _, n := range sftpFiles(l.sftpDir()) {
				if strings.HasPrefix(n, "flintwall-test") {
					t.Errorf("the test file %s was left at the server", n)
				}
			}

			// A backup after each commit: a new file turns up on its own.
			before := own(sftpFiles(l.sftpDir()))
			x = b.Begin()
			x.Set("/system/backup", "", obj{"on-change": true})
			x.Commit()
			eventually(t, 40*time.Second, "a backup after the commit", func() bool {
				now := own(sftpFiles(l.sftpDir()))
				return !slices.Equal(now, before)
			})
			// And with on-change off a commit makes none (the control).
			x = b.Begin()
			x.Set("/system/backup", "", obj{"on-change": false})
			x.Commit()
			time.Sleep(8 * time.Second)
			settled := own(sftpFiles(l.sftpDir()))
			bump(b, 3)
			time.Sleep(8 * time.Second)
			if now := own(sftpFiles(l.sftpDir())); !slices.Equal(now, settled) {
				t.Errorf("a commit made a backup with on-change off: %v to %v", settled, now)
			}
		})
	}
}

func TestBackupS3(t *testing.T) {
	for _, fam := range []struct{ name, ep string }{{"IPv4", "http://" + svc4 + ":9000"}, {"IPv6", "http://[" + svc6 + "]:9000"}} {
		t.Run(fam.name, func(t *testing.T) {
			l := newBakLab(t)
			l.startMinio()
			b := l.box("a")
			x := b.Begin()
			x.Set("/system/backup", "", obj{"passphrase": bakPass, "local-keep": 3})
			id := x.Add("/system/backup/target", obj{"name": "bucket", "type": "s3", "s3-endpoint": fam.ep, "s3-bucket": "flintwall",
				"s3-prefix": "box1/", "s3-access-key": minioUser, "s3-secret-key": "wrong-" + minioPass, "keep": 2})
			x.Commit()

			// A wrong secret key is refused by the server, and that is an alarm with nothing stored.
			if code, out := act(b, "/rest/system/backup/action/run-now", obj{}); code == 200 {
				t.Fatalf("a push with a wrong secret key passed: %v", out)
			}
			alarmUp(t, b, "backup-target-failed:bucket")
			if got := l.objects("box1"); len(got) != 0 {
				t.Fatalf("objects after a refused push: %v", got)
			}
			x = b.Begin()
			x.Set("/system/backup/target", id, obj{"s3-secret-key": minioPass})
			x.Commit()
			if code, out := act(b, "/rest/system/backup/target/"+id+"/action/test", obj{}); code != 200 {
				t.Fatalf("test: %d %v\n%s", code, out, b.Log())
			}
			if code, out := act(b, "/rest/system/backup/action/run-now", obj{}); code != 200 {
				t.Fatalf("run-now: %d %v\n%s", code, out, b.Log())
			}
			alarmGone(t, b, "backup-target-failed:bucket")
			objs := l.objects("box1")
			if len(objs) != 1 || !strings.HasSuffix(objs[0], backup.Suffix) {
				t.Fatalf("objects %v", objs)
			}
			// MinIO keeps a small object inside its xl.meta: the backup's bytes are there, whole.
			meta, err := os.ReadFile(filepath.Join(l.dir, "minio", "flintwall", "box1", objs[0], "xl.meta"))
			if err != nil || !bytes.Contains(meta, []byte(backup.Magic)) {
				t.Errorf("the object on MinIO's disk: %v", err)
			}
			if st := b.Status("/system/backup/target", id); st["state"] != "ok" || num(st["files"]) != 1 {
				t.Errorf("status %v", st)
			}
			// Retention at the bucket: ours are pruned to keep, a stray object under the prefix stays.
			stray := filepath.Join(l.dir, "minio", "flintwall", "box1", "notes.txt")
			os.MkdirAll(stray, 0o755)
			os.WriteFile(filepath.Join(stray, "xl.meta"), []byte("x"), 0o644)
			for i := 0; i < 4; i++ {
				bump(b, i)
				if code, out := act(b, "/rest/system/backup/action/run-now", obj{}); code != 200 {
					t.Fatalf("run %d: %d %v", i, code, out)
				}
			}
			objs = l.objects("box1")
			if got := own(objs); len(got) != 2 {
				t.Fatalf("keep=2 left %v", objs)
			}
			if !slices.Contains(objs, "notes.txt") {
				t.Errorf("a stray object was removed: %v", objs)
			}
			// The list action reads the bucket back through the product's client.
			if code, out := act(b, "/rest/system/backup/target/"+id+"/action/list", obj{}); code != 200 || len(fmt.Sprint(out["files"])) < 10 {
				t.Errorf("list: %d %v", code, out)
			}
			// A missing bucket is a failure, not silence.
			x = b.Begin()
			x.Set("/system/backup/target", id, obj{"s3-bucket": "no-such-bucket"})
			x.Commit()
			if code, _ := act(b, "/rest/system/backup/action/run-now", obj{}); code == 200 {
				t.Error("a push to a bucket that doesn't exist passed")
			}
			alarmUp(t, b, "backup-target-failed:bucket")
		})
	}
}

// runNow starts a run from a goroutine of its own, so it says what went wrong rather than stopping
// the test.
func runNow(b *Box) string {
	resp, err := b.client.Post("http://box/rest/system/backup/action/run-now", "application/json", strings.NewReader("{}"))
	if err != nil {
		return "run-now: " + err.Error()
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	// The run is a job (202): followed to its end, as the box's other actions are.
	code := resp.StatusCode
	if code == http.StatusAccepted {
		code, data = b.waitJob(data)
	}
	if code != 200 {
		return fmt.Sprintf("run-now: %d %s", code, data)
	}
	return ""
}

// added is what is in now and wasn't in before.
func added(before, now []string) []string {
	var out []string
	for _, n := range now {
		if !slices.Contains(before, n) {
			out = append(out, n)
		}
	}
	return out
}

// Two backups in the same second at the same revision, as a scheduled run and one after a commit
// can be, both reach the box's own directory, the SFTP server and the bucket, and neither replaces
// the other. Two run-nows at once are run one after the other, tens of milliseconds apart, so most
// tries land in one second; a try that didn't is made again, and five that didn't fail the test, as
// it would then say nothing about names in one second.
func TestBackupTwoInOneSecond(t *testing.T) {
	for _, fam := range []struct{ name, addr, ep string }{{"IPv4", svc4, "http://" + svc4 + ":9000"}, {"IPv6", svc6, "http://[" + svc6 + "]:9000"}} {
		t.Run(fam.name, func(t *testing.T) {
			l := newBakLab(t)
			l.startSSHD()
			l.startMinio()
			b := l.box("a")
			x := b.Begin()
			x.Set("/system/backup", "", obj{"passphrase": bakPass, "local-keep": 20})
			id := x.Add("/system/backup/target", obj{"name": "offsite", "type": "sftp", "sftp-host": fam.addr, "sftp-user": "root",
				"sftp-host-key": l.hostKey(), "sftp-path": l.sftpDir(), "keep": 20})
			x.Add("/system/backup/target", obj{"name": "bucket", "type": "s3", "s3-endpoint": fam.ep, "s3-bucket": "flintwall",
				"s3-prefix": "same/", "s3-access-key": minioUser, "s3-secret-key": minioPass, "keep": 20})
			x.Commit()
			l.authorize(b.Get("/rest/system/backup/target/" + id)["sftp-key"].(obj)["fingerprint"].(string))
			localDir := filepath.Join(b.dir, "root", "backup")
			lists := func() map[string][]string {
				return map[string][]string{"the box": own(sftpFiles(localDir)), "the SFTP server": own(sftpFiles(l.sftpDir())), "the bucket": own(l.objects("same"))}
			}
			same := false
			var pair []string
			for try := 1; try <= 5 && !same; try++ {
				before := lists()
				errs := make(chan string, 2)
				for i := 0; i < 2; i++ {
					go func() { errs <- runNow(b) }()
				}
				for i := 0; i < 2; i++ {
					if e := <-errs; e != "" {
						t.Fatalf("try %d: %s\n%s", try, e, b.Log())
					}
				}
				now := lists()
				pair = added(before["the box"], now["the box"])
				slices.Sort(pair)
				for where, list := range now {
					got := added(before[where], list)
					slices.Sort(got)
					if len(got) != 2 || !slices.Equal(got, pair) {
						t.Fatalf("try %d: two runs added %v at %s, and %v on the box (it had %v)", try, got, where, pair, before[where])
					}
				}
				p0, _ := backup.ParseName(pair[0])
				p1, _ := backup.ParseName(pair[1])
				same = p0.Rev == p1.Rev && p0.Time.Truncate(time.Second).Equal(p1.Time.Truncate(time.Second))
				if !same {
					t.Logf("try %d: %s and %s were not made in one second at one revision", try, pair[0], pair[1])
				}
			}
			if !same {
				t.Fatal("five tries never made two backups in one second, so this run says nothing about it")
			}
			t.Logf("in one second: %v", pair)
			// Both are whole backups at the server, read from its own disk, and they are two files.
			var bodies [][]byte
			for _, f := range pair {
				data, err := os.ReadFile(filepath.Join(l.sftpDir(), f))
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := backup.Open(data, bakPass); err != nil {
					t.Errorf("%s at the server: %v", f, err)
				}
				bodies = append(bodies, data)
			}
			if bytes.Equal(bodies[0], bodies[1]) {
				t.Error("the two files at the server are the same bytes")
			}
			// Both are whole in the bucket, read from MinIO's own disk.
			for _, f := range pair {
				meta, err := os.ReadFile(filepath.Join(l.dir, "minio", "flintwall", "same", f, "xl.meta"))
				if err != nil || !bytes.Contains(meta, []byte(backup.Magic)) {
					t.Errorf("%s in the bucket: %v", f, err)
				}
			}
			// Both restore: each loads into a candidate of its own, from the box's copy.
			for _, f := range pair {
				tx := b.Begin()
				if code, out := act(b, "/rest/system/backup/action/restore-preview", obj{"candidate": tx.id, "file": f, "passphrase": bakPass}); code != 200 {
					t.Errorf("restore-preview of %s: %d %v", f, code, out)
				}
			}
			// Neither run failed: no alarm, and each target's last push worked.
			for _, al := range []string{"backup-failed", "backup-target-failed:offsite", "backup-target-failed:bucket"} {
				if hasAlarm(b, al) {
					t.Errorf("alarm %s", al)
				}
			}
			for _, r := range b.Rows("/rest/system/backup/target") {
				st := b.Status("/system/backup/target", fmt.Sprint(r["id"]))
				if st["state"] != "ok" || st["last-error"] != "" || num(st["files"]) < 2 {
					t.Errorf("target %v: status %v", r["name"], st)
				}
			}
			if st := b.Status("/system/backup", ""); st["last-result"] != "ok" {
				t.Errorf("last-result %v", st["last-result"])
			}
		})
	}
}

// A backup made on one box restores onto a fresh daemon with another master key: the secrets come
// out under the new key and work, here by pushing to the SFTP server with the key that was restored.
func TestBackupRestoreOnAFreshBox(t *testing.T) {
	l := newBakLab(t)
	l.startSSHD()
	a := l.box("a")
	x := a.Begin()
	x.Set("/system/backup", "", obj{"passphrase": bakPass, "include-secrets": true})
	id := x.Add("/system/backup/target", obj{"name": "offsite", "type": "sftp", "sftp-host": svc6, "sftp-user": "root",
		"sftp-host-key": l.hostKey(), "sftp-path": l.sftpDir(), "keep": 10})
	x.Commit()
	pubA := a.Get("/rest/system/backup/target/" + id)["sftp-key"].(obj)["fingerprint"].(string)
	l.authorize(pubA)
	if code, out := act(a, "/rest/system/backup/action/run-now", obj{}); code != 200 {
		t.Fatalf("run-now: %d %v\n%s", code, out, a.Log())
	}
	files := own(sftpFiles(l.sftpDir()))
	if len(files) != 1 {
		t.Fatalf("server has %v", sftpFiles(l.sftpDir()))
	}
	// The file leaves the server the way a person would take it, not through the product.
	file := files[0]
	data, err := os.ReadFile(filepath.Join(l.sftpDir(), file))
	if err != nil {
		t.Fatal(err)
	}
	keyA, _ := os.ReadFile(filepath.Join(a.dir, "keys", "master.key"))
	a.Stop()

	b := l.box("b")
	keyB, _ := os.ReadFile(filepath.Join(b.dir, "keys", "master.key"))
	if len(keyA) < 16 || bytes.Equal(keyA, keyB) {
		t.Fatalf("the boxes' master keys: %d bytes, same=%v", len(keyA), bytes.Equal(keyA, keyB))
	}
	if bytes.Contains(data, keyA) {
		t.Fatal("the master key is in the backup")
	}
	if rows := b.Rows("/rest/system/backup/target"); len(rows) != 0 {
		t.Fatalf("the fresh box has targets: %v", rows)
	}
	if code, out := act(b, "/rest/system/backup/action/upload", obj{"file": file, "data": base64.StdEncoding.EncodeToString(data), "done": true}); code != 200 {
		t.Fatalf("upload: %d %v", code, out)
	}
	// A wrong passphrase loads nothing.
	tx := b.Begin()
	if code, _ := act(b, "/rest/system/backup/action/restore-preview", obj{"candidate": tx.id, "file": file, "passphrase": "wrong passphrase 0123"}); code == 200 {
		t.Fatal("a wrong passphrase restored")
	}
	if rows := b.Rows("/rest/system/backup/target"); len(rows) != 0 {
		t.Fatalf("a refused restore left %v", rows)
	}
	code, out := act(b, "/rest/system/backup/action/restore-preview", obj{"candidate": tx.id, "file": file, "passphrase": bakPass})
	if code != 200 || out["has-secrets"] != true {
		t.Fatalf("restore-preview: %d %v\n%s", code, out, b.Log())
	}
	// Nothing applied yet.
	if rows := b.Rows("/rest/system/backup/target"); len(rows) != 0 {
		t.Fatalf("the preview applied: %v", rows)
	}
	tx.Commit()
	rows := b.Rows("/rest/system/backup/target")
	if len(rows) != 1 {
		t.Fatalf("after the commit: %v", rows)
	}
	key, _ := rows[0]["sftp-key"].(obj)
	if key["fingerprint"] != pubA {
		t.Fatalf("the restored key is %v, not the first box's %s", key["fingerprint"], pubA)
	}
	if pw, _ := b.Get("/rest/system/backup")["passphrase"].(obj); pw["is-set"] != true {
		t.Errorf("the passphrase didn't come back: %v", pw)
	}
	// The restored key is good for the server: the new box pushes with it, under a passphrase that
	// was restored too.
	if code, out := act(b, "/rest/system/backup/action/run-now", obj{}); code != 200 {
		t.Fatalf("run-now on the restored box: %d %v\n%s", code, out, b.Log())
	}
	after := own(sftpFiles(l.sftpDir()))
	if len(after) != 2 || !slices.Contains(after, file) {
		t.Fatalf("after the restored box's push: %v (the first box's was %s)", sftpFiles(l.sftpDir()), file)
	}
	// The first box's file is as it was: the second box's push took a name of its own.
	if again, _ := os.ReadFile(filepath.Join(l.sftpDir(), file)); !bytes.Equal(again, data) {
		t.Error("the first box's backup was changed by the second box's push")
	}
	// Under the new key, and not the old: the secret files on its disk hold neither key's bytes.
	if onDiskText(filepath.Join(b.dir, "root"), string(keyA)) {
		t.Error("the first box's master key is on the new box's disk")
	}
}

func onDiskText(dir, needle string) bool {
	found := false
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if data, err := os.ReadFile(p); err == nil && strings.Contains(string(data), needle) {
				found = true
			}
		}
		return nil
	})
	return found
}
