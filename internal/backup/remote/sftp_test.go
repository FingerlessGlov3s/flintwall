package remote

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// diskFS serves a directory over the SFTP request server. Every path is cleaned against "/" and
// joined under root, so nothing outside it is reachable. A plain rename refuses to replace a file,
// as SFTP version 3 servers do.
type diskFS struct {
	root string

	mu           sync.Mutex
	renames      int
	posixRenames int
	onWrite      func(local string) // called after each write packet lands
}

func (d *diskFS) local(p string) string {
	return filepath.Join(d.root, filepath.FromSlash(path.Clean("/"+p)))
}

func (d *diskFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	return os.Open(d.local(r.Filepath))
}

type hookWriter struct {
	*os.File
	d    *diskFS
	path string
}

func (w hookWriter) WriteAt(b []byte, off int64) (int, error) {
	n, err := w.File.WriteAt(b, off)
	w.d.mu.Lock()
	hook := w.d.onWrite
	w.d.mu.Unlock()
	if hook != nil {
		hook(w.path)
	}
	return n, err
}

func (d *diskFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	pf := r.Pflags()
	flags := os.O_WRONLY
	if pf.Creat {
		flags |= os.O_CREATE
	}
	if pf.Trunc {
		flags |= os.O_TRUNC
	}
	if pf.Excl {
		flags |= os.O_EXCL
	}
	p := d.local(r.Filepath)
	f, err := os.OpenFile(p, flags, 0o600)
	if err != nil {
		return nil, err
	}
	return hookWriter{f, d, p}, nil
}

func (d *diskFS) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Rename":
		d.mu.Lock()
		d.renames++
		d.mu.Unlock()
		if _, err := os.Lstat(d.local(r.Target)); err == nil {
			return os.ErrExist
		}
		return os.Rename(d.local(r.Filepath), d.local(r.Target))
	case "Remove":
		return os.Remove(d.local(r.Filepath))
	case "Mkdir":
		return os.Mkdir(d.local(r.Filepath), 0o700)
	case "Setstat":
		return nil
	}
	return sftp.ErrSSHFxOpUnsupported
}

func (d *diskFS) PosixRename(r *sftp.Request) error {
	d.mu.Lock()
	d.posixRenames++
	d.mu.Unlock()
	return os.Rename(d.local(r.Filepath), d.local(r.Target))
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(out []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(out, l[off:])
	if n < len(out) {
		return n, io.EOF
	}
	return n, nil
}

func (d *diskFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	p := d.local(r.Filepath)
	switch r.Method {
	case "List":
		entries, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		var out listerAt
		for _, e := range entries {
			fi, err := e.Info()
			if err != nil {
				return nil, err
			}
			out = append(out, fi)
		}
		return out, nil
	case "Stat":
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		return listerAt{fi}, nil
	case "Lstat":
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		return listerAt{fi}, nil
	}
	return nil, sftp.ErrSSHFxOpUnsupported
}

type sftpServer struct {
	addr     string
	hostKey  string // the host key's authorized_keys line
	userKey  []byte
	password string
	fs       *diskFS
	remotes  chan string
}

// startSFTP runs an SSH server with the "sftp" subsystem on a loopback address. hostKeys are the
// server's host keys; the client key is made with NewKey, so logging in also checks it.
func startSFTP(t *testing.T, listen string, hostKeys ...ssh.Signer) *sftpServer {
	t.Helper()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		if strings.HasPrefix(listen, "[") {
			t.Skipf("no IPv6 loopback on this host (%v), so the IPv6 case can't run", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if len(hostKeys) == 0 {
		hostKeys = []ssh.Signer{newEd25519Signer(t)}
	}
	userKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	line, err := PublicKey(userKey)
	if err != nil {
		t.Fatal(err)
	}
	authorized, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	s := &sftpServer{
		addr:     ln.Addr().String(),
		hostKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKeys[0].PublicKey()))) + " test host key",
		userKey:  userKey,
		password: "correct horse battery staple",
		fs:       &diskFS{root: t.TempDir()},
		remotes:  make(chan string, 100),
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("key not authorised")
		},
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == s.password {
				return nil, nil
			}
			return nil, errors.New("wrong password")
		},
	}
	for _, k := range hostKeys {
		cfg.AddHostKey(k)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case s.remotes <- conn.RemoteAddr().String():
			default:
			}
			go s.serve(conn, cfg)
		}
	}()
	return s
}

func (s *sftpServer) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range creqs {
				ok := req.Type == "subsystem" && len(req.Payload) > 4 && string(req.Payload[4:]) == "sftp"
				req.Reply(ok, nil)
				if ok {
					go func() {
						h := sftp.Handlers{FileGet: s.fs, FilePut: s.fs, FileCmd: s.fs, FileList: s.fs}
						srv := sftp.NewRequestServer(ch, h)
						srv.Serve()
						srv.Close()
						ch.Close()
					}()
				}
			}
		}()
	}
}

func newEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *sftpServer) config(local string) SFTPConfig {
	return SFTPConfig{
		Address:   s.addr,
		User:      "backup",
		Key:       s.userKey,
		HostKey:   s.hostKey,
		LocalAddr: netip.MustParseAddr(local),
		Timeout:   10 * time.Second,
	}
}

func TestSFTP(t *testing.T) {
	for _, lb := range loopbacks {
		for _, dir := range []string{"", "backups"} {
			t.Run(fmt.Sprintf("%s/path=%q", lb.name, dir), func(t *testing.T) {
				srv := startSFTP(t, lb.listen)
				local := srv.fs.root
				if dir != "" {
					local = filepath.Join(local, dir)
					if err := os.Mkdir(local, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				cfg := srv.config(lb.local)
				cfg.Path = dir
				ctx := context.Background()
				tg, err := DialSFTP(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer tg.Close()
				select {
				case from := <-srv.remotes:
					if host, _, _ := net.SplitHostPort(from); host != lb.local {
						t.Errorf("connection came from %s, want the configured source %s", from, lb.local)
					}
				case <-time.After(5 * time.Second):
					t.Error("the server never saw the connection")
				}

				files := map[string][]byte{
					"config-2026-11-06T10:00:00Z.tar.enc": bytes.Repeat([]byte("abc"), 100000),
					"small.enc":                           []byte("small"),
					"empty.enc":                           {},
				}
				for name, data := range files {
					if strings.Contains(name, ":") && filepath.Separator == '\\' {
						// Windows can't hold ':' in a file name, so the test server can't either.
						delete(files, name)
						name = strings.ReplaceAll(name, ":", "-")
						files[name] = data
					}
				}
				for name, data := range files {
					if err := PutBytes(ctx, tg, name, data); err != nil {
						t.Fatalf("put %q: %v", name, err)
					}
					on, err := os.ReadFile(filepath.Join(local, name))
					if err != nil || !bytes.Equal(on, data) {
						t.Errorf("%q on disk: %d bytes, %v; want %d", name, len(on), err, len(data))
					}
					if _, err := os.Stat(filepath.Join(local, name+partSuffix)); !errors.Is(err, fs.ErrNotExist) {
						t.Errorf("%q left a .part file behind: %v", name, err)
					}
				}

				// Things List must leave out: a directory, an unfinished upload, a deeper file.
				if err := os.Mkdir(filepath.Join(local, "subdir.enc"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(local, "subdir.enc", "deep.enc"), []byte("deep"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(local, "stale.enc.part"), []byte("partial"), 0o600); err != nil {
					t.Fatal(err)
				}
				objs, err := tg.List(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if len(objs) != len(files) {
					t.Errorf("listed %v, want just the %d files put", objs, len(files))
				}
				for _, o := range objs {
					data, ok := files[o.Name]
					if !ok {
						t.Errorf("listed %q, which wasn't put", o.Name)
						continue
					}
					if o.Size != int64(len(data)) || time.Since(o.Modified) > time.Minute {
						t.Errorf("%q listed as %d bytes modified %v", o.Name, o.Size, o.Modified)
					}
				}

				for name, data := range files {
					back, err := GetBytes(ctx, tg, name, MaxSize)
					if err != nil || !bytes.Equal(back, data) {
						t.Errorf("get %q: %d bytes, %v; want %d", name, len(back), err, len(data))
					}
				}

				if err := tg.Delete(ctx, "small.enc"); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(filepath.Join(local, "small.enc")); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("small.enc still there after delete: %v", err)
				}
				if _, err := GetBytes(ctx, tg, "small.enc", MaxSize); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("get after delete: %v, want fs.ErrNotExist", err)
				}
				if err := tg.Delete(ctx, "small.enc"); err != nil {
					t.Errorf("deleting a missing file: %v", err)
				}

				testBadNames(t, tg)
			})
		}
	}
}

// TestSFTPNoPartialFile watches the final name while Put writes: a reader must see no file, never
// part of the new one.
func TestSFTPNoPartialFile(t *testing.T) {
	srv := startSFTP(t, "127.0.0.1:0")
	ctx := context.Background()
	tg, err := DialSFTP(ctx, srv.config("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()

	final := filepath.Join(srv.fs.root, "b.enc")
	var mu sync.Mutex
	var writes int
	var bad []string
	srv.fs.mu.Lock()
	srv.fs.onWrite = func(p string) {
		mu.Lock()
		defer mu.Unlock()
		writes++
		if p == final {
			bad = append(bad, "a write went straight to the final name")
		}
		if got, err := os.ReadFile(final); !errors.Is(err, fs.ErrNotExist) {
			bad = append(bad, fmt.Sprintf("final name held %d bytes (%v) mid-write", len(got), err))
		}
	}
	srv.fs.mu.Unlock()

	data := bytes.Repeat([]byte{1}, 300<<10)
	if err := PutBytes(ctx, tg, "b.enc", data); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if writes < 4 {
		t.Fatalf("only %d write packets were seen, too few to catch a partial file", writes)
	}
	for _, b := range bad {
		t.Error(b)
	}
	if got, _ := os.ReadFile(final); !bytes.Equal(got, data) {
		t.Errorf("final file is %d bytes, want %d", len(got), len(data))
	}
}

// TestSFTPNeverReplaces: a second Put of a name is refused and the first file stays whole, and so
// does a file that turns up under the name while the upload is under way. The first Put of the name
// is the control, and the server offers posix-rename@openssh.com, which would replace, so it must
// not be used.
func TestSFTPNeverReplaces(t *testing.T) {
	srv := startSFTP(t, "127.0.0.1:0")
	ctx := context.Background()
	tg, err := DialSFTP(ctx, srv.config("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	first := bytes.Repeat([]byte{1}, 100<<10)
	if err := PutBytes(ctx, tg, "b.enc", first); err != nil {
		t.Fatalf("control: the first put: %v", err)
	}
	err = PutBytes(ctx, tg, "b.enc", bytes.Repeat([]byte{2}, 200<<10))
	if !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second put of the name: %v, want an error matching fs.ErrExist", err)
	}
	if got, _ := os.ReadFile(filepath.Join(srv.fs.root, "b.enc")); !bytes.Equal(got, first) {
		t.Errorf("the file is %d bytes after a refused put, want the first's %d", len(got), len(first))
	}

	// Another writer's file lands under the name after the check, mid-upload.
	late := filepath.Join(srv.fs.root, "c.enc")
	srv.fs.mu.Lock()
	srv.fs.onWrite = func(string) { os.WriteFile(late, []byte("theirs"), 0o600) }
	srv.fs.mu.Unlock()
	err = PutBytes(ctx, tg, "c.enc", bytes.Repeat([]byte{3}, 100<<10))
	srv.fs.mu.Lock()
	srv.fs.onWrite = nil
	srv.fs.mu.Unlock()
	if !errors.Is(err, fs.ErrExist) {
		t.Errorf("a put racing another writer: %v, want an error matching fs.ErrExist", err)
	}
	if got, _ := os.ReadFile(late); string(got) != "theirs" {
		t.Errorf("the other writer's file holds %d bytes", len(got))
	}
	ents, _ := os.ReadDir(srv.fs.root)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), partSuffix) {
			t.Errorf("%s was left behind", e.Name())
		}
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	if srv.fs.posixRenames != 0 || srv.fs.renames != 2 {
		t.Errorf("posix-rename used %d times, plain rename %d; want 0 and 2", srv.fs.posixRenames, srv.fs.renames)
	}
}

func TestSFTPHostKey(t *testing.T) {
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) {
			srv := startSFTP(t, lb.listen)
			ctx := context.Background()

			tg, err := DialSFTP(ctx, srv.config(lb.local))
			if err != nil {
				t.Fatalf("control: the right host key was refused: %v", err)
			}
			tg.Close()

			cfg := srv.config(lb.local)
			cfg.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newEd25519Signer(t).PublicKey())))
			tg, err = DialSFTP(ctx, cfg)
			if err == nil {
				tg.Close()
				t.Fatal("a server with another host key was accepted")
			}
			if !strings.Contains(err.Error(), "host key") {
				t.Errorf("error doesn't say it was the host key: %v", err)
			}
		})
	}
}

// A server with an ed25519 and an RSA host key, configured with the RSA one: the client must ask
// for that type, or the server shows the ed25519 key and the login is refused.
func TestSFTPHostKeyType(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rk)
	if err != nil {
		t.Fatal(err)
	}
	ed := newEd25519Signer(t)
	srv := startSFTP(t, "127.0.0.1:0", ed, rsaSigner)
	ctx := context.Background()
	for _, k := range []ssh.Signer{ed, rsaSigner} {
		cfg := srv.config("127.0.0.1")
		cfg.HostKey = string(ssh.MarshalAuthorizedKey(k.PublicKey()))
		tg, err := DialSFTP(ctx, cfg)
		if err != nil {
			t.Fatalf("%s host key: %v", k.PublicKey().Type(), err)
		}
		tg.Close()
	}
}

// A missing host key is refused before anything is dialled. The listener shows whether a
// connection was made; a dial with a host key set is the control that it would see one.
func TestSFTPMissingHostKey(t *testing.T) {
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", lb.listen)
			if err != nil {
				if lb.name == "IPv6" {
					t.Skipf("no IPv6 loopback on this host (%v), so the IPv6 case can't run", err)
				}
				t.Fatal(err)
			}
			defer ln.Close()
			key, _ := NewKey()
			cfg := SFTPConfig{Address: ln.Addr().String(), User: "backup", Key: key, Timeout: 300 * time.Millisecond}
			ctx := context.Background()

			_, err = DialSFTP(ctx, cfg)
			if err == nil || !strings.Contains(err.Error(), "host key") {
				t.Fatalf("missing host key: %v", err)
			}
			if accepted(ln) {
				t.Error("a connection was made without a host key configured")
			}

			cfg.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newEd25519Signer(t).PublicKey())))
			if _, err := DialSFTP(ctx, cfg); err == nil {
				t.Fatal("control: a listener that never answers was accepted as an SSH server")
			}
			if !accepted(ln) {
				t.Error("control: the listener saw no connection, so the check above proves nothing")
			}
		})
	}
}

func accepted(ln net.Listener) bool {
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(200 * time.Millisecond))
	c, err := ln.Accept()
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func TestSFTPUserAuth(t *testing.T) {
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) {
			srv := startSFTP(t, lb.listen)
			ctx := context.Background()

			other, _ := NewKey()
			cfg := srv.config(lb.local)
			cfg.Key = other
			if tg, err := DialSFTP(ctx, cfg); err == nil {
				tg.Close()
				t.Error("an unauthorised user key was accepted")
			} else if strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Errorf("error shows the key: %v", err)
			}

			cfg = srv.config(lb.local)
			cfg.Key = nil
			cfg.Password = srv.password
			tg, err := DialSFTP(ctx, cfg)
			if err != nil {
				t.Fatalf("control: the right password was refused: %v", err)
			}
			tg.Close()

			cfg.Password = "wrong password 0123"
			if tg, err := DialSFTP(ctx, cfg); err == nil {
				tg.Close()
				t.Error("a wrong password was accepted")
			} else if strings.Contains(err.Error(), cfg.Password) {
				t.Errorf("error shows the password: %v", err)
			}
		})
	}
}

// A source address that isn't on the host must make the connection fail, which shows LocalAddr is
// used; the loopback source in TestSFTP is the control.
func TestSFTPLocalAddrUsed(t *testing.T) {
	for _, c := range []struct{ name, listen, local string }{
		{"IPv4", "127.0.0.1:0", "192.0.2.77"},
		{"IPv6", "[::1]:0", "2001:db8::77"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := startSFTP(t, c.listen)
			if tg, err := DialSFTP(context.Background(), srv.config(c.local)); err == nil {
				tg.Close()
				t.Fatalf("connected from %s, an address this host doesn't have", c.local)
			}
		})
	}
}

func TestDialSFTPRefuses(t *testing.T) {
	key, _ := NewKey()
	hk := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newEd25519Signer(t).PublicKey())))
	for name, cfg := range map[string]SFTPConfig{
		"no port":        {Address: "198.51.100.5", User: "u", Key: key, HostKey: hk},
		"bare IPv6":      {Address: "2001:db8::5:22", User: "u", Key: key, HostKey: hk},
		"no user":        {Address: "198.51.100.5:22", Key: key, HostKey: hk},
		"no credentials": {Address: "198.51.100.5:22", User: "u", HostKey: hk},
		"junk host key":  {Address: "198.51.100.5:22", User: "u", Key: key, HostKey: "ssh-ed25519 not-base64"},
		"junk user key":  {Address: "198.51.100.5:22", User: "u", Key: []byte("junk"), HostKey: hk},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := DialSFTP(ctx, cfg)
		cancel()
		if err == nil || strings.Contains(err.Error(), "connect") {
			t.Errorf("%s: %v, want a refusal before dialling", name, err)
		}
	}
}

func TestKeyRoundTrip(t *testing.T) {
	priv, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(priv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		t.Errorf("key isn't in OpenSSH form:\n%.40s", priv)
	}
	line, err := PublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("%q isn't an authorized_keys line: %v", line, err)
	}
	if pub.Type() != ssh.KeyAlgoED25519 {
		t.Errorf("key type %s", pub.Type())
	}
	signer, err := ssh.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify([]byte("data"), sig); err != nil {
		t.Errorf("public half doesn't verify the private half's signature: %v", err)
	}
	other, _ := NewKey()
	otherLine, _ := PublicKey(other)
	if otherLine == line {
		t.Error("two new keys have the same public half")
	}
	if _, err := PublicKey([]byte("not a key")); err == nil {
		t.Error("junk was taken as a private key")
	}
}

func TestCheckName(t *testing.T) {
	for _, ok := range []string{"a", "config-2026-11-06.tar.enc", "café", "a..b", ".hidden", strings.Repeat("a", 255)} {
		if err := checkName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "a\x00b", "a\x7fb", "x.part", "\xff", strings.Repeat("a", 256)} {
		if err := checkName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A-4093: a part file an earlier attempt left under this upload's name is removed and the
// upload goes on, where creating it again failed every retry. The controls: a part file of another name
// is left alone, and a file already under the final name is still not replaced.
func TestSFTPRetryAfterACutUpload(t *testing.T) {
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) { sftpRetryAfterACutUpload(t, lb.listen, lb.local) })
	}
}

func sftpRetryAfterACutUpload(t *testing.T, listen, local string) {
	srv := startSFTP(t, listen)
	ctx := context.Background()
	tg, err := DialSFTP(ctx, srv.config(local))
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	stale := filepath.Join(srv.fs.root, "c.enc.part")
	other := filepath.Join(srv.fs.root, "other.enc.part")
	for _, p := range []string{stale, other} {
		if err := os.WriteFile(p, []byte("cut short"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data := bytes.Repeat([]byte{7}, 100<<10)
	if err := PutBytes(ctx, tg, "c.enc", data); err != nil {
		t.Fatalf("the retry after a cut upload: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(srv.fs.root, "c.enc")); !bytes.Equal(got, data) {
		t.Errorf("the file is %d bytes, want %d", len(got), len(data))
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("the stale part file is still there")
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("another name's part file was removed: %v", err)
	}
	if err := PutBytes(ctx, tg, "c.enc", data); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second put of the name: %v, want it refused as existing", err)
	}
}

// A-4093: a listing past the bound is refused, not held. The bound is lowered for the test, by
// objects and by bytes read; the control is a listing under both.
func TestSFTPListingIsBounded(t *testing.T) {
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) { sftpListingIsBounded(t, lb.listen, lb.local) })
	}
}

func sftpListingIsBounded(t *testing.T, listen, local string) {
	srv := startSFTP(t, listen)
	ctx := context.Background()
	tg, err := DialSFTP(ctx, srv.config(local))
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	for i := 0; i < 300; i++ {
		if err := os.WriteFile(filepath.Join(srv.fs.root, fmt.Sprintf("file-%04d-%s.enc", i, strings.Repeat("n", 60))), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := tg.List(ctx); err != nil || len(got) != 300 {
		t.Fatalf("control: %d objects, %v", len(got), err)
	}
	oldN, oldB := maxListed, maxListBytes
	defer func() { maxListed, maxListBytes = oldN, oldB }()
	maxListed = 100
	if _, err := tg.List(ctx); err == nil || !strings.Contains(err.Error(), "more than 100 objects") {
		t.Errorf("too many objects: %v", err)
	}
	maxListed = oldN
	maxListBytes = 4 << 10
	if _, err := tg.List(ctx); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("too many bytes: %v", err)
	}
}
