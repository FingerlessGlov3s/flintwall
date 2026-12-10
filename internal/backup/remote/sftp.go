package remote

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// SFTPConfig is one SFTP target.
type SFTPConfig struct {
	Address   string // host:port; an IPv6 literal in brackets
	User      string
	Key       []byte        // private key, OpenSSH or PEM; optional if Password is set
	Password  string        // optional
	HostKey   string        // required: "type base64" as in known_hosts or authorized_keys, optionally with a comment; any other host key is refused
	Path      string        // the directory files go in; "" is the login directory
	LocalAddr netip.Addr    // optional source address; the zero Addr lets the kernel choose
	Timeout   time.Duration // dial and handshake; 0 means 30s
}

type sftpTarget struct {
	addr    string
	dir     string
	timeout time.Duration // a listing or a removal; for a file's data, the longest it may go without progress
	ssh     *ssh.Client
	client  *sftp.Client
	conn    *countConn
}

// maxListBytes is the most of a listing's reply the client reads before it stops: the library holds a
// whole directory in memory with no count to bound, so the bytes that come in are what is bounded. About
// 200,000 entries of a long name each, the same bound as the S3 client's listing. A variable for
// the test.
var maxListBytes int64 = 128 << 20

// countConn counts what is read from the server, and ends a read run that goes past its limit.
type countConn struct {
	net.Conn
	mu     sync.Mutex
	read   int64
	limit  int64 // bytes the armed run may read; 0 is none armed
	base   int64
	cancel func()
	hit    bool
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.read += int64(n)
	if c.limit > 0 && c.read-c.base > c.limit && !c.hit {
		c.hit = true
		if c.cancel != nil {
			c.cancel()
		}
	}
	c.mu.Unlock()
	return n, err
}

// arm starts counting for one listing: past limit bytes, cancel is called.
func (c *countConn) arm(limit int64, cancel func()) {
	c.mu.Lock()
	c.base, c.limit, c.cancel, c.hit = c.read, limit, cancel, false
	c.mu.Unlock()
}

// disarm ends the count and says whether the limit was passed.
func (c *countConn) disarm() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	hit := c.hit
	c.limit, c.cancel, c.hit = 0, nil, false
	return hit
}

// DialSFTP connects and logs in. The server's host key must be the configured one: there's no
// trust on first use, so a box can't be talked into sending its backups somewhere else.
func DialSFTP(ctx context.Context, c SFTPConfig) (Target, error) {
	if strings.TrimSpace(c.HostKey) == "" {
		return nil, errors.New("sftp: no host key is configured, so the server can't be verified")
	}
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.HostKey))
	if err != nil {
		return nil, fmt.Errorf("sftp: host key: not a public key in authorized_keys form: %v", err)
	}
	if _, _, err := net.SplitHostPort(c.Address); err != nil {
		return nil, fmt.Errorf("sftp: address %q: must be host:port, with an IPv6 literal in brackets", c.Address)
	}
	if c.User == "" {
		return nil, errors.New("sftp: no user is configured")
	}
	if strings.ContainsRune(c.Path, 0) {
		return nil, errors.New("sftp: path contains a NUL byte")
	}
	var auth []ssh.AuthMethod
	if len(c.Key) > 0 {
		signer, err := parseKey(c.Key)
		if err != nil {
			return nil, fmt.Errorf("sftp: private key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if c.Password != "" {
		pw := c.Password
		auth = append(auth, ssh.Password(pw), ssh.KeyboardInteractive(
			func(_, _ string, questions []string, echos []bool) ([]string, error) {
				// Answer hidden prompts with the password; a server asking anything else gets
				// nothing, and the login fails rather than guessing.
				answers := make([]string, len(questions))
				for i := range questions {
					if !echos[i] {
						answers[i] = pw
					}
				}
				return answers, nil
			}))
	}
	if len(auth) == 0 {
		return nil, errors.New("sftp: neither a key nor a password is configured")
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	cfg := &ssh.ClientConfig{
		User: c.User,
		Auth: auth,
		HostKeyCallback: func(_ string, _ net.Addr, got ssh.PublicKey) error {
			if bytes.Equal(got.Marshal(), want.Marshal()) {
				return nil
			}
			return fmt.Errorf("the server's host key %s %s is not the configured one",
				got.Type(), ssh.FingerprintSHA256(got))
		},
		// Ask only for the configured key's type, so a server with several host keys shows the
		// one we can check rather than one we'd have to refuse.
		HostKeyAlgorithms: hostKeyAlgorithms(want),
		Timeout:           timeout,
	}

	d := net.Dialer{Timeout: timeout}
	if c.LocalAddr.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: c.LocalAddr.AsSlice(), Zone: c.LocalAddr.Zone()}
	}
	conn, err := d.DialContext(ctx, "tcp", c.Address)
	if err != nil {
		return nil, fmt.Errorf("sftp %s: connect: %w", c.Address, err)
	}
	// The deadline covers the SSH handshake, the login and starting the SFTP subsystem.
	_ = conn.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	fail := func(what string, err error) (Target, error) {
		conn.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("sftp %s: %s: %w", c.Address, what, err)
	}
	cc := &countConn{Conn: conn}
	sc, chans, reqs, err := ssh.NewClientConn(cc, c.Address, cfg)
	if err != nil {
		return fail("ssh login", err)
	}
	client := ssh.NewClient(sc, chans, reqs)
	sftpc, err := sftp.NewClient(client)
	if err != nil {
		client.Close()
		return fail("start sftp", err)
	}
	if !stop() {
		sftpc.Close()
		client.Close()
		return nil, fmt.Errorf("sftp %s: %w", c.Address, ctx.Err())
	}
	_ = conn.SetDeadline(time.Time{})
	return &sftpTarget{addr: c.Address, dir: c.Path, timeout: timeout, ssh: client, client: sftpc, conn: cc}, nil
}

func hostKeyAlgorithms(k ssh.PublicKey) []string {
	if k.Type() == ssh.KeyAlgoRSA {
		// SHA-1 signatures are left out on purpose.
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{k.Type()}
}

// parseKey reads a private key without echoing any of it into the error.
func parseKey(private []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(private)
	var pp *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &pp):
		return nil, errors.New("is protected by a passphrase, which isn't supported")
	case err != nil:
		return nil, errors.New("not a private key in OpenSSH or PEM form")
	}
	return signer, nil
}

// run does one operation. Cancelling ctx part way closes the connection, as the SFTP client has no
// other way to abandon a request; the target is unusable after that.
func (t *sftpTarget) run(ctx context.Context, what, name string, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("sftp %s: %s %s: %w", t.addr, what, name, err)
	}
	stop := context.AfterFunc(ctx, func() { t.ssh.Close() })
	err := fn()
	if !stop() {
		err = stalledErr(ctx, ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("sftp %s: %s %s: %w", t.addr, what, name, err)
	}
	return nil
}

func (t *sftpTarget) path(name string) string { return path.Join(t.dir, name) }

func (t *sftpTarget) Put(ctx context.Context, name string, r io.Reader, size int64) error {
	if err := checkName(name); err != nil {
		return err
	}
	if size < 0 {
		return fmt.Errorf("sftp %s: put %s: no size", t.addr, name)
	}
	final := t.path(name)
	part := final + partSuffix
	// No limit on the whole: the data may take as long as it needs while it moves.
	ctx, touch, stop := stall(ctx, t.timeout)
	defer stop()
	return t.run(ctx, "put", name, func() error {
		created, err := t.upload(part, final, &progress{r: r, touch: touch}, size)
		if err != nil && created {
			if rmErr := t.client.Remove(part); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
				err = errors.Join(err, fmt.Errorf("removing %s: %w", part, rmErr))
			}
		}
		return err
	})
}

// exists says whether something is at p, and is an error only when the server can't say.
func (t *sftpTarget) exists(p string) (bool, error) {
	_, err := t.client.Lstat(p)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("check %s: %w", p, err)
}

// upload writes the part file and renames it into place. created says the part file is this
// upload's own, and so is for it to remove: one that was there already isn't touched.
func (t *sftpTarget) upload(part, final string, r io.Reader, size int64) (created bool, err error) {
	// A file is never replaced: one already under the name is left as it is.
	if there, err := t.exists(final); err != nil || there {
		if there {
			err = fmt.Errorf("%s is there already, and is not replaced: %w", final, fs.ErrExist)
		}
		return false, err
	}
	// A part file under this name is an earlier attempt's, cut short: a part file is never a finished
	// backup, and the name is this box's own, so it is removed and the upload starts again. Left, every
	// retry would fail on creating it.
	if there, err := t.exists(part); err != nil {
		return false, err
	} else if there {
		if err := t.client.Remove(part); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("remove the earlier attempt's %s: %w", part, err)
		}
	}
	f, err := t.client.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return false, fmt.Errorf("create %s: %w", part, err)
	}
	// One byte more than the size is asked for, so a reader that gives more is caught.
	n, err := io.Copy(f, io.LimitReader(r, size+1))
	if err != nil {
		f.Close()
		return true, fmt.Errorf("write %s: %w", part, err)
	}
	if n != size {
		f.Close()
		return true, fmt.Errorf("write %s: the file gave %d bytes, not the %d it should be", part, n, size)
	}
	if err := f.Close(); err != nil {
		return true, fmt.Errorf("close %s: %w", part, err)
	}
	// Check what landed before it takes the final name: a server that quietly truncated the
	// write would otherwise leave a short backup.
	fi, err := t.client.Stat(part)
	if err != nil {
		return true, fmt.Errorf("check %s: %w", part, err)
	}
	if fi.Size() != size {
		return true, fmt.Errorf("%s is %d bytes after writing %d", part, fi.Size(), size)
	}
	// The plain SFTP rename refuses to replace a file (OpenSSH links the new name, which fails on
	// one that is taken), so a file that turned up since the check above is kept, not replaced.
	// posix-rename@openssh.com would replace it, and is never used.
	if err := t.client.Rename(part, final); err != nil {
		if there, _ := t.exists(final); there {
			return true, fmt.Errorf("rename %s to %s: %w (%w)", part, final, err, fs.ErrExist)
		}
		return true, fmt.Errorf("rename %s to %s: %w", part, final, err)
	}
	return true, nil
}

func (t *sftpTarget) List(ctx context.Context) ([]Object, error) {
	dir := t.dir
	if dir == "" {
		dir = "."
	}
	var out []Object
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	lctx, lcancel := context.WithCancel(ctx)
	defer lcancel()
	t.conn.arm(maxListBytes, lcancel)
	defer t.conn.disarm()
	err := t.run(ctx, "list", dir, func() error {
		infos, err := t.client.ReadDirContext(lctx, dir)
		if t.conn.disarm() || len(infos) > maxListed {
			return fmt.Errorf("more than %d objects: the listing is not read", maxListed)
		}
		if err != nil {
			return err
		}
		for _, fi := range infos {
			if !fi.Mode().IsRegular() || checkName(fi.Name()) != nil {
				continue
			}
			out = append(out, Object{Name: fi.Name(), Size: fi.Size(), Modified: fi.ModTime()})
		}
		return nil
	})
	return out, err
}

func (t *sftpTarget) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	ctx, touch, stop := stall(ctx, t.timeout)
	closer := context.AfterFunc(ctx, func() { t.ssh.Close() })
	f, err := t.client.Open(t.path(name))
	if err != nil {
		closer()
		err = stalledErr(ctx, err)
		stop()
		return nil, fmt.Errorf("sftp %s: get %s: %w", t.addr, name, err)
	}
	return &sftpReader{t: t, name: name, f: f, ctx: ctx, touch: touch, done: func() { closer(); stop() }}, nil
}

// sftpReader reads a file as it comes. A file that stops moving for the timeout ends with an error,
// and the connection is closed, as the SFTP client has no other way to abandon a read.
type sftpReader struct {
	t     *sftpTarget
	name  string
	f     *sftp.File
	ctx   context.Context
	touch func()
	done  func()
}

func (r *sftpReader) Read(p []byte) (int, error) {
	n, err := r.f.Read(p)
	if n > 0 {
		r.touch()
	}
	if err != nil && !errors.Is(err, io.EOF) {
		if r.ctx.Err() != nil {
			err = stalledErr(r.ctx, r.ctx.Err())
		}
		err = fmt.Errorf("sftp %s: get %s: %w", r.t.addr, r.name, err)
	}
	return n, err
}

func (r *sftpReader) Close() error {
	err := r.f.Close()
	r.done()
	return err
}

func (t *sftpTarget) Delete(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	return t.run(ctx, "delete", name, func() error {
		if err := t.client.Remove(t.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
}

func (t *sftpTarget) Close() error {
	err := t.client.Close()
	if cerr := t.ssh.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) && err == nil {
		err = cerr
	}
	return err
}

// PublicKey returns the authorized_keys line for a private key, for showing the SFTP key's public
// half.
func PublicKey(private []byte) (string, error) {
	signer, err := parseKey(private)
	if err != nil {
		return "", fmt.Errorf("private key: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

// NewKey makes an ed25519 private key in OpenSSH format, for a new SFTP target.
func NewKey() ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "flintwall backup")
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(block), nil
}
