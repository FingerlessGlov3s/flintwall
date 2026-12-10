package replica

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// renew-pair-certificate (A-656). The box renewing makes a new certificate beside its current one
// and keeps using the current. Each heartbeat names the new one's fingerprint as next. The peer,
// which only hears heartbeats over a connection its pin authenticated, takes that fingerprint as
// pinned too, keeps it on its state dataset, and says so in its own heartbeats. Once it does, the
// renewing box moves to the new certificate and reconnects with it. Nothing but a peer already
// trusted can name what's trusted next, and neither box is ever without a pin the other matches.
// The peer's configured peer-certificate is then out of date until committed, which its status
// says (PinRotated), and the rotated pin is dropped once the config names it.

func (r *Replicator) nextPaths() (string, string) {
	return filepath.Join(r.o.Dir, nextCertFile), filepath.Join(r.o.Dir, nextKeyRefFile)
}

func (r *Replicator) peerNextPath() string { return filepath.Join(r.o.Dir, "peer-next") }

// loadRotation reads a renewal in progress and a pin the peer rotated to, after a restart.
func (r *Replicator) loadRotation() {
	c, k := r.nextPaths()
	if id, err := loadAt(c, k, r.o.Keys); err == nil {
		r.next = id
	}
	if b, err := os.ReadFile(r.peerNextPath()); err == nil {
		// The file holds the rotated pin and, on a second line, the configured pin it rotated from.
		// A file from before that line was written takes the pin configured now as its origin once.
		f := strings.Fields(string(b))
		if len(f) > 0 {
			r.peerNext = f[0]
			if len(f) > 1 {
				r.peerNextFrom = f[1]
			} else if r.o.Source != nil {
				r.peerNextFrom = r.settings().pin
				r.writePeerNextLocked()
			}
		}
	}
}

func (r *Replicator) writePeerNextLocked() {
	os.MkdirAll(r.o.Dir, 0o700)
	if err := os.WriteFile(r.peerNextPath(), []byte(r.peerNext+"\n"+r.peerNextFrom+"\n"), 0o600); err != nil {
		r.o.Log.Error("ha replicator: the peer's next certificate can't be kept", "err", err)
	}
}

// identity is the certificate this box offers now.
func (r *Replicator) identity() *Identity {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.id
}

// accept is the pin check: the configured pin, or the one the peer rotated to.
func (r *Replicator) accept(fp string) error {
	pin := r.settings().pin
	r.mu.Lock()
	// A rotated pin is trusted only while the configured pin is the one it rotated from:
	// a pin changed to something else, an unpair and a pair with another box all end it.
	if r.peerNext != "" && pin != r.peerNextFrom {
		r.dropPeerNextLocked("the configured peer certificate changed")
	}
	next := r.peerNext
	r.mu.Unlock()
	switch {
	case pin == "" && next == "":
		return errors.New("no peer certificate is pinned: run pair on both boxes")
	case fp == pin, next != "" && fp == next:
		return nil
	}
	return errors.New("the peer's certificate isn't the pinned one")
}

// RenewCertificate starts renew-pair-certificate: a new certificate, used once the peer has pinned
// it. It returns the new fingerprint.
func (r *Replicator) RenewCertificate() (string, error) {
	id, err := Renew(r.o.Dir, r.o.Now(), r.o.Keys)
	if err != nil {
		return "", err
	}
	r.mu.Lock()
	r.next = id
	r.mu.Unlock()
	return id.Fingerprint, nil
}

// rotateLocked follows a heartbeat: the peer's next certificate is pinned here, and this box's is
// used once the peer has pinned it.
func (r *Replicator) rotateLocked(m Msg) {
	if m.Next != "" && m.Next != r.peerNext {
		r.peerNext = m.Next
		r.peerNextFrom = r.settings().pin
		r.writePeerNextLocked()
		r.o.Log.Info("ha replicator: the peer's next pair certificate is pinned", "fingerprint", m.Next)
	}
	if r.next == nil || m.PinnedNext != r.next.Fingerprint {
		return
	}
	c, k := r.nextPaths()
	cur, key := filepath.Join(r.o.Dir, certFile), filepath.Join(r.o.Dir, keyRefFile)
	if err := os.Rename(k, key); err != nil {
		r.o.Log.Error("ha replicator: the renewed certificate can't be put in place", "err", err)
		return
	}
	if err := os.Rename(c, cur); err != nil {
		r.o.Log.Error("ha replicator: the renewed certificate can't be put in place", "err", err)
		return
	}
	r.id, r.next = r.next, nil
	r.idGen++
	// The old certificate's key is no longer anything's: only the one in use is kept.
	if ref, err := os.ReadFile(key); err == nil {
		r.o.Keys.CollectGarbage(map[string]bool{strings.TrimSpace(string(ref)): true}, 0)
	}
	r.o.Log.Info("ha replicator: the renewed pair certificate is in use", "fingerprint", r.id.Fingerprint)
}

// clearPeerNextLocked drops the rotated pin once the config names it.
func (r *Replicator) clearPeerNextLocked(pin string) {
	if r.peerNext != "" && pin == r.peerNext {
		r.dropPeerNextLocked("")
		return
	}
	if r.peerNext != "" && pin != r.peerNextFrom {
		r.dropPeerNextLocked("the configured peer certificate changed")
	}
}

// dropPeerNextLocked forgets the rotated pin and its file; why, when set, is logged.
func (r *Replicator) dropPeerNextLocked(why string) {
	if why != "" {
		r.o.Log.Warn("ha replicator: the peer's rotated pair certificate is no longer trusted", "fingerprint", r.peerNext, "why", why)
	}
	r.peerNext, r.peerNextFrom = "", ""
	os.Remove(r.peerNextPath())
}

// PinRotated says the peer moved to a certificate this box's peer-certificate doesn't name yet,
// which a commit should: empty when there's nothing to do.
func (r *Replicator) PinRotated() string {
	pin := r.settings().pin
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clearPeerNextLocked(pin)
	if r.peerNext == "" {
		return ""
	}
	return "the peer renewed its pair certificate: commit peer-certificate=" + r.peerNext + " here. It's trusted until then, as the peer announced it over the pinned connection"
}

// keepDivergedLocked keeps a diverged old primary's shared tree, which the promoted peer doesn't
// have, as a file on the state dataset before anything replaces it: settings/ha.md's exportable
// branch. Commits are never merged automatically; the file is there to read and re-apply by hand.
// One file per shared tree, named by revision and hash, so a box that stays diverged writes once.
func (r *Replicator) keepDivergedLocked(rev int, hash string, c *schema.Config) string {
	dir := filepath.Join(r.o.Dir, "diverged")
	path := filepath.Join(dir, fmt.Sprintf("rev%d-%s.json", rev, hash[:12]))
	if _, err := os.Stat(path); err == nil {
		return path
	}
	sh, _ := schemaha.Split(r.o.Registry, c)
	data, err := json.Marshal(map[string]any{"revision": rev, "epoch": r.st.Epoch, "peer-epoch": r.peer.Epoch, "kept": r.o.Now().UTC(), "shared": sh})
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err == nil {
		err = os.WriteFile(path, data, 0o600)
	}
	if err != nil {
		r.o.Log.Error("ha replicator: a diverged box's config can't be kept", "err", err)
		return ""
	}
	r.o.Log.Warn("ha replicator: this box diverged from the promoted peer; its shared config is kept", "path", path)
	pruneDiverged(dir, path, maxDivergedKept, r.o.Log)
	return path
}

// maxDivergedKept is how many of a diverged box's kept configs stay: a box that commits for as long as it
// stays diverged would otherwise write a whole shared tree for each commit (A-3445).
const maxDivergedKept = 5

// pruneDiverged removes all but the newest keep files in dir, by modification time, never the one just
// written.
func pruneDiverged(dir, just string, keep int, log *slog.Logger) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type kept struct {
		path string
		at   time.Time
	}
	var files []kept
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.HasPrefix(e.Name(), "rev") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if fi, err := e.Info(); err == nil {
			files = append(files, kept{filepath.Join(dir, e.Name()), fi.ModTime()})
		}
	}
	if len(files) <= keep {
		return
	}
	sort.Slice(files, func(i, j int) bool {
		if !files[i].at.Equal(files[j].at) {
			return files[i].at.After(files[j].at)
		}
		return files[i].path > files[j].path
	})
	for _, f := range files[keep:] {
		if f.path == just {
			continue
		}
		if err := os.Remove(f.path); err != nil {
			log.Warn("ha replicator: an old kept config can't be removed", "path", f.path, "err", err)
		}
	}
}
