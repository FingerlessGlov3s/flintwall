package container

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// KernelReader is an OS that can read what the kernel shows of a bridge and of the box's nft tables: the
// containers' status shows what is there, not what config says.
type KernelReader interface {
	// BridgeState is a bridge's MTU and addresses, link-local included; false when it isn't there.
	BridgeState(bridge string) (mtu int, addrs []netip.Prefix, ok bool)
	// ForeignTables are the nft tables on the box that Flintwall doesn't own, as "family name"; false when
	// they could not be read.
	ForeignTables() ([]string, bool)
}

// infoTTL is how long the manager's info is kept: a status read of a list of rows asks for it once for all.
const infoTTL = 5 * time.Second

type infoCache struct {
	mu sync.Mutex
	at time.Time
	v  ctl.Info
	ok bool
}

// info is what the manager reads of the pool and the store, read again when it is older than infoTTL.
func (s *Subsystem) info() (ctl.Info, bool) {
	if !s.o.OS.ManagerRunning() {
		return ctl.Info{}, false
	}
	s.ic.mu.Lock()
	defer s.ic.mu.Unlock()
	if now := s.now(); s.ic.ok && now.Sub(s.ic.at) < infoTTL && !now.Before(s.ic.at) {
		return s.ic.v, true
	}
	resp, err := s.o.Manager.Call(ctl.Request{Op: "info"})
	s.ic.at = s.now()
	s.ic.ok = false
	if err != nil {
		return ctl.Info{}, false
	}
	var in ctl.Info
	if json.Unmarshal(resp.Result, &in) != nil {
		return ctl.Info{}, false
	}
	s.ic.v, s.ic.ok = in, true
	return in, true
}

// tracking is what the core has seen of each registry and image on its own calls to the manager: the manager
// keeps nothing of a call but its answer.
type tracking struct {
	mu     sync.Mutex
	reg    map[string]regSeen // by registry host
	imgErr map[string]string  // by the reference the image row carries
}

type regSeen struct {
	contact time.Time
	err     string
	limit   string
}

// noteRegistry records how a call to a registry went: reached it, or what failed.
func (s *Subsystem) noteRegistry(host string, err error, limit string) {
	if host == "" {
		return
	}
	s.trk.mu.Lock()
	defer s.trk.mu.Unlock()
	if s.trk.reg == nil {
		s.trk.reg = map[string]regSeen{}
	}
	r := s.trk.reg[host]
	if err != nil {
		r.err = err.Error()
	} else {
		r.contact, r.err = s.now(), ""
		if limit != "" {
			r.limit = limit
		}
	}
	s.trk.reg[host] = r
}

// noteImage records the last failure of a pull, load or check of an image, and clears it when one works.
func (s *Subsystem) noteImage(reference string, err error) {
	s.trk.mu.Lock()
	defer s.trk.mu.Unlock()
	if s.trk.imgErr == nil {
		s.trk.imgErr = map[string]string{}
	}
	if err != nil {
		s.trk.imgErr[reference] = err.Error()
	} else {
		delete(s.trk.imgErr, reference)
	}
}

// referenceOf is the reference an image row carries for a reference: host/repository[:tag].
func referenceOf(ref ct.Ref) string {
	r := ref.Host + "/" + ref.Repository
	if ref.Tag != "" {
		r += ":" + ref.Tag
	}
	return r
}

// settingsInfo fills the fields of /container/settings that come from the manager and the kernel.
func (s *Subsystem) settingsInfo(out map[string]any) {
	if in, ok := s.info(); ok {
		if in.CrunVersion != "" {
			out["crun-version"] = in.CrunVersion
		}
		out["pool-used"] = in.PoolUsed
		out["seccomp-profile-hash"] = in.SeccompHash
	}
	if s.o.OS.ManagerRunning() {
		if resp, err := s.o.Manager.Call(ctl.Request{Op: "orphans"}); err == nil {
			var l []string
			json.Unmarshal(resp.Result, &l)
			if l == nil {
				l = []string{}
			}
			out["orphan-datasets"] = l
		}
	}
	if s.o.OS.ManagerRunning() {
		if resp, err := s.o.Manager.Call(ctl.Request{Op: "status"}); err == nil {
			l := []string{}
			for _, st := range resp.Statuses {
				l = append(l, st.RemovingDatasets...)
			}
			out["pending-removal-datasets"] = l
		}
	}
	if k, ok := s.o.OS.(KernelReader); ok {
		if t, ok := k.ForeignTables(); ok {
			out["foreign-nft-table"] = t
		}
	}
}

// containerExtra fills the fields of a container's status that come from its config, the manager's store and
// the kernel.
func (s *Subsystem) containerExtra(out map[string]any, row schema.EffRow, digest string) {
	cfg := row.Effective().Config
	raw, _ := cfg.Row(ct.Path, row.ID)
	if n, br, ok := ct.NetworkBridge(cfg, raw); ok {
		out["network-name"] = n.Get("name").Str()
		if z, ok := fw.ZoneOf(cfg, br); ok {
			out["zone"] = z
		}
	}
	if in, ok := s.info(); ok {
		if v, ok := in.Used["ct/"+row.ID+"/root"]; ok {
			out["root-used"] = v
		}
		if ii, ok := in.Images[digest]; ok && ii.State == "ready" {
			out["image-signature"] = ii.Signature
		}
	}
}

// netStatus reads a container's own network from its init's /proc files: the addresses on eth0, and its
// counters. Never from config: this is the kernel's view of the container's namespace.
func netStatus(out map[string]any, proc func(pid int, file string) string, pid int) {
	if dev := proc(pid, "net/dev"); dev != "" {
		if rx, tx, ok := ifaceBytes(dev, "eth0"); ok {
			out["rx-bytes"], out["tx-bytes"] = rx, tx
		}
	}
	if v4 := fibLocal(proc(pid, "net/fib_trie")); len(v4) > 0 {
		out["address"] = strings.Join(v4, " ")
	}
	if v6 := ifInet6(proc(pid, "net/if_inet6"), "eth0"); len(v6) > 0 {
		out["address6"] = strings.Join(v6, " ")
	}
}

// ifaceBytes reads one interface's received and transmitted bytes from /proc/net/dev.
func ifaceBytes(text, name string) (rx, tx int64, ok bool) {
	for _, l := range strings.Split(text, "\n") {
		n, rest, found := strings.Cut(l, ":")
		if !found || strings.TrimSpace(n) != name {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			return 0, 0, false
		}
		r, err1 := strconv.ParseInt(f[0], 10, 64)
		t, err2 := strconv.ParseInt(f[8], 10, 64)
		return r, t, err1 == nil && err2 == nil
	}
	return 0, 0, false
}

// fibLocal lists the IPv4 addresses a namespace holds as local, from /proc/net/fib_trie: each address's line is
// followed by a "/32 host LOCAL" line, and the loopback and broadcast entries are not addresses of an interface.
func fibLocal(text string) []string {
	var out []string
	var last string
	inLocal := false
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "Local:"):
			inLocal = true
		case strings.HasPrefix(l, "Main:"):
			inLocal = false
		case !inLocal:
		case strings.HasPrefix(t, "|-- "):
			last = strings.TrimPrefix(t, "|-- ")
		case strings.HasPrefix(t, "/32 host LOCAL") && last != "":
			if a, err := netip.ParseAddr(last); err == nil && !a.IsLoopback() && !slices.Contains(out, last) {
				out = append(out, last)
			}
		}
	}
	return out
}

// ifInet6 lists an interface's IPv6 addresses from /proc/net/if_inet6, with the prefix length, link-local
// ones included: the kernel's list of what the container answers to.
func ifInet6(text, name string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) != 6 || f[5] != name || len(f[0]) != 32 {
			continue
		}
		var b [16]byte
		ok := true
		for i := 0; i < 16; i++ {
			v, err := strconv.ParseUint(f[0][2*i:2*i+2], 16, 8)
			if err != nil {
				ok = false
				break
			}
			b[i] = byte(v)
		}
		plen, err := strconv.ParseUint(f[2], 16, 8)
		if !ok || err != nil {
			continue
		}
		out = append(out, fmt.Sprintf("%s/%d", netip.AddrFrom16(b), plen))
	}
	return out
}

// networkStatus is a /container/network row's: the bridge's zone and addresses, and what is attached.
func (s *Subsystem) networkStatus(row schema.EffRow) map[string]any {
	out := map[string]any{}
	cfg := row.Effective().Config
	br := row.Get("interface").Str()
	if z, ok := fw.ZoneOf(cfg, br); ok {
		out["zone"] = z
	}
	if k, ok := s.o.OS.(KernelReader); ok {
		if mtu, addrs, ok := k.BridgeState(br); ok {
			out["mtu-effective"] = mtu
			v4, v6 := []string{}, []string{}
			for _, a := range addrs {
				if a.Addr().Is4() {
					v4 = append(v4, a.String())
				} else {
					v6 = append(v6, a.String())
				}
			}
			out["gateway"], out["gateway6"] = v4, v6
		}
	}
	attached := []map[string]any{}
	statuses := map[string]ctl.Status{}
	if s.o.OS.ManagerRunning() {
		if resp, err := s.o.Manager.Call(ctl.Request{Op: "status"}); err == nil {
			for _, st := range resp.Statuses {
				statuses[st.ID] = st
			}
		}
	}
	for _, c := range cfg.Rows(ct.Path) {
		if c.Get("network").Str() != row.ID {
			continue
		}
		st, ok := statuses[c.ID]
		if !ok || st.HostEnd == "" || st.State == "stopped" || st.State == "disabled" {
			continue
		}
		v4, v6 := ct.Addresses(cfg, c)
		var addrs []string
		if v4.IsValid() {
			addrs = append(addrs, v4.String())
		}
		for _, a := range v6 {
			addrs = append(addrs, a.String())
		}
		attached = append(attached, map[string]any{"name": c.Get("name").Str(), "host-end": st.HostEnd, "addresses": addrs})
	}
	out["attached"] = attached
	return out
}

// imageStatus is a /container/image row's, from the manager's store.
func (s *Subsystem) imageStatus(row schema.EffRow) map[string]any {
	out := map[string]any{}
	cfg := row.Effective().Config
	digest := row.Get("digest").Str()
	s.trk.mu.Lock()
	if e := s.trk.imgErr[row.Get("reference").Str()]; e != "" {
		out["last-error"] = e
	}
	s.trk.mu.Unlock()
	users := []string{}
	for _, c := range cfg.Rows(ct.Path) {
		if strings.HasSuffix(c.Get("image").Str(), "@"+digest) {
			users = append(users, c.Get("name").Str())
		}
	}
	slices.Sort(users)
	out["used-by"] = users
	in, ok := s.info()
	if !ok {
		return out
	}
	ii, found := in.Images[digest]
	if !found {
		out["state"] = "missing"
		return out
	}
	out["state"] = ii.State
	if ii.State != "ready" {
		return out
	}
	out["platform-digest"], out["size"], out["unpacked-size"] = ii.PlatformDigest, ii.Size, ii.Unpacked
	out["size-on-disk"] = in.Used["image/"+strings.TrimPrefix(digest, "sha256:")]
	out["architecture"] = ii.Architecture
	out["signature-state"], out["signed-by"] = ii.Signature, ii.SignedBy
	if !ii.PulledAt.IsZero() {
		out["pulled-at"] = ii.PulledAt
	}
	out["xattrs-dropped"] = ii.Dropped
	out["image-config"] = ii.Config
	return out
}

// mountStatus is a /container/mount row's: its dataset and what it uses.
func (s *Subsystem) mountStatus(row schema.EffRow) map[string]any {
	out := map[string]any{}
	if row.Get("type").Str() != "dataset" {
		return out
	}
	in, ok := s.info()
	if !ok || in.Pool == "" {
		return out
	}
	rel := "ct/" + row.Get("container").Str() + "/vol/" + row.ID
	out["dataset"] = in.Pool + "/" + rel
	if used, ok := in.Used[rel]; ok {
		out["used"] = used
		if q := row.Get("quota").Int(); q > 0 {
			out["quota-used-percent"] = used * 100 / q
		}
	}
	return out
}

// envStatus says whether a secret is held: the reference is in the row, and the value is there to be sent.
func (s *Subsystem) envStatus(row schema.EffRow) map[string]any {
	ref := row.Get("secret").Str()
	if ref == "" {
		return map[string]any{"secret-is-set": false}
	}
	_, err := s.o.Secrets.Get(ref)
	return map[string]any{"secret-is-set": err == nil}
}

// registryStatus is a /container/registry row's: what its fingerprints are, and what the core has seen.
func (s *Subsystem) registryStatus(row schema.EffRow) map[string]any {
	out := map[string]any{}
	prints := []string{}
	for _, v := range row.Get("trusted-key").Items() {
		if f := ct.KeyFingerprint(v.Str()); f != "" {
			prints = append(prints, f)
		}
	}
	out["key-fingerprints"] = prints
	set := false
	if ref := row.Get("password").Str(); ref != "" {
		_, err := s.o.Secrets.Get(ref)
		set = err == nil
	}
	out["password-is-set"] = set
	s.trk.mu.Lock()
	defer s.trk.mu.Unlock()
	if r, ok := s.trk.reg[row.Get("host").Str()]; ok {
		if !r.contact.IsZero() {
			out["last-contact"] = r.contact
		}
		if r.err != "" {
			out["last-error"] = r.err
		}
		if r.limit != "" {
			out["pull-limit"] = r.limit
		}
	}
	return out
}

// imageAlerts are the containers whose image no longer meets their registry's signature policy as it is now: it
// is tightened after the pull, or a key is removed, and the image is already in the store. The
// manager refuses to start such an image; this says so before a restart finds it.
func (s *Subsystem) imageAlerts(cfg *schema.Config) []alertRow {
	if cfg == nil {
		return nil
	}
	var need []schema.Row
	for _, c := range cfg.Rows(ct.Path) {
		if c.Get("disabled").Bool() {
			continue
		}
		if ref, ok := ct.ParseRef(c.Get("image").Str()); ok {
			if reg, ok := ct.RegistryFor(cfg, ref); ok && ct.Get(ct.RegistryPath, reg, "signature-policy").Str() == "require" {
				need = append(need, c)
			}
		}
	}
	if len(need) == 0 {
		return nil
	}
	in, ok := s.info()
	if !ok {
		return nil
	}
	var out []alertRow
	for _, c := range need {
		ref, _ := ct.ParseRef(c.Get("image").Str())
		reg, _ := ct.RegistryFor(cfg, ref)
		var keys []string
		for _, v := range ct.Get(ct.RegistryPath, reg, "trusted-key").Items() {
			keys = append(keys, ct.KeyFingerprint(v.Str()))
		}
		ii, found := in.Images[ref.Digest]
		if !found || ii.State != "ready" {
			continue // missing is its own state
		}
		if err := ct.AdmitSignature("require", keys, ii.Signature, ii.SignedBy); err != nil {
			out = append(out, alertRow{id: c.ID, name: c.Get("name").Str(), why: err.Error()})
		}
	}
	return out
}

type alertRow struct{ id, name, why string }

// foreignTables reads `nft list tables`, whose lines are "table <family> <name>".
func foreignTables(text string) []string {
	out := []string{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "table" && !strings.HasPrefix(f[2], "flintwall") {
			out = append(out, f[1]+" "+f[2])
		}
	}
	return out
}
