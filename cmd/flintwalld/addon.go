package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/addon/apisock"
	"flintwall.org/flintwall/internal/addon/events"
	"flintwall.org/flintwall/internal/addon/host"
	"flintwall.org/flintwall/internal/addon/pkg"
	addonrun "flintwall.org/flintwall/internal/addon/run"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/compile/nft"
	addonrecon "flintwall.org/flintwall/internal/recon/addon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/sign"
)

var (
	addonHelper  = flag.String("addon-helper", "/usr/libexec/flintwall/fw-addon-run", "the addon sandbox's init")
	addonCgroup  = flag.String("addon-cgroup", "/sys/fs/cgroup/flintwall.addon", "the cgroup addons run under")
	addonKeys    = flag.String("addon-keys", "/usr/share/flintwall/addon/keys", "the image's addon signing keys, one minisign public key file each")
	addonPkgDS   = flag.String("addon-pkg-dataset", "zroot/data/addon-pkg", "where addon packages are kept")
	addonDataDS  = flag.String("addon-data-dataset", "zroot/data/addon", "where addons' data datasets are made")
	addonUpload  = flag.String("addon-upload-dir", "", "where an addon's package is put to install it. Empty is upload/addon under the root; the image names a directory of the state dataset, as the root is the per-version config")
	restartNote  = flag.String("restart-note", "", "a file the core writes a line to just before it ends itself by design (to load an addon's objects), which the image's run-core reads, so that restart is run again there, said as information and not counted against the supervisor's respawn limit. Empty writes none")
	addonPingGID = flag.Int("addon-ping-gid", 2999, "the group ping_group_range lets addons that may ping use")
)

// addons is the core's addon side: the store, read before the registry so installed addons'
// objects are in it from boot step 3 (audit, wrong item 4), and the runner.
type addons struct {
	host    *host.Host
	runner  *addonrun.Runner
	objects []*schema.Object
	root    string
	log     *slog.Logger
	// platform is the image's version, for a manifest's min-platform.
	platform string
	// restart ends the core so its service starts it again with the new registry (A-666). Set once
	// the daemon's context exists.
	restart func()
	engine  *atomic.Pointer[commit.Engine]
	sockMu  sync.Mutex
	sock    *apisock.Server
	// board holds what triggers' addon-event actions sent each addon.
	board events.Board
	// webhooks is the triggers' queue, which addons' notify uses too (A-717), once it exists.
	whMu     sync.Mutex
	webhooks apisock.Webhooks
}

func openAddons(root string, log *slog.Logger) (*addons, error) {
	h, err := host.Open(filepath.Join(root, "addon"), host.ZFSCmd{}, host.Datasets{Pkg: *addonPkgDS, Data: *addonDataDS}, time.Now)
	if err != nil {
		return nil, err
	}
	objs, err := h.Objects()
	if err != nil {
		return nil, err
	}
	a := &addons{host: h, objects: objs, root: root, log: log}
	a.runner = addonrun.New(addonrun.Options{Host: h, Helper: *addonHelper, CgroupRoot: *addonCgroup, PingGID: *addonPingGID, Log: log,
		Socket: a.socket, CloseSocket: a.closeSocket, Settle: func(ctx context.Context) {
			if a.engine != nil {
				if e := a.engine.Load(); e != nil {
					e.WaitIdle(ctx)
				}
			}
		}})
	return a, nil
}

// socket makes an addon's API socket, before each start.
func (a *addons) socket(name string) (string, error) {
	a.sockMu.Lock()
	s := a.sock
	a.sockMu.Unlock()
	if s == nil {
		return "", errors.New("the engine isn't running yet")
	}
	rec, ok := a.host.Get(name)
	if !ok {
		return "", errors.New(name + " isn't installed")
	}
	return s.Socket(name, rec.UID, rec.Parsed())
}

// closeSocket closes an addon's API socket when it is stopped.
func (a *addons) closeSocket(name string) {
	a.sockMu.Lock()
	s := a.sock
	a.sockMu.Unlock()
	if s != nil {
		s.Close(name)
	}
}

// nets is every installed addon's uid with what it may reach, for the firewall: an addon with no
// row, or a disabled one, has no zones, so its uid reaches nothing but the resolver (A-336).
func (a *addons) nets(c *schema.Config) []nft.AddonNet {
	var out []nft.AddonNet
	for _, rec := range a.host.Installed() {
		m := rec.Parsed()
		n := nft.AddonNet{Name: rec.Name, UID: rec.UID, Local: m.Capabilities.Network.Local, Ping: m.Capabilities.Network.Ping}
		for _, o := range m.Capabilities.Network.Outbound {
			n.Outbound = append(n.Outbound, o.Ports...)
		}
		for _, l := range m.Capabilities.Network.Listen {
			n.Listen = append(n.Listen, fmt.Sprintf("%s/%d", l.Proto, l.Port))
		}
		addonGrants(c, &n)
		out = append(out, n)
	}
	return out
}

// projectKeys reads the image's keys. None is no error: an image without them trusts only the
// operator's keys, and the project's addons need allow-unsigned or an operator key.
func projectKeys(dir string, log *slog.Logger) []pkg.TrustedKey {
	ents, _ := os.ReadDir(dir)
	var out []pkg.TrustedKey
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			log.Error("addon key", "file", e.Name(), "error", err)
			continue
		}
		k, err := sign.ParsePublicKey(string(b))
		if err != nil {
			log.Error("addon key", "file", e.Name(), "error", err)
			continue
		}
		out = append(out, pkg.TrustedKey{Key: k, Project: true})
	}
	return out
}

func (a *addons) subsystem(engine *atomic.Pointer[commit.Engine]) *addonrecon.Subsystem {
	a.engine = engine
	return addonrecon.New(addonrecon.Options{
		Host: a.host, Runner: a.runner, ProjectKeys: projectKeys(*addonKeys, a.log), Platform: a.platform,
		UploadDir: addonUploadDir(a.root),
		ClearOwner: func(ctx context.Context, owner string) error {
			if _, err := engine.Load().ManagedClearOwner(ctx, commit.System, owner); err != nil {
				return err
			}
			// The ports it set on services handed to it go too (A-710).
			return engine.Load().AddonClearServicePorts(ctx, owner)
		},
		OwnerRecords:  func(owner string) []string { return engine.Load().ManagedOwnerRecords(owner) },
		WritesRefused: func(name string) int64 { return engine.Load().AddonWritesRefused(name) },
		Logs: func(ctx context.Context, q map[string]string) ([]map[string]any, error) {
			return engine.Load().ViewRows(ctx, commit.SystemReader, system.LogPath, q)
		},
		SchemaChanged: func() {
			a.log.Warn("an addon's objects changed: the control plane restarts to load them. The kernel is left as it is")
			if a.restart != nil {
				go func() { time.Sleep(time.Second); a.saveBeforeRestart(); noteRestart(a.log); a.restart() }()
			}
		},
	})
}

// addonGrants fills in what the operator granted an addon on its /system/addon row: nothing unless
// the row is there and enabled.
func addonGrants(c *schema.Config, n *nft.AddonNet) {
	for _, r := range c.Rows(system.AddonPath) {
		if r.Get("name").Str() != n.Name {
			continue
		}
		if d := r.Get("disabled"); d.IsZero() || d.Bool() {
			continue
		}
		for _, z := range r.Get("outbound-zones").Items() {
			n.Zones = append(n.Zones, z.Str())
		}
		for _, z := range r.Get("listen-zones").Items() {
			n.ListenZones = append(n.ListenZones, z.Str())
		}
		for _, i := range r.Get("outbound-interfaces").Items() {
			n.Interfaces = append(n.Interfaces, i.Str())
		}
	}
}

// addonRunner is the part of the addon runner a snapshot restore needs.
type addonRunner interface {
	Running() map[string]addonrecon.Want
	Run(ctx context.Context, name string, w addonrecon.Want) error
	Stop(ctx context.Context, name string) error
}

// restoreHooks stop and start an addon around the rollback of its data (the snapshot restore). Start
// runs it again with the settings it ran with, and is a no-op for one that was not running. A
// container is stopped if it was running and started again after, its root and volumes rolled back
// together by the snapshot subsystem (A-1744).
type restoreHooks struct {
	r    addonRunner
	mu   sync.Mutex
	held map[string]addonrecon.Want
	// ct stops and starts a container around its rollback, or is nil with no container manager.
	ct func() containerRestore
	// ctHeld are the containers this stopped, which are started again.
	ctHeld map[string]bool
}

// containerRestore is the container subsystem's part of a restore.
type containerRestore interface {
	StopForRestore(ctx context.Context, name string) (wasActive bool, err error)
	StartAfterRestore(ctx context.Context, name string) error
}

func (h *restoreHooks) stop(ctx context.Context, kind, name string) error {
	if kind == "container" {
		if h.ct == nil || h.ct() == nil {
			return errors.New("the container manager is not running, so no container can be stopped for a restore")
		}
		was, err := h.ct().StopForRestore(ctx, name)
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.ctHeld == nil {
			h.ctHeld = map[string]bool{}
		}
		h.ctHeld[name] = was
		return err
	}
	if kind != "addon" {
		return fmt.Errorf("restoring a %s's datasets is not supported yet", kind)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if w, ok := h.r.Running()[name]; ok {
		if h.held == nil {
			h.held = map[string]addonrecon.Want{}
		}
		h.held[name] = w
	}
	return h.r.Stop(ctx, name)
}

func (h *restoreHooks) start(ctx context.Context, kind, name string) error {
	if kind == "container" {
		h.mu.Lock()
		was := h.ctHeld[name]
		delete(h.ctHeld, name)
		h.mu.Unlock()
		if !was || h.ct == nil || h.ct() == nil {
			return nil
		}
		return h.ct().StartAfterRestore(ctx, name)
	}
	h.mu.Lock()
	w, ok := h.held[name]
	delete(h.held, name)
	h.mu.Unlock()
	if kind != "addon" || !ok {
		return nil
	}
	return h.r.Run(ctx, name, w)
}

// addonUploadDir is where packages are read from: the flag's, else upload/addon under the root.
func addonUploadDir(root string) string {
	if *addonUpload != "" {
		return *addonUpload
	}
	return filepath.Join(root, "upload", "addon")
}

// saveBeforeRestart keeps the web sessions across the planned restart and tells the event socket it is coming
// (A-3501). A failure is said, and costs the web users a login, as a crash would.
func (a *addons) saveBeforeRestart() {
	if a.engine == nil {
		return
	}
	e := a.engine.Load()
	if e == nil {
		return
	}
	if err := e.SaveWebSessions(); err != nil {
		a.log.Warn("web sessions were not kept across the restart, so web users log in again", "error", err)
	}
	e.Publish("control-plane.restart", "an addon's objects changed")
}

// noteRestart leaves the note run-core reads: the core is about to end itself on purpose. It is
// best-effort; without it the exit is taken for a fault, as any other.
func noteRestart(log *slog.Logger) {
	if *restartNote == "" {
		return
	}
	if err := os.WriteFile(*restartNote, []byte("an addon's objects changed, so the control plane loads them\n"), 0o600); err != nil {
		log.Warn("the restart's note could not be written, so the exit will be taken for a fault", "file", *restartNote, "error", err)
	}
}

// registryOf is the registry the daemon starts with: the core's objects and those of the installed addons.
// An addon whose record or manifest can't be read, whose objects can't be built or whose objects the
// registry refuses is set aside, and the paths under it are carried, so its config rows stay in every
// revision, unread, until it is repaired. The alarm for each is raised by the addon
// subsystem, from the host.
func registryOf(h *host.Host) (*schema.Registry, error) {
	objs, err := h.Objects()
	if err != nil {
		return nil, err
	}
	reg, err := all.RegistryWith(objs)
	if err != nil {
		// Some addon's objects are refused: find which, by adding them one addon at a time.
		var keep []*schema.Object
		for _, rec := range h.Installed() {
			one, oerr := h.ObjectsOf(rec.Name)
			if oerr != nil {
				h.SetAside(rec.Name, "its objects can't be built: "+oerr.Error())
				continue
			}
			if _, terr := all.RegistryWith(append(slices.Clone(keep), one...)); terr != nil {
				h.SetAside(rec.Name, "its objects are refused: "+terr.Error())
				continue
			}
			keep = append(keep, one...)
		}
		if reg, err = all.RegistryWith(keep); err != nil {
			return nil, err
		}
	}
	for _, u := range h.Unreadable() {
		reg.Carry("/addon/" + u.Name)
	}
	return reg, nil
}
