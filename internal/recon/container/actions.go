package container

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
	fw "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
)

// Staged is a row an action writes into the caller's candidate: added, or with ID, set. An action
// never changes config by itself, so what it wrote is in the preview and the commit (A-696).
type Staged struct {
	Path   string         `json:"path"`
	ID     string         `json:"id,omitempty"`
	Fields map[string]any `json:"fields"`
}

// stage writes rows into the candidate the action names, through the engine's own staging, as the
// certificate actions do.
func stage(env *recon.ActionEnv, cand string, rows []Staged) ([]map[string]string, error) {
	if cand == "" {
		return nil, recon.BadArg("candidate", "E-CT-79", "this action writes rows into a candidate: give its candidate")
	}
	if env == nil || env.Stage == nil || env.StageSet == nil {
		return nil, fmt.Errorf("no candidate to stage in")
	}
	var out []map[string]string
	for _, r := range rows {
		var err error
		if r.ID != "" {
			err = env.StageSet(cand, r.Path, r.ID, r.Fields)
		} else {
			err = env.Stage(cand, r.Path, r.Fields)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, map[string]string{"path": r.Path, "id": r.ID})
	}
	return out, nil
}

// PublishRows are what a container's publish writes into the candidate (A-402): for each family it
// has an address in, a dest-nat to it, on the box's own addresses only, and a rule from the zone it's
// reached from to the container's zone, both commented with its name. They're ordinary rows from
// then on, added at the end, and the preview shows them before anything opens.
func PublishRows(cfg *schema.Config, row schema.Row, args map[string]any) ([]Staged, error) {
	name := row.Get("name").Str()
	proto, _ := args["protocol"].(string)
	port := toInt(args["port"])
	ext := toInt(args["external-port"])
	if ext == 0 {
		ext = port
	}
	fam, _ := args["family"].(string)
	if fam == "" {
		fam = "both"
	}
	from, _ := args["from-zone"].(string)
	for _, m := range []struct {
		arg  string
		have bool
	}{{"protocol", proto != ""}, {"port", port != 0}, {"from-zone", from != ""}} {
		if !m.have {
			return nil, recon.BadArg(m.arg, "E-CT-80", "publish needs protocol, port and from-zone")
		}
	}
	_, br, ok := ct.NetworkBridge(cfg, row)
	if !ok {
		return nil, recon.Refused("E-CT-81", "container %s has no network to publish on", name)
	}
	zone, _ := fw.ZoneOf(cfg, br)
	ids := map[string]string{}
	for id, n := range fw.ZoneNames(cfg) {
		ids[n] = id
	}
	if ids[from] == "" || ids[zone] == "" {
		return nil, recon.BadArg("from-zone", "E-CT-82", "zone %q or %q isn't a /firewall/zone", from, zone)
	}
	v4, v6 := ct.Addresses(cfg, row)
	var addrs []netip.Addr
	if v4.IsValid() && fam != "ipv6" {
		addrs = append(addrs, v4)
	}
	if len(v6) > 0 && fam != "ipv4" {
		if a6, err := netip.ParseAddr(row.Get("address6").Str()); err == nil && ct.HostPart(a6) {
			return nil, recon.Refused("E-CT-83", "container %s's address6 follows a prefix: publish it by hand with a dynamic-ipv6-host alias", name)
		}
		addrs = append(addrs, v6[0])
	}
	if len(addrs) == 0 {
		return nil, recon.BadArg("family", "E-CT-84", "container %s has no address of family %s", name, fam)
	}
	comment := fmt.Sprintf("publish %s %s/%d", name, proto, port)
	var out []Staged
	for _, a := range addrs {
		f := "ipv4"
		if a.Is6() {
			f = "ipv6"
		}
		out = append(out,
			Staged{Path: fw.NATPath, Fields: map[string]any{"name": fmt.Sprintf("publish-%s-%d-%s", name, port, f[2:]),
				"family": f, "action": "dest-nat", "protocol": []any{proto}, "dst-port": []any{fmt.Sprint(ext)}, "dst-address-type": "local",
				"to-addresses": a.String(), "to-ports": fmt.Sprint(port), "comment": comment}},
			Staged{Path: fw.RulePath, Fields: map[string]any{"name": fmt.Sprintf("publish-%s-%d-%s", name, port, f[2:]),
				"from": ids[from], "to": ids[zone], "protocol": []any{proto}, "dst-address": []any{a.String()}, "dst-port": []any{fmt.Sprint(port)},
				"action": "accept", "comment": comment}})
	}
	return out, nil
}

func toInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	}
	return 0
}

// updateRows is a container's update: its reference's tag pulled and verified, and the candidate given
// the new digest's image row and the container's image pinned to it. The digest changes only by
// commit, which the preview shows.
func (s *Subsystem) updateRows(cfg *schema.Config, row schema.Row) ([]Staged, map[string]any, error) {
	ref, ok := ct.ParseRef(row.Get("image").Str())
	if !ok {
		return nil, nil, recon.Refused("E-CT-85", "the container's image isn't a reference")
	}
	old := ref.Digest
	ref.Digest = ""
	pulled, err := s.imageAction(cfg, "pull", nil, map[string]any{"reference": ref.String()})
	if err != nil {
		return nil, nil, err
	}
	digest, _ := pulled["digest"].(string)
	out := map[string]any{"old-digest": old, "new-digest": digest}
	if digest == old {
		return nil, out, recon.Refused("E-CT-86", "the tag still names %s: nothing to update", old)
	}
	rows, _ := pulled["staged"].([]Staged)
	ref.Digest = digest
	rows = append(rows, Staged{Path: ct.Path, ID: row.ID, Fields: map[string]any{"image": ref.String()}})
	return rows, out, nil
}

// prefixCheck refuses a reference outside its registry's repository-prefix. It limits what may be
// pulled, not only which rows may be committed (A-2520): a pull outside it is refused before anything
// is downloaded.
func prefixCheck(cfg *schema.Config, ref ct.Ref) error {
	reg, ok := ct.RegistryFor(cfg, ref)
	if !ok {
		return nil // registryArgs says so
	}
	if p := ct.Get(ct.RegistryPath, reg, "repository-prefix").Str(); p != "" && !ct.UnderPrefix(ref.Repository, p) {
		return recon.BadArg("reference", "E-CT-30", "%s isn't under registry %s's repository-prefix %s", ref.Repository, reg.Get("name").Str(), p)
	}
	return nil
}

// registryArgs is a registry row as the manager takes it, its password resolved.
func (s *Subsystem) registryArgs(cfg *schema.Config, ref ct.Ref) (map[string]any, error) {
	reg, ok := ct.RegistryFor(cfg, ref)
	if !ok {
		return nil, recon.BadArg("reference", "E-CT-30", "%s isn't a /container/registry host", ref.Host)
	}
	g := func(n string) schema.Value { return ct.Get(ct.RegistryPath, reg, n) }
	out := map[string]any{"host": g("host").Str(), "username": g("username").Str(), "signature-policy": g("signature-policy").Str(),
		"pull-timeout": durNanos(g("pull-timeout")), "max-image-size": g("max-image-size").Int(), "max-unpacked-size": g("max-unpacked-size").Int(),
		"fetch-memory-max": g("fetch-memory-max").Int()}
	var keys, hosts []string
	for _, v := range g("trusted-key").Items() {
		keys = append(keys, v.Str())
	}
	for _, v := range g("auth-hosts").Items() {
		hosts = append(hosts, v.Str())
	}
	out["trusted-key"], out["auth-hosts"] = keys, hosts
	if p := g("password").Str(); p != "" {
		v, err := s.o.Secrets.Get(p)
		if err != nil {
			return nil, err
		}
		out["password"] = base64.StdEncoding.EncodeToString(v)
	}
	// A registry's own CA. Never the system bundle in its place: on the lab nothing gave the PEM,
	// and a set ca-certificate was dropped without a word.
	if pem := g("ca-pem").Str(); pem != "" {
		out["ca-pem"] = pem
	} else if id := g("ca-certificate").Str(); id != "" {
		pem := ""
		if s.o.CAPEM != nil {
			pem = s.o.CAPEM(cfg, id)
		} else if row, ok := cfg.Row("/system/certificate", id); ok {
			pem = system.TrustedPEM(row)
		}
		if pem == "" {
			return nil, recon.Refused("E-CT-87", "registry %s: its ca-certificate is disabled, isn't a trusted row, or has no certificate to trust yet", g("name").Str())
		}
		out["ca-pem"] = pem
	}
	return out, nil
}

// registryWait is how long the core waits for a request that talks to a registry: the row's
// pull-timeout, which the manager enforces, and a margin for the answer to come back.
func registryWait(ra map[string]any) time.Duration {
	ns, _ := ra["pull-timeout"].(int64)
	return time.Duration(ns) + 30*time.Second
}

// pullWait is that for a pull or a load, which may first queue for one of the two slots (A-824)
// for up to a pull-timeout, and then run for one.
func pullWait(ra map[string]any) time.Duration {
	ns, _ := ra["pull-timeout"].(int64)
	return 2*time.Duration(ns) + 30*time.Second
}

// netHint adds what a network failure from the fetch child may mean: its traffic is the box's own
// output, as flintwall-ctr, which a rule can drop.
func netHint(err error) error {
	if err == nil {
		return nil
	}
	if m := err.Error(); strings.Contains(m, "dial tcp") || strings.Contains(m, "i/o timeout") || strings.Contains(m, "connection refused") {
		return fmt.Errorf("%w: a refused or silent connection may be the output chain dropping flintwall-ctr's traffic", err)
	}
	return err
}

func durNanos(v schema.Value) int64 {
	d, _ := schema.ParseDuration(v.Str())
	return int64(d)
}

// imageAction is pull, load, verify and remove on /container/image. pull and load write the row
// into the candidate (A-685), and a commit then names an image the store holds.
func (s *Subsystem) imageAction(cfg *schema.Config, name string, row *schema.EffRow, args map[string]any) (map[string]any, error) {
	if !s.o.OS.ManagerRunning() {
		return nil, recon.Unavailable("E-CT-88", "the container manager isn't running: enable the component and a container first")
	}
	switch name {
	case "pull", "load":
		refText, _ := args["reference"].(string)
		ref, ok := ct.ParseRef(refText)
		if !ok {
			return nil, recon.BadArg("reference", "E-CT-31", "not a full reference")
		}
		if err := prefixCheck(cfg, ref); err != nil {
			return nil, err
		}
		ra, err := s.registryArgs(cfg, ref)
		if err != nil {
			return nil, err
		}
		var file string
		if name == "load" {
			if file, err = s.uploaded(args["file"]); err != nil {
				return nil, err
			}
		}
		resp, err := s.o.Manager.Call(ctl.Request{Op: name, Args: map[string]any{"registry": ra, "reference": refText, "file": file}, Wait: pullWait(ra)})
		if name == "pull" {
			s.noteRegistry(ref.Host, err, "")
		}
		s.noteImage(referenceOf(ref), err)
		if err != nil {
			return nil, netHint(err)
		}
		var rec struct {
			Digest    string `json:"digest"`
			Signature string `json:"signature-state"`
			SignedBy  string `json:"signed-by"`
		}
		if err := json.Unmarshal(resp.Result, &rec); err != nil {
			return nil, err
		}
		reference := ref.Host + "/" + ref.Repository
		if ref.Tag != "" {
			reference += ":" + ref.Tag
		}
		source := "registry"
		if name == "load" {
			source = "upload"
		}
		out := map[string]any{"digest": rec.Digest, "signature-state": rec.Signature, "signed-by": rec.SignedBy}
		for _, r := range cfg.Rows(ct.ImagePath) {
			if r.Get("digest").Str() == rec.Digest {
				return out, nil // already a row: nothing to add
			}
		}
		out["staged"] = []Staged{{Path: ct.ImagePath, Fields: map[string]any{"digest": rec.Digest, "reference": reference, "source": source}}}
		return out, nil
	case "remove", "verify":
		if row == nil {
			return nil, fmt.Errorf("%s needs an image", name)
		}
		digest := row.Get("digest").Str()
		if name == "remove" {
			for _, c := range cfg.Rows(ct.Path) {
				if strings.HasSuffix(c.Get("image").Str(), "@"+digest) {
					return nil, recon.Refused("E-CT-89", "container %s uses it", c.Get("name").Str())
				}
			}
		}
		ref, _ := ct.ParseRef(row.Get("reference").Str())
		ra, err := s.registryArgs(cfg, ref)
		if err != nil && name == "verify" {
			return nil, err
		}
		resp, err := s.o.Manager.Call(ctl.Request{Op: name, Args: map[string]any{"digest": digest, "registry": ra, "reference": row.Get("reference").Str() + "@" + digest}, Wait: registryWait(ra)})
		if name == "verify" {
			s.noteRegistry(ref.Host, err, "")
			s.noteImage(row.Get("reference").Str(), err)
		}
		if err != nil {
			return nil, netHint(err)
		}
		var res map[string]any
		json.Unmarshal(resp.Result, &res)
		return res, nil
	}
	return nil, recon.ErrNoAction
}
