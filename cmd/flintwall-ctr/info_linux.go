//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/container/oci"
)

// info reads what status shows of the pool, the store and crun.
func (d *daemon) info() ctl.Info {
	out := ctl.Info{Pool: d.p.Pool, Used: map[string]int64{}, Images: map[string]ctl.ImageInfo{}}
	out.CrunVersion = crunVersion(d.p.Crun())
	b, _ := json.MarshalIndent(oci.Profile(nil), "", "\t")
	sum := sha256.Sum256(append(b, '\n'))
	out.SeccompHash = hex.EncodeToString(sum[:])
	datasets := map[string]bool{}
	if text, err := zfsRun("list", "-Hp", "-o", "name,used", "-t", "filesystem", "-r", d.p.Pool); err == nil {
		for _, line := range strings.Split(text, "\n") {
			f := strings.Fields(line)
			if len(f) != 2 {
				continue
			}
			n, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				continue
			}
			if f[0] == d.p.Pool {
				out.PoolUsed = n
			} else if rel, ok := strings.CutPrefix(f[0], d.p.Pool+"/"); ok {
				out.Used[rel] = n
				datasets[rel] = true
			}
		}
	}
	// Every dataset under image/ is an image: with a record it is ready, without one it is being unpacked.
	for rel := range datasets {
		hexd, ok := strings.CutPrefix(rel, "image/")
		if !ok || strings.Contains(hexd, "/") {
			continue
		}
		digest := "sha256:" + hexd
		ii := ctl.ImageInfo{State: "unpacking"}
		if rec, ok := d.image(digest); ok {
			ii = ctl.ImageInfo{State: "ready", Reference: rec.Reference, PlatformDigest: rec.PlatformDigest, Size: rec.Size, Unpacked: rec.Unpacked,
				Architecture: rec.Config.Architecture, Signature: string(rec.Signature), SignedBy: rec.SignedBy, SignatureWhy: rec.SignatureWhy,
				PulledAt: rec.PulledAt, Dropped: rec.Dropped, Config: imageConfig(rec.Config.Run)}
		}
		out.Images[digest] = ii
	}
	return out
}

func imageConfig(c oci.ImageConfig) map[string]any {
	m := map[string]any{}
	if len(c.Entrypoint) > 0 {
		m["entrypoint"] = c.Entrypoint
	}
	if len(c.Cmd) > 0 {
		m["cmd"] = c.Cmd
	}
	if c.User != "" {
		m["user"] = c.User
	}
	if len(c.ExposedPorts) > 0 {
		m["exposed-ports"] = c.ExposedPorts
	}
	return m
}

// crunVersion is the first line crun --version prints, or "" when it can't be run.
func crunVersion(crun string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, crun, "--version")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
}
