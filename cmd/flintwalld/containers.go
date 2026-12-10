package main

import (
	"context"
	"os"
	"path/filepath"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/container/component"
	"flintwall.org/flintwall/internal/container/ctl"
	ctrecon "flintwall.org/flintwall/internal/recon/container"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// newContainers is the containers subsystem. With no component installed it does nothing, and the
// base image holds none of the container runtime (A-680).
func newContainers(root, upload, run, dataset, usernsFile, cgroup, nsDir, version, nft string, secrets *store.Secrets, held func(*schema.Effective, string) bool) *ctrecon.Subsystem {
	if version == "" {
		version = "0.0.0"
	}
	if upload == "" {
		upload = filepath.Join(root, "upload", "container")
	}
	return ctrecon.New(ctrecon.Options{
		OS: &ctrecon.LinuxOS{State: filepath.Join(root, "container"), ComponentDS: dataset + "/component",
			Mountpoint: run + "-component", Run: run, Nft: nft, Pool: dataset, UsernsFile: usernsFile, CgroupParent: cgroup, NSDir: nsDir},
		Manager:  ctl.Client{Path: filepath.Join(run, "manager.sock")},
		Secrets:  secrets,
		HeldByHA: held,
		Core:     version,
		Pool:     dataset,
		Keys:     func() []component.PublicKey { return componentKeys(componentKeyDir) },
		// install, update and load name a file uploaded here: the state dataset's on the image (A-1881).
		UploadDir: upload,
		// auto's health waits and reverted digests, kept across a core restart (A-699).
		UpdatesFile: filepath.Join(root, "container", "updates.json"),
	})
}

// componentKeyDir holds the minisign public keys the image trusts to sign the component: the
// project's, and in a lab image the lab's.
const componentKeyDir = "/usr/share/flintwall/keys/component"

func componentKeys(dir string) []component.PublicKey {
	files, _ := filepath.Glob(filepath.Join(dir, "*.pub"))
	var out []component.PublicKey
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if k, err := component.ParsePublicKey(string(b)); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// containerCommits is update-policy=auto's way to commit: as the system, through a candidate of its
// own, and, but for a revert, only while no operator has a candidate open, safe mode held or a
// confirm pending.
type containerCommits struct{ e *commit.Engine }

func (c containerCommits) Quiet() string { return c.e.Quiet() }

func (c containerCommits) Commit(ctx context.Context, rows []ctrecon.Staged, message string, whenQuiet bool) error {
	sys := make([]commit.SystemRow, len(rows))
	for i, r := range rows {
		sys[i] = commit.SystemRow{Path: r.Path, ID: r.ID, Fields: r.Fields}
	}
	_, err := c.e.SystemCommit(ctx, "container-update", sys, message, whenQuiet)
	return err
}
