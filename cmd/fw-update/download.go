package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
)

// progressFile is the download's progress, in its directory, which the core reads for status.
const progressFile = "progress.json"

// networkFlags are the flags the two unprivileged network commands share.
type networkFlags struct {
	srcs    multi
	ca      *string
	proxy   *string
	pwFile  *string
	timeout *time.Duration
}

func addNetworkFlags(fs *flag.FlagSet) *networkFlags {
	n := &networkFlags{}
	fs.Var(&n.srcs, "source", "a source URL (repeat; tried in order)")
	n.ca = fs.String("source-ca", "", "a PEM file: a CA the sources' certificates may chain to, beside the system's")
	n.proxy = fs.String("proxy", "", "an HTTP proxy URL, reached by CONNECT")
	n.pwFile = fs.String("proxy-password-file", "", "a file holding the proxy's password")
	n.timeout = fs.Duration("timeout", 30*time.Second, "for one source")
	return n
}

func (n *networkFlags) config() (fetch.Config, error) {
	cfg := fetch.Config{Sources: n.srcs, Proxy: *n.proxy, Timeout: *n.timeout, Control: fetch.MarkCS1}
	if *n.ca != "" {
		b, err := os.ReadFile(*n.ca)
		if err != nil {
			return cfg, fmt.Errorf("source-ca: %w", err)
		}
		cfg.SourceCA = b
	}
	if *n.pwFile != "" {
		b, err := os.ReadFile(*n.pwFile)
		if err != nil {
			return cfg, fmt.Errorf("proxy-password-file: %w", err)
		}
		cfg.ProxyPassword = strings.TrimRight(string(b), "\r\n")
	}
	return cfg, nil
}

// runDownload is `fw-update download`: fetch one release file named by an index entry (its flags)
// into -dir, resuming by range, never taking more than the entry's size, checking its SHA-256, at
// -rate bits a second and marked CS1. It needs no privilege and takes none: the core runs it as the
// updater's own user, so nothing the network sends reaches a root process, and an output rule for
// that user governs every byte (A-1394). It never opens the file as a release; root's install does
// that, after the hash.
func runDownload(ctx context.Context, a []string, out io.Writer) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	nf := addNetworkFlags(fs)
	dir := fs.String("dir", "", "the download directory: the partial file and the finished one are kept here")
	rate := fs.Int64("rate", 0, "download-rate in bits a second; 0 is unlimited")
	var e fetch.Entry
	fs.StringVar(&e.File, "file", "", "the index entry's file name")
	fs.StringVar(&e.SHA256, "sha256", "", "the index entry's SHA-256")
	fs.Int64Var(&e.Size, "size", 0, "the index entry's size in bytes")
	fs.StringVar(&e.Version, "version", "", "the index entry's version, for progress")
	fs.StringVar(&e.Channel, "channel", "", "the index entry's channel")
	stall := fs.Duration("stall", time.Minute, "give a source up after this long without a byte")
	if err := fs.Parse(a); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dir == "" {
		return errors.New("usage: fw-update download -dir <dir> -file <name> -size <n> -sha256 <hex> -source <url>... [-rate bps] [-source-ca f] [-proxy url] [-proxy-password-file f]")
	}
	cfg, err := nf.config()
	if err != nil {
		return err
	}
	dc := fetch.DownloadConfig{Config: cfg, Entry: e, Dir: *dir, RateBps: *rate, Stall: *stall}
	dc.Progress = func(p fetch.Progress) { _ = writeProgress(*dir, p) }
	res, err := fetch.Download(ctx, dc)
	if err != nil {
		return err
	}
	return printJSON(out, res)
}

// runFetchIndex is `fw-update fetch-index`: the network half of a check, as the updater's own user.
// It prints each source's index and signature (or why the source failed) as JSON; root's
// `fw-update check -fetched <file>` verifies them and decides.
func runFetchIndex(ctx context.Context, a []string, out io.Writer) error {
	fs := flag.NewFlagSet("fetch-index", flag.ContinueOnError)
	nf := addNetworkFlags(fs)
	maxBytes := fs.Int64("max-bytes", fetch.MaxIndex, "the index's size cap")
	if err := fs.Parse(a); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: fw-update fetch-index -source <url>... [-source-ca f] [-proxy url] [-proxy-password-file f]")
	}
	cfg, err := nf.config()
	if err != nil {
		return err
	}
	cfg.MaxBytes = *maxBytes
	f, err := fetch.FetchIndexes(ctx, cfg)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(f)
}

// writeProgress replaces progress.json whole, so a reader never sees half of it.
func writeProgress(dir string, p fetch.Progress) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+progressFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, progressFile))
}

// verifyHeader is `fw-update verify -header <file>`: the fixed part of a release still being uploaded.
// It prints the signer and manifest once the file holds its whole header, and "short" before.
func verifyHeader(u *box.Updater, path string, out io.Writer) error {
	h, complete, err := u.VerifyHeader(path)
	if err != nil {
		return err
	}
	if !complete {
		return printJSON(out, map[string]any{"complete": false})
	}
	return printJSON(out, map[string]any{"complete": true, "signer": h.Signer.Public.ID.String() + " (" + h.Signer.Source + ")", "version": h.Manifest.Version, "channel": h.Manifest.Channel})
}
