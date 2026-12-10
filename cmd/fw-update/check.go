package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
)

// runCheck is `fw-update check`: fetch the signed index from the sources given, keep it, and print
// what's on offer as JSON (status: available, index, last check). It installs nothing (D-17). The
// core passes /system/update's settings as flags. The proxy's password is read from a file, never
// an argument, since arguments show in the process list. It prints the result even when the check
// failed, then returns the error, so the caller has both.
func runCheck(ctx context.Context, u *box.Updater, a []string, out io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	var srcs multi
	fs.Var(&srcs, "source", "a source URL (repeat; 1 to 8, tried in order, the newest valid index wins)")
	channel := fs.String("channel", "testing", "testing, stable or off")
	ca := fs.String("source-ca", "", "a PEM file: a CA the sources' certificates may chain to, beside the system's")
	proxy := fs.String("proxy", "", "an HTTP proxy URL, reached by CONNECT")
	pwFile := fs.String("proxy-password-file", "", "a file holding the proxy's password")
	skip := fs.String("skip", "", "a version not to offer")
	hold := fs.String("hold-below", "", "offer nothing at or above this version")
	overdue := fs.Duration("security-overdue", 14*24*time.Hour, "when a security release turns error")
	maxBytes := fs.Int64("max-bytes", fetch.MaxIndex, "the index's size cap")
	timeout := fs.Duration("timeout", 30*time.Second, "for one source")
	fetched := fs.String("fetched", "", "a file fetch-index wrote: read the sources' indexes from it instead of the network")
	indexFile := fs.String("index-file", "", "a staged index.json, with index.json.minisig beside it, read in place of the network (an offline box)")
	if err := fs.Parse(a); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: fw-update check -source <url> [-source <url>...] [-channel c] [-source-ca f] [-proxy url] [-proxy-password-file f] [-skip v] [-hold-below v]")
	}
	cfg := fetch.Config{Sources: srcs, Proxy: *proxy, MaxBytes: *maxBytes, Timeout: *timeout}
	if *ca != "" {
		b, err := os.ReadFile(*ca)
		if err != nil {
			return fmt.Errorf("source-ca: %w", err)
		}
		cfg.SourceCA = b
	}
	if *indexFile != "" {
		if *fetched != "" || len(srcs) > 0 {
			return errors.New("-index-file stands for the sources and the fetch: give neither with it")
		}
		fd, src, err := fetch.ReadIndexFile(*indexFile)
		if err != nil {
			return err
		}
		cfg.Fetched, cfg.Sources = fd, []string{src}
	}
	if *fetched != "" {
		fd, err := fetch.ReadFetched(*fetched)
		if err != nil {
			return err
		}
		cfg.Fetched = fd
	}
	if *pwFile != "" {
		b, err := os.ReadFile(*pwFile)
		if err != nil {
			return fmt.Errorf("proxy-password-file: %w", err)
		}
		cfg.ProxyPassword = strings.TrimRight(string(b), "\r\n")
	}
	img, err := u.P.Image()
	if err != nil {
		return fmt.Errorf("what this box runs: %w", err)
	}
	floor, err := u.P.Floor()
	if err != nil {
		// The floor fails closed (A-810): a damaged one means no check can say what's installable.
		return err
	}
	set, walkErr, err := u.P.Trust()
	if err != nil {
		return err
	}
	res := fetch.Check(ctx, cfg, set, fetch.Store{Dir: u.P.State}, fetch.Settings{
		Channel: *channel, Skip: *skip, HoldBelow: *hold, Version: img.Version, Arch: u.Arch, Floor: floor,
	}, u.Now(), *overdue)
	if walkErr != nil {
		res.Warnings = append(res.Warnings, "the key chain stopped: "+walkErr.Error())
	}
	if err := printJSON(out, res); err != nil {
		return err
	}
	return res.Err()
}
