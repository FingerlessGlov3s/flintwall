package main

import (
	"context"
	"errors"
	"io"
	"path/filepath"

	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/usb"
)

// runUSB is `fw-update usb list` and `fw-update usb copy <dev> <name>`. It is root's: the mount is,
// and the copy goes into staging under the name it has on the stick, which usb checks.
func runUSB(ctx context.Context, u *box.Updater, s *usb.Scanner, a []string, out io.Writer) error {
	if len(a) == 0 {
		return errors.New("usage: fw-update usb list | copy <dev> <name>")
	}
	switch a[0] {
	case "list":
		vs, err := s.List(ctx)
		if err != nil {
			return err
		}
		return printJSON(out, vs)
	case "copy":
		if len(a) != 3 {
			return errors.New("usage: fw-update usb copy <dev> <name>")
		}
		n, err := s.Copy(ctx, a[1], a[2], filepath.Join(u.P.Staging, a[2]), box.MaxReleaseBytes)
		if err != nil {
			return err
		}
		return printJSON(out, map[string]any{"name": a[2], "size": n})
	}
	return errors.New("usage: fw-update usb list | copy <dev> <name>")
}
