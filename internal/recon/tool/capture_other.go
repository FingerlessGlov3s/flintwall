//go:build !linux

package tool

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flintwall.org/flintwall/internal/recon"
	"io"
	"os"
	"os/exec"
)

type cred struct{}

func (s *Subsystem) captureCred() (*cred, error) {
	if s.o.RunAsSelf {
		s.ownerUID.Store(-1)
		return nil, nil
	}
	return nil, recon.Refused("E-CAPTURE-7", "E-CAPTURE-7: captures need Linux")
}

func (s *Subsystem) drop(*exec.Cmd, *cred) {}

func (s *Subsystem) bandwidthCred() (*cred, error) {
	if s.o.RunAsSelf {
		return nil, nil
	}
	return nil, errors.New("E-BANDWIDTH-1: the bandwidth tools need Linux")
}

func (s *Subsystem) dropPlain(*exec.Cmd, *cred) {}

func niceDown(int) {}

func freeSpace(string) (int64, error) { return 0, errors.New("free space needs Linux") }

func (s *Subsystem) owner() int { return int(s.ownerUID.Load()) }

func openNoFollow(path string, _ int) (*os.File, int64, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if !st.Mode().IsRegular() {
		return nil, 0, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	return f, st.Size(), err
}

func readFileNoFollow(path string, max int64, owner int) ([]byte, error) {
	f, size, err := openNoFollow(path, owner)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if size > max {
		return nil, errors.New("too large")
	}
	return io.ReadAll(io.LimitReader(f, max))
}

func writeFileNoFollow(path string, b []byte, _ int) error {
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	return os.WriteFile(path, b, 0o600)
}

func sha256File(f *os.File) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, 1<<62)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
