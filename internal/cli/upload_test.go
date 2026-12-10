package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/update"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/update/release"
)

func uploadFixture(t *testing.T) (*fixture, string) {
	staging := t.TempDir()
	fw := func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
		switch args[0] {
		case "status":
			return []byte(`{"version":"1.0.0","state":"idle","boot-environments":[]}`), nil, nil
		case "verify":
			if len(args) == 3 && args[1] == "-header" {
				return []byte(`{"complete":true,"signer":"0123456789ABCDEF (project)","version":"1.1.0","channel":"testing"}`), nil, nil
			}
			return []byte(`{}`), nil, nil
		}
		return nil, nil, errors.New("unexpected " + args[0])
	}
	sub := update.New(update.Options{FWUpdate: "fw-update", Dir: t.TempDir(), Staging: staging, Exec: fw})
	stub := func(path string) *schema.Object {
		return &schema.Object{Path: path, Title: "Stub", Kind: schema.Collection, Key: "name", Help: "x",
			Fields: []schema.Field{{Name: "name", Type: schema.String(64), Required: true, Impact: schema.Live, Help: "x"}}}
	}
	objs := append(system.UpdateObjects(), stub(system.BackupTargetPath), stub("/routing/check"), stub("/system/certificate"))
	return newFixtureWith(t, testbox.With{Objects: objs, Subsystems: []recon.Subsystem{sub}}), staging
}

// ssh <box> /system/update upload name=f.fwi < f.fwi: standard input is sent as chunks with offsets,
// and the file lands whole. 9 MiB is three calls at 4 MiB. The control is a call that gives its data.
func TestUploadFromStandardInput(t *testing.T) {
	f, staging := uploadFixture(t)
	body := make([]byte, 9<<20)
	copy(body, release.Magic)
	binary.BigEndian.PutUint16(body[8:], release.Format)
	for i := 100; i < len(body); i += 7 {
		body[i] = byte(i)
	}
	var out, errb bytes.Buffer
	c, err := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Stdin: bytes.NewReader(body), Via: "ssh", Source: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Run("/system/update upload name=up-1.1.0-x86_64.fwi"); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	got, err := os.ReadFile(filepath.Join(staging, "up-1.1.0-x86_64.fwi"))
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("the staged file is not the input: %d bytes, %v", len(got), err)
	}
	sum := sha256.Sum256(body)
	if !strings.Contains(out.String(), hex.EncodeToString(sum[:])) || !strings.Contains(out.String(), "staged") {
		t.Errorf("the result: %s", out.String())
	}
	// Exactly 4 MiB is two calls, the second closing with nothing to add: it must still close.
	exact := body[:8<<20]
	out.Reset()
	c2, _ := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Stdin: bytes.NewReader(exact), Via: "ssh", Source: "192.0.2.10"})
	defer c2.Close()
	if err := c2.Run("/system/update upload name=exact.fwi"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(staging, "exact.fwi")); !bytes.Equal(got, exact) {
		t.Errorf("an input of exactly two chunks: %d bytes", len(got))
	}
	// Empty input is a usage error, and nothing is left.
	c3, _ := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Via: "ssh", Source: "192.0.2.10"})
	defer c3.Close()
	if err := c3.Run("/system/update upload name=empty.fwi"); err == nil || CodeOf(err) == ExitOK {
		t.Errorf("empty input: %v", err)
	}
	// Input that is not a release is refused on the first chunk, with a non-zero exit.
	c4, _ := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader("#!/bin/sh\necho hi\n"), Via: "ssh", Source: "192.0.2.10"})
	defer c4.Close()
	if err := c4.Run("/system/update upload name=script.fwi"); err == nil || CodeOf(err) == ExitOK || !strings.Contains(err.Error(), "not a release") {
		t.Errorf("a script as a release: %v", err)
	}
	if _, err := os.Stat(filepath.Join(staging, "script.fwi")); err == nil {
		t.Error("a script was staged")
	}
	// Control: data= given is a plain call and stdin is not read.
	c5, _ := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader("ignored"), Via: "ssh", Source: "192.0.2.10"})
	defer c5.Close()
	if err := c5.Run("/system/update upload name=index.json data=e30= done=yes"); err != nil {
		t.Fatalf("a call with data=: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(staging, "index.json")); string(b) != "{}" {
		t.Errorf("%q", b)
	}
}
