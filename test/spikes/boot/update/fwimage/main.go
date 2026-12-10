// fwimage makes and checks signed update files, and rewrites a ZFSBootMenu EFI's command line.
//
// The file format is deliberately dull, so nothing has to be parsed before the signature is checked:
//
//	offset 0     64 bytes    ed25519 signature over the next 4096 bytes
//	offset 64    4096 bytes  manifest: key=value lines, padded with NUL
//	offset 4160  the rest    payload: a tar
//
// verify reads two fixed-size blocks, checks the signature, and only then looks at the manifest. The
// manifest gives the payload's hash, which is checked before the tar is opened by anything.
//
//	fwimage keygen <private-out> <public-out>
//	fwimage pack <private> <version> <payload.tar> <out.fwi>
//	fwimage verify <public> <file.fwi>     prints the manifest, exits 1 if anything is wrong
//	fwimage efi-cmdline <in.efi> <out.efi> <text...>
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	sigSize      = ed25519.SignatureSize
	manifestSize = 4096
	headerSize   = sigSize + manifestSize
)

func main() {
	err := errors.New("usage: fwimage keygen|pack|verify|efi-cmdline ...")
	if len(os.Args) > 1 {
		switch a := os.Args[2:]; {
		case os.Args[1] == "keygen" && len(a) == 2:
			err = keygen(a[0], a[1])
		case os.Args[1] == "pack" && len(a) == 4:
			err = pack(a[0], a[1], a[2], a[3])
		case os.Args[1] == "verify" && len(a) == 2:
			err = verify(a[0], a[1])
		case os.Args[1] == "efi-cmdline" && len(a) >= 3:
			err = efiCmdline(a[0], a[1], strings.Join(a[2:], " "))
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fwimage:", err)
		os.Exit(1)
	}
}

func keygen(privPath, pubPath string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(privPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return err
	}
	return os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644)
}

func readHexKey(path string, size int) ([]byte, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(key) != size {
		return nil, fmt.Errorf("%s: not a %d-byte hex key", path, size)
	}
	return key, nil
}

func pack(privPath, version, payloadPath, outPath string) error {
	priv, err := readHexKey(privPath, ed25519.PrivateKeySize)
	if err != nil {
		return err
	}
	payload, err := os.Open(payloadPath)
	if err != nil {
		return err
	}
	defer payload.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, payload)
	if err != nil {
		return err
	}
	text := fmt.Sprintf("version=%s\npayload_size=%d\npayload_sha256=%x\n", version, size, hash.Sum(nil))
	manifest := make([]byte, manifestSize)
	copy(manifest, text)
	sig := ed25519.Sign(priv, manifest)

	out, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := out.Write(append(sig, manifest...)); err != nil {
		return err
	}
	if _, err := payload.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err = io.Copy(out, payload)
	return err
}

func verify(pubPath, path string) error {
	pub, err := readHexKey(pubPath, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	header := make([]byte, headerSize)
	if _, err := io.ReadFull(file, header); err != nil {
		return fmt.Errorf("too short: %w", err)
	}
	manifest := header[sigSize:]
	if !ed25519.Verify(pub, manifest, header[:sigSize]) {
		return errors.New("signature does not match")
	}
	// From here on, the manifest is trusted.
	fields := map[string]string{}
	for _, line := range strings.Split(string(bytes.TrimRight(manifest, "\x00")), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[k] = v
		}
	}
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return err
	}
	if fmt.Sprint(size) != fields["payload_size"] {
		return fmt.Errorf("payload is %d bytes, manifest says %s", size, fields["payload_size"])
	}
	if hex.EncodeToString(hash.Sum(nil)) != fields["payload_sha256"] {
		return errors.New("payload hash does not match")
	}
	fmt.Print(string(bytes.TrimRight(manifest, "\x00")))
	return nil
}

// efiCmdline writes a new text into the .cmdline section of a unified kernel image, in place, padding
// with spaces. The section has to be big enough already, so the build pads it. No PE layout changes,
// so this needs no objcopy on the box.
func efiCmdline(inPath, outPath, text string) error {
	image, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	file, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return err
	}
	section := file.Section(".cmdline")
	if section == nil {
		return errors.New("no .cmdline section")
	}
	size := int(section.VirtualSize)
	if len(text) > size {
		return fmt.Errorf("command line is %d bytes, section holds %d", len(text), size)
	}
	start := int(section.Offset)
	copy(image[start:start+size], text+strings.Repeat(" ", size-len(text)))
	return os.WriteFile(outPath, image, 0o755)
}
