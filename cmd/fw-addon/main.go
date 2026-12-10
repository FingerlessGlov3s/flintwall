// Command fw-addon builds and checks addon packages. It runs where addons are built, never on a
// box: the box reads packages through /system/addon install.
//
//	fw-addon keygen -o <name>                 writes <name>.key (secret, 0600) and <name>.pub
//	fw-addon pack -key <file> -o <out> <dir>  signs and packs <dir>, which holds manifest.json
//	fw-addon pack -unsigned -o <out> <dir>    packs with no signature
//	fw-addon verify -pub <file> [-publisher p] <file.fwa>
//	fw-addon inspect <file.fwa>               the index and manifest, checking nothing
package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/termsafe"
	"flintwall.org/flintwall/internal/update/sign"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "fw-addon:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: fw-addon keygen|pack|verify|inspect ...")
	}
	fl := flag.NewFlagSet(args[0], flag.ContinueOnError)
	o := fl.String("o", "", "output")
	key := fl.String("key", "", "secret key file")
	pub := fl.String("pub", "", "public key file")
	publisher := fl.String("publisher", "", "the publisher the key may sign for, if not the project's")
	unsigned := fl.Bool("unsigned", false, "pack with no signature")
	if err := fl.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "keygen":
		if *o == "" {
			return errors.New("keygen needs -o <name>")
		}
		k, err := sign.Generate()
		if err != nil {
			return err
		}
		if err := os.WriteFile(*o+".key", []byte(k.File()), 0o600); err != nil {
			return err
		}
		return os.WriteFile(*o+".pub", []byte(k.Public().File()), 0o644)
	case "pack":
		if fl.NArg() != 1 || *o == "" || (*key == "") == !*unsigned {
			return errors.New("pack needs -o <out>, one of -key <file> or -unsigned, and a directory")
		}
		var sk *sign.SecretKey
		if *key != "" {
			b, err := os.ReadFile(*key)
			if err != nil {
				return err
			}
			k, err := sign.ParseSecretKey(string(b))
			if err != nil {
				return err
			}
			sk = &k
		}
		b, err := packDir(fl.Arg(0), sk)
		if err != nil {
			return err
		}
		return os.WriteFile(*o, b, 0o644)
	case "verify":
		if fl.NArg() != 1 || *pub == "" {
			return errors.New("verify needs -pub <file> and a package")
		}
		b, err := os.ReadFile(*pub)
		if err != nil {
			return err
		}
		k, err := sign.ParsePublicKey(string(b))
		if err != nil {
			return err
		}
		tk := pkg.TrustedKey{Key: k, Project: *publisher == ""}
		if *publisher != "" {
			tk.Publishers = []string{*publisher}
		}
		f, err := os.Open(fl.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		p, err := pkg.Read(f, pkg.Options{Trust: &pkg.Trust{Keys: []pkg.TrustedKey{tk}}})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "good: %s/%s %s, signed by %s, %d files\n", p.Index.Publisher, p.Index.Name, p.Index.Version, p.Signer.KeyID, len(p.Index.Entries))
		for _, it := range p.Manifest.Capabilities.Items() {
			fmt.Fprintln(out, "  asks for:", it)
		}
		fmt.Fprintln(out, "  approval hash:", p.ApprovalHash(), "(what approve= takes on a box that trusts this key)")
		return nil
	case "inspect":
		if fl.NArg() != 1 {
			return errors.New("inspect needs a package")
		}
		return inspect(fl.Arg(0), out)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// packDir packs a directory: files under bin/ are 0755, the rest 0644. Nothing else about the
// directory's own modes or owners goes in.
func packDir(dir string, k *sign.SecretKey) ([]byte, error) {
	mb, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	m, err := manifest.Parse(mb)
	if err != nil {
		return nil, err
	}
	files := map[string]pkg.File{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: only plain files can be packed", p)
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		mode := int64(0o644)
		if strings.HasPrefix(rel, "bin/") {
			mode = 0o755
		}
		files[rel] = pkg.File{Data: b, Mode: mode}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pkg.Pack(m, files, k)
}

func inspect(file string, out io.Writer) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	// A package from anywhere: its text is shown, not obeyed.
	out = termsafe.Writer{W: out}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch h.Name {
		case "INDEX", "INDEX.minisig":
			b, _ := io.ReadAll(io.LimitReader(tr, 64<<10))
			fmt.Fprintf(out, "== %s\n%s\n", h.Name, b)
		case "manifest.json":
			b, _ := io.ReadAll(io.LimitReader(tr, 1<<20))
			var v any
			if json.Unmarshal(b, &v) == nil {
				var buf bytes.Buffer
				json.Indent(&buf, b, "", "  ")
				b = buf.Bytes()
			}
			fmt.Fprintf(out, "== manifest.json\n%s\n", b)
		default:
			fmt.Fprintf(out, "%s %d %04o\n", h.Name, h.Size, h.Mode)
		}
	}
}
