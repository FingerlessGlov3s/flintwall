package image

import (
	"archive/tar"
	"bytes"
	"io"
	"math"
	"strings"
	"testing"
)

const cfgJSON = `{"architecture":"amd64","os":"linux","config":{"User":"nobody","Env":["A=1"],"Entrypoint":["/e"],"Cmd":["c"],"WorkingDir":"/w","ExposedPorts":{"80/tcp":{},"53/udp":{}}},"rootfs":{"type":"layers","diff_ids":["sha256:00"]}}`

func manifest(layers string) []byte {
	return []byte(`{"schemaVersion":2,"mediaType":"` + OCIManifest + `","config":{"mediaType":"` + OCIConfig + `","digest":"` + Digest([]byte(cfgJSON)) + `","size":10},"layers":[` + layers + `]}`)
}

func lyr(mt, extra string) string {
	return `{"mediaType":"` + mt + `","digest":"sha256:` + strings.Repeat("ab", 32) + `","size":100` + extra + `}`
}

func TestKind(t *testing.T) {
	for _, c := range []struct {
		body, ct, want string
	}{
		{string(manifest(lyr("application/vnd.oci.image.layer.v1.tar+gzip", ""))), "", OCIManifest},
		{`{"schemaVersion":2,"mediaType":"` + OCIIndex + `","manifests":[]}`, OCIIndex, OCIIndex},
		{`{"schemaVersion":2,"manifests":[]}`, DockerList, DockerList},
		{`{"schemaVersion":2,"manifests":[]}`, "", OCIIndex},
	} {
		got, err := Kind([]byte(c.body), c.ct)
		if err != nil || got != c.want {
			t.Errorf("%s: %s %v", c.body[:40], got, err)
		}
	}
	for name, c := range map[string][2]string{
		"schema 1":     {`{"schemaVersion":1,"name":"x"}`, ""},
		"disagreeing":  {string(manifest(lyr("application/vnd.oci.image.layer.v1.tar", ""))), OCIIndex},
		"both":         {`{"schemaVersion":2,"mediaType":"` + OCIIndex + `","manifests":[],"layers":[]}`, ""},
		"unknown type": {`{"schemaVersion":2,"mediaType":"application/x-other"}`, ""},
		"not json":     {`<html>`, ""},
	} {
		if _, err := Kind([]byte(c[0]), c[1]); err == nil {
			t.Errorf("%s taken", name)
		}
	}
}

func TestParseManifest(t *testing.T) {
	m, err := ParseManifest(manifest(lyr("application/vnd.oci.image.layer.v1.tar+zstd", "") + "," + lyr(DockerGzipLayer, "")))
	if err != nil || len(m.Layers) != 2 || m.Size() != 210 {
		t.Fatalf("%v %d", err, m.Size())
	}
	for name, b := range map[string][]byte{
		"foreign urls":      manifest(lyr("application/vnd.oci.image.layer.v1.tar+gzip", `,"urls":["https://elsewhere.example/blob"]`)),
		"non-distributable": manifest(lyr("application/vnd.oci.image.layer.nondistributable.v1.tar+gzip", "")),
		"no layers":         manifest(""),
		"other config":      []byte(`{"schemaVersion":2,"config":{"mediaType":"application/vnd.example.sbom","digest":"sha256:00","size":1},"layers":[` + lyr("application/vnd.oci.image.layer.v1.tar", "") + `]}`),
	} {
		if _, err := ParseManifest(b); err == nil {
			t.Errorf("%s taken", name)
		}
	}
}

const DockerGzipLayer = "application/vnd.docker.image.rootfs.diff.tar.gzip"

func TestPick(t *testing.T) {
	ix := Index{Manifests: []Descriptor{
		{MediaType: OCIManifest, Digest: "sha256:arm", Platform: &Platform{OS: "linux", Architecture: "arm64"}},
		{MediaType: OCIManifest, Digest: "sha256:amd", Platform: &Platform{OS: "linux", Architecture: "amd64"}},
	}}
	d, err := Pick(ix)
	if err != nil || d.Digest != "sha256:amd" {
		t.Errorf("%v %v", d, err)
	}
	if _, err := Pick(Index{Manifests: ix.Manifests[:1]}); err == nil || !strings.Contains(err.Error(), "E-CT-12") {
		t.Errorf("no amd64: %v", err)
	}
}

func TestParseConfig(t *testing.T) {
	c, err := ParseConfig([]byte(cfgJSON))
	if err != nil || c.Run.User != "nobody" || strings.Join(c.Run.ExposedPorts, ",") != "53/udp,80/tcp" || c.Run.WorkingDir != "/w" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := ParseConfig([]byte(strings.Replace(cfgJSON, "amd64", "arm64", 1))); err == nil {
		t.Error("an arm64 image was taken")
	}
}

func TestCheck(t *testing.T) {
	b := []byte("blob")
	if Check(b, Digest(b)) != nil || Check(append(b, 'x'), Digest(b)) == nil || Check(b, "md5:00") == nil {
		t.Error("Check")
	}
	if CheckReader(bytes.NewReader(b), Digest(b), 4) != nil {
		t.Error("CheckReader on the right blob")
	}
	if CheckReader(bytes.NewReader(b), Digest(b), 3) == nil || CheckReader(bytes.NewReader([]byte("blox")), Digest(b), 4) == nil {
		t.Error("CheckReader took a wrong blob or size")
	}
}

func layoutTar(t *testing.T, extra map[string]string) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	blob := []byte(cfgJSON)
	files := map[string]string{
		"oci-layout": `{"imageLayoutVersion":"1.0.0"}`,
		"index.json": `{"schemaVersion":2,"manifests":[{"mediaType":"` + OCIManifest + `","digest":"sha256:00","size":1}]}`,
		"blobs/sha256/" + strings.TrimPrefix(Digest(blob), "sha256:"): string(blob),
	}
	for k, v := range extra {
		files[k] = v
	}
	for _, name := range []string{"oci-layout", "index.json"} {
		w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[name]))})
		w.Write([]byte(files[name]))
	}
	for k, v := range files {
		if k == "oci-layout" || k == "index.json" {
			continue
		}
		w.WriteHeader(&tar.Header{Name: k, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(v))})
		w.Write([]byte(v))
	}
	w.Close()
	return b.Bytes()
}

func TestLayout(t *testing.T) {
	data := layoutTar(t, nil)
	l, err := OpenLayout(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Blob(Digest([]byte(cfgJSON)), MaxConfig)
	if err != nil || string(b) != cfgJSON {
		t.Fatalf("blob: %v", err)
	}
	if len(l.Index.Manifests) != 1 {
		t.Error("index")
	}
	for name, extra := range map[string]map[string]string{
		"a stray file":  {"etc/passwd": "x"},
		"a bad version": {"oci-layout": `{"imageLayoutVersion":"2"}`},
		"a bad name":    {"blobs/sha256/../../x": "x"},
	} {
		d := layoutTar(t, extra)
		if _, err := OpenLayout(bytes.NewReader(d), int64(len(d))); err == nil {
			t.Errorf("%s taken", name)
		}
	}
	// A blob whose content isn't its name is refused when read.
	d := layoutTar(t, map[string]string{"blobs/sha256/" + strings.Repeat("0", 64): "not this"})
	l, _ = OpenLayout(bytes.NewReader(d), int64(len(d)))
	if _, err := l.Blob("sha256:"+strings.Repeat("0", 64), 100); err == nil {
		t.Error("a blob that isn't its digest was read")
	}
}

// A layout tarred with tar -C dir -cf x.tar . starts with "./", and its directories with ./: the
// lab's first load was refused at "./". Another directory is still refused, as the control.
func TestLayoutWithItsTopDirectory(t *testing.T) {
	data := layoutTar(t, nil)
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, d := range []string{"./", "./blobs/", "./blobs/sha256/"} {
		w.WriteHeader(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: 0o755})
	}
	w.Flush()
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		body, _ := io.ReadAll(tr)
		h.Name = "./" + h.Name
		w.WriteHeader(h)
		w.Write(body)
	}
	w.Close()
	if _, err := OpenLayout(bytes.NewReader(b.Bytes()), int64(b.Len())); err != nil {
		t.Errorf("a layout with ./: %v", err)
	}
	var c bytes.Buffer
	w = tar.NewWriter(&c)
	w.WriteHeader(&tar.Header{Name: "./etc/", Typeflag: tar.TypeDir, Mode: 0o755})
	w.Close()
	d := append(c.Bytes()[:c.Len()-1024], data...)
	if _, err := OpenLayout(bytes.NewReader(d), int64(len(d))); err == nil {
		t.Error("control: another directory was taken")
	}
}

// A-813: the config's size wasn't checked and the total wasn't summed with
// a check, so a negative config size, or two layers near 2^62, made the total small and
// max-image-size passed. Each is refused, and Size fails closed on what ParseManifest would refuse.
// The control: the well-formed manifest beside them parses, with its size right.
func TestManifestSizesCantBeatTheLimit(t *testing.T) {
	cfg := func(size string) string {
		return `{"schemaVersion":2,"mediaType":"` + OCIManifest + `","config":{"mediaType":"` + OCIConfig + `","digest":"` + Digest([]byte(cfgJSON)) + `","size":` + size + `},"layers":[`
	}
	big := `{"mediaType":"` + DockerGzipLayer + `","digest":"sha256:` + strings.Repeat("ab", 32) + `","size":4611686018427387904}`
	for name, b := range map[string]string{
		"negative config":      cfg("-4611686018427387904") + lyr(DockerGzipLayer, "") + `]}`,
		"config of -1":         cfg("-1") + lyr(DockerGzipLayer, "") + `]}`,
		"no config size":       cfg("0") + lyr(DockerGzipLayer, "") + `]}`,
		"config over 8 MiB":    cfg("8388609") + lyr(DockerGzipLayer, "") + `]}`,
		"two layers of 2^62":   cfg("10") + big + "," + big + `]}`,
		"negative layer":       cfg("10") + lyr(DockerGzipLayer, "") + "," + `{"mediaType":"` + DockerGzipLayer + `","digest":"sha256:` + strings.Repeat("cd", 32) + `","size":-200}]}`,
		"a layer past 2^63-11": cfg("10") + `{"mediaType":"` + DockerGzipLayer + `","digest":"sha256:` + strings.Repeat("ab", 32) + `","size":9223372036854775800}]}`,
	} {
		m, err := ParseManifest([]byte(b))
		if err == nil {
			t.Errorf("%s taken, size %d", name, m.Size())
		}
	}
	// Size itself, on a manifest that never went through ParseManifest.
	for name, m := range map[string]Manifest{
		"negative config": {Config: Descriptor{Size: -1 << 62}, Layers: []Descriptor{{Size: 100}}},
		"wrapping layers": {Config: Descriptor{Size: 10}, Layers: []Descriptor{{Size: 1 << 62}, {Size: 1 << 62}}},
	} {
		if m.Size() != math.MaxInt64 {
			t.Errorf("%s: Size %d, not the most", name, m.Size())
		}
	}
	m, err := ParseManifest([]byte(cfg("10") + lyr(DockerGzipLayer, "") + `]}`))
	if err != nil || m.Size() != 110 {
		t.Errorf("control: %v, size %d", err, m.Size())
	}
}
