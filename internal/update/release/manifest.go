package release

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Manifest is a release's signed description. Every field a box decides by is here, so nothing
// in the payload is read before the manifest has said what it must be.
type Manifest struct {
	Product  string // flintwall, so a container component or addon signed by the same key isn't an image
	Arch     string // x86_64
	Version  string
	Channel  string // testing or stable
	Counter  int    // the build's sequence number, in the trusted comment and the index; decides nothing on a box (A-810)
	Released time.Time

	Severity   string   // security, bugfix or feature
	Advisories []string // advisory and CVE ids
	// SecurityFloor is the oldest version this release still counts as safe, or empty for none.
	// A box keeps the highest it has committed and refuses anything older (A-810). Only a security
	// release sets it to its own version; others carry the last one forward.
	SecurityFloor string

	Alpine    string    // the branch, v3.24
	AlpineEOL time.Time // when that branch's support ends
	Kernel    string
	ZFS       string

	ZBMVersion  string
	ZBMZFS      string // the OpenZFS inside the boot menu, the older reader of the pool
	ZBMSHA256   string // the menu this release boots with, whether or not it carries one
	ZBMIncluded bool   // the payload has zfsbootmenu.efi, to replace the menu at commit
	PoolCompat  []string

	Schema       int // the config schema version
	AddonAPI     int
	AddonAPIMin  int
	ContainerAPI int

	MinPrevious   string // a box below this installs StepStone first
	SteppingStone string

	PayloadSize   int64
	PayloadSHA256 string // over the compressed bytes
	ExtractedSize int64
	ESPBytes      int64 // what a trial needs on each ESP
	MinRAM        int64 // bytes

	CmdlineAdd    []string
	CmdlineRemove []string

	SBOM           string
	SBOMSHA256     string
	LockfileSHA256 string
	Source         string // the aports commit and where the source tarballs are
	NotesSHA256    string
	KeychainSHA256 string // the header's key-chain block, so every byte of the header is covered
	BuildCommit    string

	// Extra holds fields this build doesn't know. A newer release may add some, and they're kept
	// and shown, never acted on.
	Extra map[string]string
}

// TrustedComment is what every signature on this release carries (A-340).
func (m *Manifest) TrustedComment() string {
	return fmt.Sprintf("flintwall-image product=%s version=%s channel=%s counter=%d arch=%s", m.Product, m.Version, m.Channel, m.Counter, m.Arch)
}

var (
	versionRe = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$`)
	hexRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	branchRe  = regexp.MustCompile(`^v[0-9]+\.[0-9]+$|^edge$`)
	wordRe    = regexp.MustCompile(`^[!-~]{1,128}$`)
	argRe     = regexp.MustCompile(`^[A-Za-z0-9_.:,/@%+=-]{1,128}$`)
	compatRe  = regexp.MustCompile(`^[a-z0-9.-]{1,64}$`)
	advisRe   = regexp.MustCompile(`^[A-Za-z0-9.:_-]{1,64}$`)
)

// Encode writes the manifest as key=value lines in a fixed order.
func (m *Manifest) Encode() []byte {
	var b bytes.Buffer
	put := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s=%s\n", k, v)
		}
	}
	date := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	num := func(n int64) string {
		if n == 0 {
			return ""
		}
		return strconv.FormatInt(n, 10)
	}
	put("manifest", "1")
	put("product", m.Product)
	put("arch", m.Arch)
	put("version", m.Version)
	put("channel", m.Channel)
	put("counter", strconv.Itoa(m.Counter))
	put("released", date(m.Released))
	put("severity", m.Severity)
	put("advisories", strings.Join(m.Advisories, ","))
	put("security-floor", m.SecurityFloor)
	put("alpine", m.Alpine)
	put("alpine-eol", date(m.AlpineEOL))
	put("kernel", m.Kernel)
	put("zfs", m.ZFS)
	put("zbm-version", m.ZBMVersion)
	put("zbm-zfs", m.ZBMZFS)
	put("zbm-sha256", m.ZBMSHA256)
	if m.ZBMIncluded {
		put("zbm-included", "yes")
	}
	put("pool-compat", strings.Join(m.PoolCompat, ","))
	put("schema", strconv.Itoa(m.Schema))
	put("addon-api", num(int64(m.AddonAPI)))
	put("addon-api-min", num(int64(m.AddonAPIMin)))
	put("container-api", num(int64(m.ContainerAPI)))
	put("min-previous", m.MinPrevious)
	put("stepping-stone", m.SteppingStone)
	put("payload-size", strconv.FormatInt(m.PayloadSize, 10))
	put("payload-sha256", m.PayloadSHA256)
	put("extracted-size", num(m.ExtractedSize))
	put("esp-bytes", num(m.ESPBytes))
	put("min-ram", num(m.MinRAM))
	put("cmdline-add", strings.Join(m.CmdlineAdd, " "))
	put("cmdline-remove", strings.Join(m.CmdlineRemove, " "))
	put("sbom", m.SBOM)
	put("sbom-sha256", m.SBOMSHA256)
	put("lockfile-sha256", m.LockfileSHA256)
	put("source", m.Source)
	put("notes-sha256", m.NotesSHA256)
	put("keychain-sha256", m.KeychainSHA256)
	put("build-commit", m.BuildCommit)
	keys := make([]string, 0, len(m.Extra))
	for k := range m.Extra {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		put(k, m.Extra[k])
	}
	return b.Bytes()
}

var known = []string{"manifest", "product", "arch", "version", "channel", "counter", "released", "severity", "advisories",
	"security-floor", "alpine", "alpine-eol", "kernel", "zfs", "zbm-version", "zbm-zfs", "zbm-sha256", "zbm-included", "pool-compat",
	"schema", "addon-api", "addon-api-min", "container-api", "min-previous", "stepping-stone", "payload-size",
	"payload-sha256", "extracted-size", "esp-bytes", "min-ram", "cmdline-add", "cmdline-remove", "sbom", "sbom-sha256",
	"lockfile-sha256", "source", "notes-sha256", "keychain-sha256", "build-commit"}

var required = []string{"manifest", "product", "arch", "version", "channel", "counter", "released", "severity", "alpine",
	"kernel", "zfs", "zbm-sha256", "pool-compat", "schema", "payload-size", "payload-sha256", "extracted-size", "keychain-sha256"}

// earliestRelease is the oldest "released" a manifest may carry. Flintwall didn't exist before it.
var earliestRelease = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// ParseManifest reads what Encode writes. It's only called on a block whose signature passed, but
// it's strict anyway: a field twice, a value with a control character, or a bad value is refused.
func ParseManifest(block []byte) (*Manifest, error) {
	text := string(bytes.TrimRight(block, "\x00"))
	if bytes.IndexByte([]byte(text), 0) >= 0 {
		return nil, fmt.Errorf("the manifest has a NUL inside it")
	}
	f := map[string]string{}
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" || !regexp.MustCompile(`^[a-z0-9-]{1,32}$`).MatchString(k) {
			return nil, fmt.Errorf("manifest line %d: %q isn't key=value", i+1, line)
		}
		for _, c := range v {
			if c < 0x20 || c == 0x7f {
				return nil, fmt.Errorf("manifest %s: a control character in its value", k)
			}
		}
		if _, dup := f[k]; dup {
			return nil, fmt.Errorf("manifest: %s twice", k)
		}
		f[k] = v
	}
	for _, k := range required {
		if f[k] == "" {
			return nil, fmt.Errorf("manifest: %s is missing", k)
		}
	}
	if f["manifest"] != "1" {
		return nil, fmt.Errorf("manifest version %q isn't one this build reads", f["manifest"])
	}
	m := &Manifest{Extra: map[string]string{}}
	var err error
	errf := func(k, why string) error { return fmt.Errorf("manifest %s=%q: %s", k, f[k], why) }
	m.Product, m.Arch, m.Version, m.Channel = f["product"], f["arch"], f["version"], f["channel"]
	if !versionRe.MatchString(m.Version) {
		return nil, errf("version", "isn't a version")
	}
	if m.Channel != "testing" && m.Channel != "stable" {
		return nil, errf("channel", "isn't testing or stable")
	}
	if !wordRe.MatchString(m.Product) || !wordRe.MatchString(m.Arch) {
		return nil, errf("product", "or arch has spaces or is too long")
	}
	if m.Counter, err = strconv.Atoi(f["counter"]); err != nil || m.Counter < 0 {
		return nil, errf("counter", "isn't a whole number")
	}
	if m.Released, err = time.Parse(time.RFC3339, f["released"]); err != nil {
		return nil, errf("released", "isn't an RFC 3339 time")
	}
	if m.Released.Before(earliestRelease) {
		return nil, errf("released", "is before 2020: a build with no SOURCE_DATE_EPOCH stamps 1970, which the index reads as ancient")
	}
	m.Severity = f["severity"]
	if !slices.Contains([]string{"security", "bugfix", "feature"}, m.Severity) {
		return nil, errf("severity", "isn't security, bugfix or feature")
	}
	if m.Advisories, err = list(f, "advisories", ",", advisRe); err != nil {
		return nil, err
	}
	if m.SecurityFloor = f["security-floor"]; m.SecurityFloor != "" {
		if err := CheckFloor(m.SecurityFloor, m.Version, m.Severity); err != nil {
			return nil, errf("security-floor", err.Error())
		}
	}
	m.Alpine = f["alpine"]
	if !branchRe.MatchString(m.Alpine) {
		return nil, errf("alpine", "isn't a branch such as v3.24")
	}
	if f["alpine-eol"] != "" {
		if m.AlpineEOL, err = time.Parse(time.RFC3339, f["alpine-eol"]); err != nil {
			return nil, errf("alpine-eol", "isn't an RFC 3339 time")
		}
	}
	for k, p := range map[string]*string{"kernel": &m.Kernel, "zfs": &m.ZFS, "zbm-version": &m.ZBMVersion, "zbm-zfs": &m.ZBMZFS,
		"sbom": &m.SBOM, "source": &m.Source, "build-commit": &m.BuildCommit} {
		*p = f[k]
		if *p != "" && !wordRe.MatchString(*p) {
			return nil, errf(k, "has spaces or is too long")
		}
	}
	for k, p := range map[string]*string{"zbm-sha256": &m.ZBMSHA256, "payload-sha256": &m.PayloadSHA256, "sbom-sha256": &m.SBOMSHA256,
		"lockfile-sha256": &m.LockfileSHA256, "notes-sha256": &m.NotesSHA256, "keychain-sha256": &m.KeychainSHA256} {
		*p = f[k]
		if *p != "" && !hexRe.MatchString(*p) {
			return nil, errf(k, "isn't a SHA-256 in lower-case hex")
		}
	}
	switch f["zbm-included"] {
	case "", "no":
	case "yes":
		m.ZBMIncluded = true
	default:
		return nil, errf("zbm-included", "isn't yes or no")
	}
	if m.PoolCompat, err = list(f, "pool-compat", ",", compatRe); err != nil {
		return nil, err
	}
	for k, p := range map[string]*int{"schema": &m.Schema, "addon-api": &m.AddonAPI, "addon-api-min": &m.AddonAPIMin, "container-api": &m.ContainerAPI} {
		if f[k] == "" {
			continue
		}
		if *p, err = strconv.Atoi(f[k]); err != nil || *p < 0 {
			return nil, errf(k, "isn't a whole number")
		}
	}
	for k, p := range map[string]*string{"min-previous": &m.MinPrevious, "stepping-stone": &m.SteppingStone} {
		*p = f[k]
		if *p != "" && !versionRe.MatchString(*p) {
			return nil, errf(k, "isn't a version")
		}
	}
	for k, p := range map[string]*int64{"payload-size": &m.PayloadSize, "extracted-size": &m.ExtractedSize, "esp-bytes": &m.ESPBytes, "min-ram": &m.MinRAM} {
		if f[k] == "" {
			continue
		}
		if *p, err = strconv.ParseInt(f[k], 10, 64); err != nil || *p < 0 {
			return nil, errf(k, "isn't a size in bytes")
		}
	}
	if m.PayloadSize == 0 {
		return nil, errf("payload-size", "is zero")
	}
	if m.CmdlineAdd, err = list(f, "cmdline-add", " ", argRe); err != nil {
		return nil, err
	}
	if m.CmdlineRemove, err = list(f, "cmdline-remove", " ", argRe); err != nil {
		return nil, err
	}
	for k, v := range f {
		if !slices.Contains(known, k) {
			m.Extra[k] = v
		}
	}
	return m, nil
}

func list(f map[string]string, k, sep string, re *regexp.Regexp) ([]string, error) {
	if f[k] == "" {
		return nil, nil
	}
	var out []string
	for _, v := range strings.Split(f[k], sep) {
		if !re.MatchString(v) {
			return nil, fmt.Errorf("manifest %s: %q isn't allowed", k, v)
		}
		out = append(out, v)
	}
	return out, nil
}

// CompareVersions orders two versions as the manifest writes them: numbers part by part, and a
// pre-release such as 1.4.0-rc1 before 1.4.0. It returns -1, 0 or 1.
func CompareVersions(a, b string) int {
	an, ap, _ := strings.Cut(a, "-")
	bn, bp, _ := strings.Cut(b, "-")
	as, bs := strings.Split(an, "."), strings.Split(bn, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case ap == bp:
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	return comparePre(ap, bp)
}

// comparePre orders two pre-release tags. Each dot-separated part is split into runs of digits and
// of other characters; digit runs compare as numbers (so rc2 < rc10) and other runs as text. A tag
// that is a prefix of another sorts first. Tags equal by those rules fall back to a text compare,
// so the order is total.
func comparePre(a, b string) int {
	ar, br := preRuns(a), preRuns(b)
	for i := 0; i < len(ar) && i < len(br); i++ {
		x, y := ar[i], br[i]
		xd, yd := x[0] >= '0' && x[0] <= '9', y[0] >= '0' && y[0] <= '9'
		switch {
		case xd && yd:
			xt, yt := strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(xt) != len(yt) {
				return cmpInt(len(xt), len(yt))
			}
			if xt != yt {
				return cmpInt(strings.Compare(xt, yt), 0)
			}
		case xd != yd:
			// A number sorts before text, as in semver.
			if xd {
				return -1
			}
			return 1
		case x != y:
			return cmpInt(strings.Compare(x, y), 0)
		}
	}
	if len(ar) != len(br) {
		return cmpInt(len(ar), len(br))
	}
	return cmpInt(strings.Compare(a, b), 0)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// preRuns splits a pre-release tag into runs of digits, runs of other letters, and the dots
// between parts (a dot is its own run, so "beta" sorts before "beta.1").
func preRuns(s string) []string {
	var out []string
	start := 0
	for i := 1; i <= len(s); i++ {
		if i == len(s) || kind(s[i]) != kind(s[i-1]) {
			out = append(out, s[start:i])
			start = i
		}
	}
	return out
}

func kind(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return 0
	case c == '.':
		return 1
	}
	return 2
}

// CheckFloor says whether a security floor fits the release that carries it: a version, never
// above the release's own, and equal to it only on a security release, as only a security release
// raises the floor (A-810). A release whose floor is above its own version would refuse itself.
func CheckFloor(floor, version, severity string) error {
	switch c := CompareVersions(floor, version); {
	case !versionRe.MatchString(floor):
		return fmt.Errorf("isn't a version")
	case c > 0:
		return fmt.Errorf("is above this release's own version, %s", version)
	case c == 0 && severity != "security":
		return fmt.Errorf("is this release's own version, and only a security release raises the floor; this one is %s", severity)
	}
	return nil
}

// ValidVersion says whether a version is in the form a manifest takes.
func ValidVersion(v string) bool { return versionRe.MatchString(v) }
