package container

import (
	"fmt"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// DatasetName is a ZFS dataset below a pool.
// DefaultPool is pool-dataset unset.
const DefaultPool = "zroot/data/container"

var DatasetName = sample(schema.Matching(200, `^[A-Za-z0-9][A-Za-z0-9_.:-]*(/[A-Za-z0-9_.:-]+)+$`, "must be a ZFS dataset below a pool, such as zroot/data/container"), "zroot/data/container")

// sample gives a string type the example generated docs and tests use.
func sample(t schema.StringType, s string) schema.StringType {
	t.Sample = s
	return t
}

// CPUs is a decimal number of CPUs, 0.01 to 1024, stored in its shortest form.
var CPUs = sample(schema.Canonical(10, func(s string) (string, error) {
	if !regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,2})?$`).MatchString(s) {
		return "", errors.New("must be a number of CPUs with at most two decimals, such as 1 or 0.5")
	}
	v, _ := strconv.ParseFloat(s, 64)
	if v < 0.01 || v > 1024 {
		return "", errors.New("must be between 0.01 and 1024 CPUs")
	}
	return strconv.FormatFloat(v, 'f', -1, 64), nil
}), "0.5")

// ParseCPUs reads a CPUs value as micro-CPUs, so 0.5 is 500000.
func ParseCPUs(s string) int64 {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return int64(v*1e6 + 0.5)
}

// CPUList is a cpuset list such as 0-1,3.
var CPUList = sample(schema.Matching(128, `^[0-9]{1,4}(-[0-9]{1,4})?(,[0-9]{1,4}(-[0-9]{1,4})?)*$`, "must be a CPU list, such as 2-3 or 0,2"), "2-3")

var (
	hostPart  = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`
	hostRE    = hostPart + `(\.` + hostPart + `)*`
	repoRE    = `[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*`
	tagRE     = `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`
	digestRE  = `sha256:[0-9a-f]{64}`
	refRE     = regexp.MustCompile(`^(?P<host>` + hostRE + `(:[0-9]{1,5})?)/(?P<repo>` + repoRE + `)(:(?P<tag>` + tagRE + `))?(@(?P<digest>` + digestRE + `))?$`)
	digestFul = regexp.MustCompile(`^` + digestRE + `$`)
)

// Ref is an image reference, split.
type Ref struct {
	Host, Repository, Tag, Digest string
}

// String writes the reference back.
func (r Ref) String() string {
	s := r.Host + "/" + r.Repository
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// ParseRef reads a full reference: a registry host (always, as short names are refused), a
// repository, an optional tag and an optional digest. The host must have a dot or a port, so a
// repository's first part is never taken for a registry.
func ParseRef(s string) (Ref, bool) {
	m := refRE.FindStringSubmatch(s)
	if m == nil {
		return Ref{}, false
	}
	g := func(n string) string { return m[refRE.SubexpIndex(n)] }
	host := g("host")
	if !strings.Contains(host, ".") && !strings.Contains(host, ":") && host != "localhost" {
		return Ref{}, false
	}
	if i := strings.LastIndex(host, ":"); i >= 0 {
		if p, err := strconv.Atoi(host[i+1:]); err != nil || p < 1 || p > 65535 {
			return Ref{}, false
		}
	}
	return Ref{Host: host, Repository: g("repo"), Tag: g("tag"), Digest: g("digest")}, true
}

// Reference is registry/repo[:tag], optionally with @digest for pull.
var Reference = sample(schema.Canonical(512, func(s string) (string, error) {
	if _, ok := ParseRef(s); !ok {
		return "", errors.New("E-CT-31: must be a full reference: a registry host with a dot or a port, a repository, and an optional tag, such as registry.example.org/apps/tool:1.2")
	}
	return s, nil
}), "registry.example.org/apps/tool:1.0")

// SampleDigest is a digest for examples.
const SampleDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// ImageWithDigest is a reference that always has its digest.
var ImageWithDigest = sample(schema.Canonical(600, func(s string) (string, error) {
	r, ok := ParseRef(s)
	if !ok || r.Digest == "" {
		return "", errors.New("E-CT-10: must be a full reference pinned by digest, such as registry.example.org/apps/tool:1.2@sha256:<64 hex digits>")
	}
	return s, nil
}), "registry.example.org/apps/tool:1.0@"+SampleDigest)

// Digest is sha256:<hex>.
var Digest = sample(schema.Matching(71, `^`+digestRE+`$`, "must be sha256: and 64 lower-case hex digits"), SampleDigest)

// ValidDigest reports whether s is a digest Flintwall accepts.
func ValidDigest(s string) bool { return digestFul.MatchString(s) }

// AbsPath is an absolute, clean path.
var AbsPath = sample(schema.Canonical(1024, func(s string) (string, error) {
	if !strings.HasPrefix(s, "/") || path.Clean(s) != s || strings.ContainsAny(s, ",:") {
		return "", errors.New("must be an absolute, clean path, with no comma or colon")
	}
	return s, nil
}), "/data")

// UserSpec is uid or uid:gid.
var UserSpec = sample(schema.Matching(21, `^[0-9]{1,10}(:[0-9]{1,10})?$`, "must be a numeric uid, or uid:gid"), "1000:1000")

// ParseUser reads a user spec: uid, gid and whether a gid was given.
func ParseUser(s string) (uid, gid uint32, hasGID, ok bool) {
	u, g, has := strings.Cut(s, ":")
	a, err := strconv.ParseUint(u, 10, 32)
	if err != nil {
		return 0, 0, false, false
	}
	if !has {
		return uint32(a), 0, false, true
	}
	b, err := strconv.ParseUint(g, 10, 32)
	if err != nil {
		return 0, 0, false, false
	}
	return uint32(a), uint32(b), true, true
}

// Owner is uid:gid.
var Owner = sample(schema.Matching(21, `^[0-9]{1,10}:[0-9]{1,10}$`, "must be uid:gid"), "1000:1000")

// Mode is an octal mode.
var Mode = sample(schema.Matching(5, `^0?[0-7]{3}$`, "must be an octal mode such as 0755"), "0750")

// Capabilities are Linux's, in the order of their numbers.
var Capabilities = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
	"CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE",
	"CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
	"CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT",
	"CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME",
	"CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL",
	"CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
	"CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
}

// Refused are the capabilities that need force-capability.
var Refused = []string{"CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_PTRACE", "CAP_BPF",
	"CAP_PERFMON", "CAP_SYS_BOOT", "CAP_MAC_ADMIN", "CAP_MAC_OVERRIDE"}

// Capability is one of them.
var Capability = schema.Enum(Capabilities...)

// IPv4 is a single IPv4 address.
var IPv4 = schema.IPType{Family: "ipv4"}

// Address6 is an IPv6 address or a host part. An address whose top 64 bits are all zero is a host
// part, which follows the bridge's prefix: ::10 is the bridge's /64 with ::10 as its interface id.
// Link-local, multicast and mapped addresses are refused.
var Address6 = sample(schema.Canonical(64, func(s string) (string, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return "", errors.New("must be an IPv6 address, such as 2001:db8:1::10, or a host part, such as ::10")
	}
	if a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || a.IsLoopback() {
		return "", errors.New("must be a global or unique local address, or a host part")
	}
	return a.String(), nil
}), "2001:db8:1::10")

// HostPart reports whether an address6 value is a host part, and returns it.
func HostPart(a netip.Addr) bool {
	b := a.As16()
	for _, x := range b[:8] {
		if x != 0 {
			return false
		}
	}
	return true
}

// WithPrefix puts a host part into a /64's prefix.
func WithPrefix(host netip.Addr, p netip.Prefix) netip.Addr {
	pb, hb := p.Masked().Addr().As16(), host.As16()
	copy(pb[8:], hb[8:])
	return netip.AddrFrom16(pb)
}

// Domain is a DNS name.
var Domain = sample(schema.Matching(253, `^`+hostRE+`$`, "must be a DNS name in lower case"), "example.org")

// Hostname is a host name.
var Hostname = Domain

// RegistryHost is a host name with an optional port.
var RegistryHost = sample(schema.Matching(260, `^`+hostRE+`(:[0-9]{1,5})?$`, "must be a host name, with an optional port"), "registry.example.org")

// HostEntry is name=address, for /etc/hosts.
var HostEntry = sample(schema.Canonical(320, func(s string) (string, error) {
	n, a, ok := strings.Cut(s, "=")
	ip, err := netip.ParseAddr(a)
	if !ok || err != nil || ip.Zone() != "" || !regexp.MustCompile(`^`+hostRE+`$`).MatchString(n) {
		return "", errors.New("E-CT-24: must be name=address, such as db.example=192.0.2.20")
	}
	return n + "=" + ip.String(), nil
}), "db.example=192.0.2.20")

// SysctlAllowed are the namespaced keys a container may set.
var SysctlAllowed = []string{
	"net.ipv4.ip_unprivileged_port_start", "net.ipv4.ping_group_range", "net.core.somaxconn",
	"net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes",
}

// SysctlEntry is key=value.
var SysctlEntry = sample(schema.Matching(128, `^[a-z0-9_.]+=[0-9 ]{1,32}$`, "must be key=value with a numeric value, such as net.core.somaxconn=1024"), "net.core.somaxconn=1024")

// EnvName is an environment variable's name.
var EnvName = sample(schema.Matching(128, `^[A-Za-z_][A-Za-z0-9_]*$`, "must be letters, digits and underscores, not starting with a digit"), "APP_MODE")

// PublicKey is an ECDSA P-256 or Ed25519 public key, PEM or base64 DER, stored as base64 DER.
var PublicKey = schema.StringType{MaxLen: 4096, Multiline: true, Sample: sampleKey(), Canon: func(s string) (string, error) {
	der, err := keyDER(s)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}}

// sampleKey is an Ed25519 public key from a fixed seed, for examples only.
func sampleKey() string {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	der, _ := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	return base64.StdEncoding.EncodeToString(der)
}

func keyDER(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	var der []byte
	if b, _ := pem.Decode([]byte(s)); b != nil {
		if b.Type != "PUBLIC KEY" {
			return nil, errors.New("E-CT-72: must be a PUBLIC KEY")
		}
		der = b.Bytes
	} else {
		d, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
		if err != nil {
			return nil, errors.New("E-CT-72: must be a PEM public key or base64 DER")
		}
		der = d
	}
	if _, err := ParsePublicKey(der); err != nil {
		return nil, err
	}
	return der, nil
}

// ParsePublicKey reads a PKIX key and keeps it only if it's ECDSA P-256 or Ed25519 (A-405).
func ParsePublicKey(der []byte) (any, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("E-CT-72: not a public key")
	}
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("E-CT-72: an ECDSA key must be on P-256")
		}
		return k, nil
	case ed25519.PublicKey:
		return k, nil
	}
	return nil, errors.New("E-CT-72: must be ECDSA P-256 or Ed25519")
}

// KeyFingerprint is the SHA-256 of a stored key's DER, in hex.
func KeyFingerprint(stored string) string {
	der, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(h[:])
}

// AdmitSignature says whether an image that is already in the store may run now, under its registry's policy as it
// is now: with signature-policy=require the image's record must say it was verified, by a key that is
// still one of the registry's trusted keys (fingerprints). A pull applies the policy once; this applies it at
// every start, so an image pulled while the policy was warn or none, or signed by a key since removed, does
// not start under require. Any other policy admits.
func AdmitSignature(policy string, trusted []string, state string, signedBy string) error {
	if policy != "require" {
		return nil
	}
	if state != "verified" {
		return fmt.Errorf("E-CT-11: signature-policy=require and the image's signature is %s: pull it again, or set the registry's signature-policy to warn", stateWord(state))
	}
	for _, f := range trusted {
		if f == signedBy {
			return nil
		}
	}
	return fmt.Errorf("E-CT-11: signature-policy=require and the image was signed by %s, which is no longer one of the registry's trusted-key values", signedBy)
}

func stateWord(s string) string {
	if s == "" {
		return "not recorded"
	}
	return s
}

