// Package trust decides which keys a box trusts, and for what (A-340, A-341).
//
// Three sources, in order:
//
//   - The image's own list, /usr/share/flintwall/update/keys: the project's first keys. It never
//     loses a key, so a box of any age can walk the chain from it.
//   - The key chain: numbered statements that add or revoke a key, each signed by a key already
//     trusted to sign the chain, and an add by the incoming key too. The image carries the chain as
//     it was at its build, every release file carries it in its key-chain block (A-602), and a box
//     keeps what it accepted on the state dataset, so a revert can't undo a revocation.
//   - Operator keys, for private builds, on the state dataset, added and removed by
//     /system/update. Never per boot environment, so a revert can't add or drop one.
//
// A key has roles, image, index and keychain, and an image key has the channels it may sign. A
// testing key can't sign a stable image.
package trust

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/sign"
)

// Roles a key can have.
const (
	RoleImage    = "image"
	RoleIndex    = "index"
	RoleKeychain = "keychain"
)

// Channels an image key can sign.
var Channels = []string{"testing", "stable"}

// Key is one trusted key and what it may sign.
type Key struct {
	Public   sign.PublicKey
	Name     string
	Roles    []string
	Channels []string
	// Source says where the trust came from: image, operator, or keychain and its number.
	Source string
}

// Can says whether the key may sign this kind of thing, on this channel for an image.
func (k Key) Can(role, channel string) bool {
	if !slices.Contains(k.Roles, role) {
		return false
	}
	return role != RoleImage || slices.Contains(k.Channels, channel)
}

// String is one line of a key list.
func (k Key) String() string {
	s := "key=" + k.Public.String() + " roles=" + strings.Join(k.Roles, ",")
	if len(k.Channels) > 0 {
		s += " channels=" + strings.Join(k.Channels, ",")
	}
	if k.Name != "" {
		s += " name=" + k.Name
	}
	return s
}

func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func parseFields(line string) (map[string]string, error) {
	f := map[string]string{}
	for _, w := range strings.Fields(line) {
		k, v, ok := strings.Cut(w, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("%q isn't key=value", w)
		}
		if _, dup := f[k]; dup {
			return nil, fmt.Errorf("%s twice", k)
		}
		f[k] = v
	}
	return f, nil
}

func keyFrom(f map[string]string, allowRoles []string) (Key, error) {
	for name := range f {
		if !slices.Contains([]string{"key", "roles", "channels", "name"}, name) {
			return Key{}, fmt.Errorf("unknown field %s", name)
		}
	}
	p, err := sign.ParsePublicKey(f["key"])
	if err != nil {
		return Key{}, err
	}
	k := Key{Public: p, Name: f["name"]}
	if k.Name != "" && !validName(k.Name) {
		return Key{}, fmt.Errorf("name %q: letters, digits, '-', '_' and '.', up to 64", k.Name)
	}
	if f["roles"] == "" {
		return Key{}, errors.New("no roles")
	}
	for _, r := range strings.Split(f["roles"], ",") {
		if !slices.Contains(allowRoles, r) {
			return Key{}, fmt.Errorf("role %q isn't one of %s", r, strings.Join(allowRoles, ", "))
		}
		if slices.Contains(k.Roles, r) {
			return Key{}, fmt.Errorf("role %s twice", r)
		}
		k.Roles = append(k.Roles, r)
	}
	if f["channels"] != "" {
		for _, c := range strings.Split(f["channels"], ",") {
			if !slices.Contains(Channels, c) {
				return Key{}, fmt.Errorf("channel %q isn't one of %s", c, strings.Join(Channels, ", "))
			}
			if slices.Contains(k.Channels, c) {
				return Key{}, fmt.Errorf("channel %s twice", c)
			}
			k.Channels = append(k.Channels, c)
		}
	}
	if slices.Contains(k.Roles, RoleImage) && len(k.Channels) == 0 {
		return Key{}, errors.New("an image key needs the channels it may sign")
	}
	if !slices.Contains(k.Roles, RoleImage) && len(k.Channels) > 0 {
		return Key{}, errors.New("channels are for image keys")
	}
	return k, nil
}

// ParseList reads a key list: one key per line, as Key.String writes, with # comments. source is
// what each key's Source says. allowRoles limits what the list may grant: operator keys can't sign
// the chain.
func ParseList(text, source string, allowRoles []string) ([]Key, error) {
	var out []Key
	sc := bufio.NewScanner(strings.NewReader(text))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f, err := parseFields(line)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", source, n, err)
		}
		k, err := keyFrom(f, allowRoles)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", source, n, err)
		}
		k.Source = source
		for _, o := range out {
			if o.Public.ID == k.Public.ID {
				return nil, fmt.Errorf("%s line %d: key %s twice", source, n, k.Public.ID)
			}
		}
		out = append(out, k)
	}
	return out, sc.Err()
}

// AllRoles is what the image's list and the chain may grant.
var AllRoles = []string{RoleImage, RoleIndex, RoleKeychain}

// OperatorRoles is what an operator's key may have: never the chain, which is the project's.
var OperatorRoles = []string{RoleImage, RoleIndex}

// Statement is one link of the key chain.
type Statement struct {
	Seq    int
	Action string // add or revoke
	Key    Key    // for revoke, only Public's id and key matter
	Time   time.Time
	Body   []byte // what the signatures cover
	Sigs   []sign.Signature
}

const stmtHead = "flintwall key statement v1"

// TrustedComment is what each signature on a statement carries, so a signature can't be moved to
// another statement.
func (s Statement) TrustedComment() string {
	return fmt.Sprintf("flintwall-keychain seq=%d action=%s key=%s", s.Seq, s.Action, s.Key.Public.ID)
}

// MakeBody writes a statement's signed text.
func (s Statement) MakeBody() []byte {
	var b strings.Builder
	b.WriteString(stmtHead + "\n")
	fmt.Fprintf(&b, "seq=%d\naction=%s\nkey=%s\n", s.Seq, s.Action, s.Key.Public.String())
	if s.Action == "add" {
		fmt.Fprintf(&b, "roles=%s\n", strings.Join(s.Key.Roles, ","))
		if len(s.Key.Channels) > 0 {
			fmt.Fprintf(&b, "channels=%s\n", strings.Join(s.Key.Channels, ","))
		}
		if s.Key.Name != "" {
			fmt.Fprintf(&b, "name=%s\n", s.Key.Name)
		}
	}
	fmt.Fprintf(&b, "time=%s\n", s.Time.UTC().Format(time.RFC3339))
	return []byte(b.String())
}

// SignStatement adds a signature.
func (s *Statement) SignStatement(k sign.SecretKey) error {
	if s.Body == nil {
		s.Body = s.MakeBody()
	}
	sig, err := sign.Sign(k, s.Body, s.TrustedComment())
	if err != nil {
		return err
	}
	s.Sigs = append(s.Sigs, sig)
	return nil
}

// Encode is the statement as it's published and carried: its body, then a sig= line per signature,
// then a blank line.
func (s Statement) Encode() (string, error) {
	var b strings.Builder
	b.Write(s.Body)
	for _, sig := range s.Sigs {
		slot, err := sig.Encode()
		if err != nil {
			return "", err
		}
		b.WriteString("sig=" + base64.StdEncoding.EncodeToString(slot[:]) + "\n")
	}
	b.WriteString("\n")
	return b.String(), nil
}

// MaxStatements bounds what a chain may hold, so a block can't make a box do unbounded work.
const MaxStatements = 64

// ParseChain reads statements as Encode writes them. Nothing here is trusted yet: Walk checks each.
func ParseChain(text string) ([]Statement, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var out []Statement
	for _, chunk := range strings.Split(text, "\n\n") {
		if strings.TrimSpace(chunk) == "" {
			continue
		}
		if len(out) == MaxStatements {
			return nil, fmt.Errorf("more than %d statements", MaxStatements)
		}
		s, err := parseStatement(chunk+"\n", false)
		if err != nil {
			return nil, fmt.Errorf("statement %d: %w", len(out)+1, err)
		}
		out = append(out, s)
	}
	return out, nil
}

// ParseUnsigned reads one statement that may have no signatures yet, for the pipeline's tool to
// sign. Nothing on a box reads statements this way.
func ParseUnsigned(text string) (Statement, error) {
	return parseStatement(strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n")+"\n", true)
}

func parseStatement(chunk string, unsigned bool) (Statement, error) {
	i := strings.Index(chunk, "\nsig=")
	if i < 0 && !unsigned {
		return Statement{}, errors.New("no signatures")
	}
	body, sigs := chunk, ""
	if i >= 0 {
		body, sigs = chunk[:i+1], chunk[i+1:]
	}
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if lines[0] != stmtHead {
		return Statement{}, fmt.Errorf("doesn't start %q", stmtHead)
	}
	f := map[string]string{}
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return Statement{}, fmt.Errorf("%q isn't key=value", l)
		}
		if _, dup := f[k]; dup {
			return Statement{}, fmt.Errorf("%s twice", k)
		}
		f[k] = v
	}
	var s Statement
	var err error
	if s.Seq, err = strconv.Atoi(f["seq"]); err != nil || s.Seq < 1 {
		return Statement{}, fmt.Errorf("seq %q", f["seq"])
	}
	s.Action = f["action"]
	if s.Time, err = time.Parse(time.RFC3339, f["time"]); err != nil {
		return Statement{}, fmt.Errorf("time %q", f["time"])
	}
	kf := map[string]string{"key": f["key"], "roles": f["roles"], "channels": f["channels"], "name": f["name"]}
	for k := range f {
		if !slices.Contains([]string{"seq", "action", "time", "key", "roles", "channels", "name"}, k) {
			return Statement{}, fmt.Errorf("unknown field %s", k)
		}
	}
	switch s.Action {
	case "add":
		if s.Key, err = keyFrom(nonEmpty(kf), AllRoles); err != nil {
			return Statement{}, err
		}
	case "revoke":
		if f["roles"] != "" || f["channels"] != "" || f["name"] != "" {
			return Statement{}, errors.New("a revoke names only the key")
		}
		if s.Key.Public, err = sign.ParsePublicKey(f["key"]); err != nil {
			return Statement{}, err
		}
	default:
		return Statement{}, fmt.Errorf("action %q isn't add or revoke", s.Action)
	}
	s.Body = []byte(body)
	if string(s.MakeBody()) != body {
		return Statement{}, errors.New("isn't in its one written form")
	}
	for _, l := range strings.Split(strings.TrimSuffix(sigs, "\n"), "\n") {
		if sigs == "" {
			break
		}
		v, ok := strings.CutPrefix(l, "sig=")
		if !ok {
			return Statement{}, fmt.Errorf("%q after the signatures began", l)
		}
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return Statement{}, errors.New("a signature is damaged")
		}
		sig, err := sign.DecodeSlot(raw)
		if err != nil {
			return Statement{}, err
		}
		s.Sigs = append(s.Sigs, sig)
	}
	if len(s.Sigs) > 4 {
		return Statement{}, errors.New("more than four signatures")
	}
	return s, nil
}

func nonEmpty(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

// Set is what a box trusts now.
type Set struct {
	keys    map[sign.KeyID]Key
	revoked map[sign.KeyID]int // the statement that revoked each
	// Seq is the highest statement applied.
	Seq int
	// Applied are the statements accepted, in order, to be kept on the state dataset.
	Applied []Statement
}

// New starts from the image's list.
func New(image []Key) *Set {
	s := &Set{keys: map[sign.KeyID]Key{}, revoked: map[sign.KeyID]int{}}
	for _, k := range image {
		s.keys[k.Public.ID] = k
	}
	return s
}

// AddOperator adds operator keys. One with the id of a revoked key, or of a project key, is refused,
// so an operator list can't bring back what the chain revoked or widen what a project key may do.
func (s *Set) AddOperator(keys []Key) error {
	for _, k := range keys {
		if n, gone := s.revoked[k.Public.ID]; gone {
			return fmt.Errorf("operator key %s was revoked by key-chain statement %d", k.Public.ID, n)
		}
		if old, ok := s.keys[k.Public.ID]; ok {
			return fmt.Errorf("operator key %s is already trusted, from %s", k.Public.ID, old.Source)
		}
		for _, r := range k.Roles {
			if !slices.Contains(OperatorRoles, r) {
				return fmt.Errorf("operator key %s can't have role %s", k.Public.ID, r)
			}
		}
		k.Source = "operator"
		s.keys[k.Public.ID] = k
	}
	return nil
}

// Lookup returns a trusted key by id.
func (s *Set) Lookup(id sign.KeyID) (Key, bool) {
	k, ok := s.keys[id]
	return k, ok
}

// Revoked says whether a key was revoked, and by which statement.
func (s *Set) Revoked(id sign.KeyID) (int, bool) {
	n, ok := s.revoked[id]
	return n, ok
}

// Keys lists every trusted key, by id.
func (s *Set) Keys() []Key {
	out := make([]Key, 0, len(s.keys))
	for _, k := range s.keys {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Public.ID.String() < out[j].Public.ID.String() })
	return out
}

// Walk applies statements in order, starting after the highest already applied. Statements at or
// below it are skipped, as they're already in. A gap, or a statement that doesn't verify, stops the
// walk: what was accepted before it stays, and the error says where it stopped.
func (s *Set) Walk(chain []Statement) error {
	sorted := append([]Statement{}, chain...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Seq < sorted[j].Seq })
	for i, st := range sorted {
		if i > 0 && st.Seq == sorted[i-1].Seq {
			if string(st.Body) != string(sorted[i-1].Body) {
				return fmt.Errorf("key-chain statement %d: two different statements have this number", st.Seq)
			}
			continue
		}
		if st.Seq <= s.Seq {
			continue
		}
		if st.Seq != s.Seq+1 {
			return fmt.Errorf("key-chain statement %d: statement %d is missing, so the chain stops at %d", st.Seq, s.Seq+1, s.Seq)
		}
		if err := s.apply(st); err != nil {
			return fmt.Errorf("key-chain statement %d: %w", st.Seq, err)
		}
	}
	return nil
}

func (s *Set) apply(st Statement) error {
	body := st.MakeBody()
	if string(body) != string(st.Body) {
		return errors.New("its text isn't what its fields say")
	}
	byChain, byKey := "", false
	for _, sig := range st.Sigs {
		if sig.Trusted != st.TrustedComment() {
			continue
		}
		if sig.ID == st.Key.Public.ID && st.Key.Public.Verify(st.Body, sig) == nil {
			byKey = true
		}
		if k, ok := s.keys[sig.ID]; ok && k.Source != "operator" && k.Can(RoleKeychain, "") && k.Public.Verify(st.Body, sig) == nil {
			byChain = k.Public.ID.String()
		}
	}
	if byChain == "" {
		return errors.New("isn't signed by a key trusted to sign the chain")
	}
	switch st.Action {
	case "add":
		if !byKey {
			return errors.New("an add must also be signed by the key it adds")
		}
		if n, gone := s.revoked[st.Key.Public.ID]; gone {
			return fmt.Errorf("adds key %s, revoked by statement %d", st.Key.Public.ID, n)
		}
		if old, ok := s.keys[st.Key.Public.ID]; ok && old.Source == "operator" {
			return fmt.Errorf("adds key %s, which is an operator key here", st.Key.Public.ID)
		}
		k := st.Key
		k.Source = "keychain " + strconv.Itoa(st.Seq)
		s.keys[k.Public.ID] = k
	case "revoke":
		k, ok := s.keys[st.Key.Public.ID]
		if !ok || k.Source == "operator" {
			return fmt.Errorf("revokes key %s, which isn't a project key here", st.Key.Public.ID)
		}
		left := 0
		for id, o := range s.keys {
			if id != st.Key.Public.ID && o.Source != "operator" && o.Can(RoleKeychain, "") {
				left++
			}
		}
		if left == 0 {
			return errors.New("would leave no key that can sign the chain")
		}
		delete(s.keys, st.Key.Public.ID)
		s.revoked[st.Key.Public.ID] = st.Seq
	}
	s.Seq = st.Seq
	s.Applied = append(s.Applied, st)
	return nil
}

// EncodeChain writes statements as one text, for the state dataset, an image, or a release's
// key-chain block.
func EncodeChain(chain []Statement) (string, error) {
	var b strings.Builder
	for _, s := range chain {
		t, err := s.Encode()
		if err != nil {
			return "", err
		}
		b.WriteString(t)
	}
	return b.String(), nil
}
