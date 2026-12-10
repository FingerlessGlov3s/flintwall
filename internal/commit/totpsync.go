package commit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// TOTP enrolments on a pair (SECUSER-12). An enrolment is not config, so it does not ride the
// replicated tree; the replicator carries the confirmed ones, with their secrets (inside the pair's
// TLS, stored under the receiver's own master key), whenever the two boxes' hashes of them differ.
// Either box sends and either merges, so an enrolment made on the box that took the login reaches the
// other. Per user the newer change wins (a removal is a change), and for the same change the last step
// taken is the larger and the recovery codes left are the ones both still have, so a code used on one
// box is not good on the other. Each box's own wrong-code count stays its own.

type totpSyncRecord struct {
	Secret   string    `json:"secret,omitempty"`
	Enrolled time.Time `json:"enrolled,omitzero"`
	LastStep int64     `json:"last-step,omitempty"`
	Recovery []string  `json:"recovery,omitempty"`
	Changed  time.Time `json:"changed,omitzero"`
	Removed  bool      `json:"removed,omitempty"`
	// UserID is the id of the user row the sender holds the enrolment for. The receiver takes the
	// record only for a row with that id: a name is not the same user. A sender from before
	// this field leaves it empty and is taken by name.
	UserID string `json:"user-id,omitempty"`
}

type totpSyncSet struct {
	Records map[string]totpSyncRecord `json:"records"`
	Secrets map[string][]byte         `json:"secrets,omitempty"`
}

// syncable says a record is one the peer should have: a confirmed enrolment or a removal.
func (r *totpRecord) syncable() bool { return r != nil && (r.Secret != "" || r.Removed) }

func (e *Engine) totpUsers() map[string]bool {
	names := map[string]bool{}
	for u := range e.totpUserIDs() {
		names[u] = true
	}
	return names
}

// totpUserIDs is each user's name and the id of their row.
func (e *Engine) totpUserIDs() map[string]string {
	_, cfg := e.Running()
	ids := map[string]string{}
	for _, r := range cfg.Rows(system.UserPath) {
		ids[r.Get("name").Str()] = r.ID
	}
	return ids
}

func totpSyncHash(m map[string]totpSyncRecord) string {
	users := make([]string, 0, len(m))
	for u := range m {
		users = append(users, u)
	}
	sort.Strings(users)
	h := sha256.New()
	for _, u := range users {
		r := m[u]
		rec := slices.Clone(r.Recovery)
		sort.Strings(rec)
		fmt.Fprintf(h, "%s\x00%s\x00%d\x00%d\x00%d\x00%t\x00%s\x00", u, r.Secret, r.Enrolled.UnixNano(), r.Changed.UnixNano(), r.LastStep, r.Removed, strings.Join(rec, ","))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// EnrolmentSync reads the confirmed enrolments of users that exist, and their removals, with their
// secrets, and a hash of them that leaves out each box's own wrong-code counts.
func (e *Engine) EnrolmentSync() (data []byte, hash string, err error) {
	users := e.totpUserIDs()
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil {
		return nil, "", err
	}
	set := totpSyncSet{Records: map[string]totpSyncRecord{}, Secrets: map[string][]byte{}}
	for u, r := range m {
		if _, ok := users[u]; !ok || !r.syncable() {
			continue
		}
		set.Records[u] = totpSyncRecord{Secret: r.Secret, Enrolled: r.Enrolled, LastStep: r.LastStep, Recovery: slices.Clone(r.Recovery), Changed: r.Changed, Removed: r.Removed, UserID: users[u]}
		if r.Secret != "" {
			plain, err := e.secrets.Get(r.Secret)
			if err != nil {
				return nil, "", fmt.Errorf("TOTP secret of %s: %w", u, err)
			}
			set.Secrets[r.Secret] = plain
		}
	}
	hash = totpSyncHash(set.Records)
	data, err = json.Marshal(set)
	return data, hash, err
}

// EnrolmentHash is EnrolmentSync's hash, without the secrets being read.
func (e *Engine) EnrolmentHash() (string, error) {
	users := e.totpUsers()
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil {
		return "", err
	}
	recs := map[string]totpSyncRecord{}
	for u, r := range m {
		if users[u] && r.syncable() {
			recs[u] = totpSyncRecord{Secret: r.Secret, Enrolled: r.Enrolled, LastStep: r.LastStep, Recovery: r.Recovery, Changed: r.Changed, Removed: r.Removed}
		}
	}
	return totpSyncHash(recs), nil
}

// newer says whether a is a later version of an enrolment than b.
func (a totpSyncRecord) newer(b totpSyncRecord) bool {
	if !a.Changed.Equal(b.Changed) {
		return a.Changed.After(b.Changed)
	}
	if !a.Enrolled.Equal(b.Enrolled) {
		return a.Enrolled.After(b.Enrolled)
	}
	return a.Secret > b.Secret
}

// MergeEnrolments takes the peer's enrolments (EnrolmentSync's data) for the users this box has, and
// returns how many users changed. Nothing is written unless every secret can be stored.
func (e *Engine) MergeEnrolments(data []byte) (int, error) {
	var in totpSyncSet
	if err := json.Unmarshal(data, &in); err != nil {
		return 0, fmt.Errorf("the peer's TOTP enrolments can't be read: %w", err)
	}
	users := e.totpUserIDs()
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil {
		return 0, err
	}
	changed := 0
	names := make([]string, 0, len(in.Records))
	for u := range in.Records {
		names = append(names, u)
	}
	sort.Strings(names)
	for _, u := range names {
		id, ok := users[u]
		if !ok {
			continue
		}
		inc := in.Records[u]
		if inc.UserID != "" && inc.UserID != id {
			continue // the peer's enrolment is for another user of that name, or for one this box doesn't have
		}
		cur := m[u]
		// A record stamped well past this box's clock beats every later change made here until the clock
		// catches up. It is taken, and said (A-3021).
		if now := e.now(); inc.Changed.After(now.Add(time.Hour)) {
			e.log.Warn("a TOTP enrolment from the peer is stamped well ahead of this box's clock", "user", u, "stamped", inc.Changed, "now", now)
		}
		var ours totpSyncRecord
		if cur.syncable() {
			ours = totpSyncRecord{Secret: cur.Secret, Enrolled: cur.Enrolled, LastStep: cur.LastStep, Recovery: cur.Recovery, Changed: cur.Changed, Removed: cur.Removed}
		}
		switch {
		case !cur.syncable() || inc.newer(ours):
			if inc.Secret != "" {
				plain, ok := in.Secrets[inc.Secret]
				if !ok {
					return changed, fmt.Errorf("the peer sent no secret for the TOTP enrolment of %s", u)
				}
				if err := e.secrets.PutAt(inc.Secret, plain); err != nil {
					return changed, err
				}
			}
			n := &totpRecord{Secret: inc.Secret, Enrolled: inc.Enrolled, LastStep: inc.LastStep, Recovery: slices.Clone(inc.Recovery), Changed: inc.Changed, Removed: inc.Removed}
			if cur != nil {
				n.Pending, n.PendingAt, n.Wrong, n.WrongAt = cur.Pending, cur.PendingAt, cur.Wrong, cur.WrongAt
			}
			m[u] = n
			changed++
		case ours.newer(inc):
			// This box's is the later: the peer takes it from this box's own send.
		default:
			// The same enrolment: the later step, and only the recovery codes both still have.
			if cur == nil {
				continue
			}
			upd := false
			if inc.LastStep > cur.LastStep {
				cur.LastStep, upd = inc.LastStep, true
			}
			var keep []string
			for _, h := range cur.Recovery {
				if slices.Contains(inc.Recovery, h) {
					keep = append(keep, h)
				}
			}
			if len(keep) != len(cur.Recovery) {
				cur.Recovery, upd = keep, true
			}
			if upd {
				changed++
			}
		}
	}
	if changed > 0 {
		if err := e.saveTOTP(m); err != nil {
			return 0, err
		}
		e.mustAudit(store.AuditEntry{Event: "totp.replicated", User: "system", Via: "replica", Result: "success", Detail: strconv.Itoa(changed) + " TOTP enrolment(s) taken from the peer"})
	}
	return changed, nil
}
