package api_test

import (
	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A local account that is neither root nor a Flintwall user is refused on the socket with E-AUTH and
// audited, and a process using a Flintwall user's name with another uid is refused the same way
// (A-1547, A-1496). Controls: the user's own uid is served, and root is.
func TestLocalStrangerIsRefusedOnTheSocket(t *testing.T) {
	b := newBox(t)
	root := testbox.Admin("root")
	c := b.Candidate(root)
	id := b.Add(root, c, system.UserPath, testbox.F{"name": "carol", "group": "read", "allowed-address": []any{"192.0.2.0/24"}})
	b.MustApply(root, c)
	st, err := b.Engine.RowStatus(t.Context(), root, system.UserPath, id)
	if err != nil {
		t.Fatal(err)
	}
	uid := 0
	switch v := st["uid"].(type) {
	case uint32:
		uid = int(v)
	case int:
		uid = v
	default:
		t.Fatalf("no uid: %v", st)
	}
	get := func(user string, uid int) resp {
		return b.call(http.MethodGet, "/rest/system/user", nil, hdr{"X-Test-User": user, "X-Test-Peer-UID": strconv.Itoa(uid)})
	}
	if r := get("carol", uid); r.status != http.StatusOK {
		t.Fatalf("control: the user's own account: %d %s", r.status, r.body)
	}
	if r := get("root", 0); r.status != http.StatusOK {
		t.Fatalf("control: root: %d %s", r.status, r.body)
	}
	for _, c := range []struct {
		name string
		user string
		uid  int
	}{{"a stranger", "nobody", 65534}, {"a user's name on another uid", "carol", uid + 1}} {
		r := get(c.user, c.uid)
		if r.status != http.StatusForbidden || !strings.Contains(string(r.body), `"code": "E-AUTH"`) {
			t.Errorf("%s: %d %s", c.name, r.status, r.body)
		}
	}
	found := false
	for _, e := range b.Audit() {
		if e.Event == "auth.refused" && e.Result == "denied" && e.User == "nobody" {
			found = true
		}
	}
	if !found {
		t.Error("the refusal wasn't audited")
	}
}

// GET /rest/audit takes the filters, and a bad time is a 400 naming it. Controls: no filter returns the
// entries, and a user nobody is returns none.
func TestAuditRouteFilters(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	count := func(q string) int {
		r := b.call(http.MethodGet, "/rest/audit"+q, nil, nil)
		if r.status != http.StatusOK {
			t.Fatalf("%s: %d %s", q, r.status, r.body)
		}
		return len(r.json(t)["entries"].([]any))
	}
	all := count("?limit=1000")
	if all < 3 {
		t.Fatalf("%d entries", all)
	}
	if n := count("?limit=1000&user=alice"); n == 0 || n > all {
		t.Errorf("user=alice: %d of %d", n, all)
	}
	if n := count("?user=nobody-at-all"); n != 0 {
		t.Errorf("a user nobody is: %d", n)
	}
	if n := count("?limit=1000&event=commit"); n == 0 || n >= all {
		t.Errorf("event=commit: %d of %d", n, all)
	}
	if r := b.call(http.MethodGet, "/rest/audit?from=yesterday", nil, nil); r.status != http.StatusBadRequest {
		t.Errorf("a bad time: %d", r.status)
	}
}

// A session held to a password change can do nothing but set the password of its own row (and end
// itself). Controls: the same request in a session that is not held works, and after set-password the
// held session works too.
func TestSessionHeldToAPasswordChange(t *testing.T) {
	b := newBox(t)
	root := testbox.Admin("root")
	c := b.Candidate(root)
	b.Add(root, c, system.UserPath, testbox.F{"name": "olga", "group": "full", "allowed-address": []any{"192.0.2.0/24"}, "must-change-password": true})
	b.Add(root, c, system.UserPath, testbox.F{"name": "pat", "group": "full", "allowed-address": []any{"192.0.2.0/24"}})
	b.MustApply(root, c)
	sess := func(user string) string {
		a := testbox.Admin(user)
		s, err := b.Engine.NewSessionWith(a, commit.SessionOptions{Via: "ssh", Source: "192.0.2.10", Auth: "password"})
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	held, free := sess("olga"), sess("pat")
	get := func(user, id string) int {
		return b.call(http.MethodGet, "/rest/system/user", nil, hdr{"X-Test-User": user, api.HeaderSession: id}).status
	}
	if code := get("pat", free); code != http.StatusOK {
		t.Fatalf("control: a session that isn't held: %d", code)
	}
	if code := get("olga", held); code != http.StatusForbidden {
		t.Errorf("a held session read: %d", code)
	}
	r := b.call(http.MethodPost, "/rest/system/user/olga/action/set-password", map[string]any{"password": "Correct-Horse-9-Battery"}, hdr{"X-Test-User": "olga", api.HeaderSession: held})
	if r.status != http.StatusOK {
		t.Fatalf("set-password: %d %s", r.status, r.body)
	}
	if code := get("olga", held); code != http.StatusOK {
		t.Errorf("after set-password: %d", code)
	}
}
