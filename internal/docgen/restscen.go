package docgen

import (
	"strconv"

	"flintwall.org/flintwall/internal/schema"
)

// The worked examples of the REST pages, as scenarios. A scenario runs on a fresh box with no
// configuration beyond the defaults, so what it adds is all there is. The pages show each step as a
// curl command and the reply, abridged, and the test runs every step against the real handler and
// checks that the reply the page shows is in the real one (matchReply).
//
// A reply is abridged by leaving fields out and shortening lists, never by changing a value.
// Times, hashes and the ids the box makes are examples of their kind: the test checks their form.

const (
	v4Row = `{"interface": "eth0", "address": "192.0.2.10/24"}`
	v6Row = `{"interface": "eth0", "address": "2001:db8:1::10/64"}`

	// commitAck is what a commit of the rows above needs: eth0 is in no zone and no port of that
	// name exists, which the box says in two warnings the caller has to accept by code.
	commitAck = `"confirm": "5m", "acknowledge": ["W-ADDR-IFACE", "W-FW-01"]`

	candReply = `{
  "id": "` + exCand + `",
  "owner": "admin",
  "base": 0,
  "created": "2026-11-16T09:30:00Z",
  "touched": "2026-11-16T09:30:00Z",
  "pending": 0,
  "via": "api",
  "undo": 0,
  "redo": 0,
  "digest": "4f53cda18c2baa0c"
}`

	// The two warnings every commit of eth0's address is held for, and the row diff of the IPv4 row.
	addrWarnings = `[
    {
      "severity": "warning",
      "code": "W-ADDR-IFACE",
      "path": "/ip/address",
      "id": "` + exRow + `",
      "field": "interface",
      "rule": "unknown",
      "message": "no row defines this interface; a physical port is defined by an /interface/ethernet row with its default-name. It's saved, and applied if a port or tunnel of this name appears"
    },
    {
      "severity": "warning",
      "code": "W-FW-01",
      "path": "/firewall/zone",
      "field": "interfaces",
      "rule": "unzoned",
      "message": "interface \"eth0\" is in no zone. All traffic through it is denied. A zone alone won't let traffic through: each pair needs a rule or an accepting policy, and that includes between a zone's own interfaces"
    }
  ]`
	addrRow = `{
      "path": "/ip/address",
      "id": "` + exRow + `",
      "op": "add",
      "fields": [
        {"name": "address", "old": null, "new": "192.0.2.10/24", "impact": "flap"},
        {"name": "interface", "old": null, "new": "eth0", "impact": "flap"}
      ],
      "impact": "live"
    }`
)

// scenarios are the scenarios by name.
func scenarios() map[string][]step {
	return map[string][]step{
		"walk":       walkSteps,
		"candidates": candidateSteps,
		"commit":     commitSteps,
		"status":     statusSteps,
		"config":     configSteps,
		"session":    sessionSteps,
		"errors":     errorSteps,
		"token":      tokenSteps,
	}
}

var walkSteps = []step{
	{Name: "start", Note: "Start a candidate", Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand": "id"}, Resp: candReply,
		Aside: "The `id` is the candidate. Keep it: every staged change names it in the `X-Flintwall-Candidate` header. `base` is the revision the candidate started from and `pending` counts its staged changes."},
	{Name: "add4", Note: "Stage a new row", Method: "POST", Path: "/rest/ip/address", Cand: "cand", Body: v4Row, Status: 201, Bind: map[string]string{"row": "id"},
		Resp:  `{"id": "` + exRow + `", "pending": 1}`,
		Aside: "The row is in the candidate only. Nothing on the box has changed. `id` is the new row's permanent id, which selects it from now on."},
	{Name: "add6", Method: "POST", Path: "/rest/ipv6/address", Cand: "cand", Body: v6Row, Status: 201, Bind: map[string]string{"row6": "id"},
		Resp:  `{"id": "` + exRow6 + `", "pending": 2}`,
		Aside: "A second row, for IPv6. The candidate now holds two staged changes."},
	{Name: "patch", Note: "Change a staged row", Method: "PATCH", Path: "/rest/ip/address/{row}", Cand: "cand", Body: `{"label": "lan"}`, Status: 200,
		Resp:  `{"changed": true, "id": "` + exRow + `", "pending": 2}`,
		Aside: "A change to a row that is not committed yet merges into the row's staged addition, so `pending` stays at 2. Staging checks that each value has the right type and range. It does not check the whole configuration, so this value, which is wrong, was accepted."},
	{Name: "diff", Note: "Look at what is staged", Method: "GET", Path: "/rest/diff", Cand: "cand", Status: 200,
		Resp: `{
  "candidate": "` + exCand + `",
  "base": 0,
  "pending": 2,
  "rows": [
    {
      "path": "/ip/address",
      "id": "` + exRow + `",
      "op": "add",
      "fields": [
        {"name": "address", "old": null, "new": "192.0.2.10/24", "impact": "flap"},
        {"name": "interface", "old": null, "new": "eth0", "impact": "flap"},
        {"name": "label", "old": null, "new": "lan", "impact": "flap"}
      ],
      "impact": "live"
    }
  ]
}`,
		Aside: "Each row shows its fields with the old and new value and what changing that field disturbs (`impact`). The second row is left out here."},
	{Name: "dry-reject", Note: "Validate with a dry run", Method: "POST", Path: "/rest/commit", Cand: "cand", Body: `{"dry-run": true, "message": "Add the LAN addresses"}`, Status: 422,
		Resp: `{
  "status": "rejected",
  "dry-run": true,
  "problems": [
    {
      "severity": "error",
      "code": "E-ADDR-LABEL",
      "path": "/ip/address",
      "id": "` + exRow + `",
      "field": "label",
      "rule": "starts-with-interface",
      "message": "a label has to start with the interface's name"
    }
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}}
}`,
		Aside: "A dry run goes through every step of a commit except applying. `rejected` means an error stopped it: the answer is `422`, and the problem names the object, row, field and rule. Nothing was changed."},
	{Name: "fix", Note: "Fix it and check again", Method: "PATCH", Path: "/rest/ip/address/{row}", Cand: "cand", Body: `{"label": "eth0:lan"}`, Status: 200,
		Resp: `{"changed": true, "id": "` + exRow + `", "pending": 2}`},
	{Name: "dry-ack", Method: "POST", Path: "/rest/commit", Cand: "cand", Body: `{"dry-run": true, "message": "Add the LAN addresses"}`, Status: 409,
		Resp: `{
  "status": "needs-ack",
  "dry-run": true,
  "problems": ` + addrWarnings + `,
  "plan": [],
  "impact": {"max": "live", "count": {}}
}`,
		Aside: "No errors now, but two warnings the commit will not go past until the caller names them in `acknowledge`: this status is `needs-ack`, answered with `409`. The list of problems also holds notices, which need no answer, and is shortened here. On a box where `eth0` exists and is in a zone, neither warning appears."},
	{Name: "commit", Note: "Commit with a confirm timer", Method: "POST", Path: "/rest/commit", Cand: "cand", Body: `{"message": "Add the LAN addresses", ` + commitAck + `}`, Status: 200,
		Resp: `{
  "status": "applied",
  "rows": [
    ` + addrRow + `
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}},
  "rev": 1
}`,
		Aside: "`applied`: the configuration is now revision `rev`. Because of `confirm`, the box takes the commit back by itself after five minutes unless it is confirmed. `plan` lists what was done to the system, and is empty here because this box has nothing to change."},
	{Name: "confirm", Note: "Confirm it", Method: "POST", Path: "/rest/commit/confirm", Body: `{}`, Status: 200, Resp: `{"confirmed": true}`,
		Aside: "Confirm from a client that still reaches the box: that is the point of the timer. If a change had cut you off, you could not send this, and the box would go back to the revision before."},
	{Name: "read", Note: "Read it back", Method: "GET", Path: "/rest/ip/address", Status: 200,
		Resp: `{
  "rows": [
    {"address": "192.0.2.10/24", "id": "` + exRow + `", "interface": "eth0", "label": "eth0:lan"}
  ]
}`,
		Aside: "A list read shows the running configuration, and `X-Flintwall-Candidate` on a read shows the candidate's version instead. Only fields that differ from their default are listed."},
	{Name: "read6", Note: "Read the IPv6 table", Method: "GET", Path: "/rest/ipv6/address", Status: 200,
		Resp: `{
  "rows": [
    {"address": "2001:db8:1::10/64", "id": "` + exRow6 + `", "interface": "eth0"}
  ]
}`,
		Aside: "IPv4 and IPv6 addresses are separate tables, each with its own path."},
	{Name: "start2", Note: "Discard a candidate", Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand2": "id"},
		Resp: `{
  "id": "` + exCand2 + `",
  "owner": "admin",
  "base": 1,
  "pending": 0
}`},
	{Name: "add-other", Method: "POST", Path: "/rest/ip/address", Cand: "cand2", Body: `{"interface": "eth1", "address": "198.51.100.10/24"}`, Status: 201, Resp: `{"pending": 1}`},
	{Name: "discard", Method: "DELETE", Path: "/rest/candidate/{cand2}", Status: 200, Resp: `{"discarded": "` + exCand2 + `"}`,
		Aside: "A candidate that is not committed changes nothing, so dropping one is always safe. A candidate is also removed when it is committed. `POST /rest/discard` with the header does the same, and with `path` and `selector` in the body drops only the changes to one object or row."},
}

var candidateSteps = []step{
	{Name: "new", Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand": "id"}, Resp: candReply},
	{Name: "stage", Hidden: true, Method: "POST", Path: "/rest/ipv6/address", Cand: "cand", Body: v6Row, Status: 201, Bind: map[string]string{"row": "id"}},
	{Name: "list", Method: "GET", Path: "/rest/candidate", Status: 200,
		Resp: `{
  "candidates": [
    {
      "id": "` + exCand + `",
      "owner": "admin",
      "base": 0,
      "created": "2026-11-16T09:30:00Z",
      "touched": "2026-11-16T09:30:05Z",
      "pending": 1,
      "via": "api",
      "undo": 1,
      "redo": 0,
      "digest": "27191f1aa332ef0a"
    }
  ]
}`},
	{Name: "one", Method: "GET", Path: "/rest/candidate/{cand}", Status: 200,
		Resp: `{
  "id": "` + exCand + `",
  "owner": "admin",
  "base": 0,
  "pending": 1,
  "undo": 1,
  "redo": 0
}`},
	{Name: "diff", Method: "GET", Path: "/rest/diff", Cand: "cand", Status: 200,
		Resp: `{
  "candidate": "` + exCand + `",
  "base": 0,
  "pending": 1,
  "rows": [
    {
      "path": "/ipv6/address",
      "id": "` + exRow + `",
      "op": "add",
      "fields": [
        {"name": "address", "old": null, "new": "2001:db8:1::10/64", "impact": "flap"},
        {"name": "interface", "old": null, "new": "eth0", "impact": "flap"}
      ],
      "impact": "live"
    }
  ]
}`},
	{Name: "undo", Method: "POST", Path: "/rest/candidate/{cand}/undo", Body: `{}`, Status: 200,
		Resp: `{"id": "` + exCand + `", "pending": 0, "undo": 0, "redo": 1}`},
	{Name: "redo", Method: "POST", Path: "/rest/candidate/{cand}/redo", Body: `{}`, Status: 200,
		Resp: `{"id": "` + exCand + `", "pending": 1, "undo": 1, "redo": 0}`},
	{Name: "rebase", Method: "POST", Path: "/rest/candidate/{cand}/rebase", Body: `{}`, Status: 200,
		Resp: `{"id": "` + exCand + `", "base": 0, "pending": 1}`},
	{Name: "discard-row", Method: "POST", Path: "/rest/discard", Cand: "cand", Body: `{"path": "/ipv6/address", "selector": "{row}"}`, Status: 200,
		Resp: `{"candidate": {"id": "` + exCand + `", "pending": 0}}`},
	{Name: "delete", Method: "DELETE", Path: "/rest/candidate/{cand}", Status: 200, Resp: `{"discarded": "` + exCand + `"}`},
}

var commitSteps = []step{
	{Hidden: true, Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand": "id"}},
	{Hidden: true, Method: "POST", Path: "/rest/ip/address", Cand: "cand", Body: v4Row, Status: 201, Bind: map[string]string{"row": "id"}},
	{Name: "dry-run", Method: "POST", Path: "/rest/commit", Cand: "cand", Body: `{"dry-run": true}`, Status: 409,
		Resp: `{
  "status": "needs-ack",
  "dry-run": true,
  "problems": ` + addrWarnings + `,
  "plan": [],
  "impact": {"max": "live", "count": {}}
}`},
	{Name: "commit", Method: "POST", Path: "/rest/commit", Cand: "cand", Body: `{"message": "Add eth0's address", ` + commitAck + `}`, Status: 200,
		Resp: `{
  "status": "applied",
  "rows": [
    ` + addrRow + `
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}},
  "rev": 1
}`},
	{Name: "waiting", Method: "GET", Path: "/rest/safe-mode", Status: 200,
		Resp: `{
  "confirm": {"rev": 1, "previous": 0, "deadline": "2026-11-16T09:35:00Z", "user": "admin"},
  "safe-mode": null
}`},
	{Name: "confirm", Method: "POST", Path: "/rest/commit/confirm", Body: `{}`, Status: 200, Resp: `{"confirmed": true}`},
	{Hidden: true, Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand2": "id"}},
	{Hidden: true, Method: "POST", Path: "/rest/ip/address", Cand: "cand2", Body: `{"interface": "eth0"}`, Status: 201, Bind: map[string]string{"row2": "id"}},
	{Name: "rejected", Method: "POST", Path: "/rest/commit", Cand: "cand2", Body: `{"message": "A row with no address"}`, Status: 422,
		Resp: `{
  "status": "rejected",
  "problems": [
    {
      "severity": "error",
      "code": "E-REQUIRED",
      "path": "/ip/address",
      "id": "` + exRow2 + `",
      "field": "address",
      "rule": "required",
      "message": "must be set"
    }
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}}
}`},
	{Name: "rollback", Method: "POST", Path: "/rest/rollback", Body: `{"to": 0, "dry-run": true}`, Status: 200,
		Resp: `{
  "status": "ok",
  "dry-run": true,
  "rows": [
    {
      "path": "/ip/address",
      "id": "` + exRow + `",
      "op": "remove",
      "fields": [
        {"name": "address", "old": "192.0.2.10/24", "new": null, "impact": "flap"},
        {"name": "interface", "old": "eth0", "new": null, "impact": "flap"}
      ],
      "impact": "flap"
    }
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}}
}`},
}

var statusSteps = []step{
	{Hidden: true, Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand": "id"}},
	{Hidden: true, Method: "POST", Path: "/rest/ip/address", Cand: "cand", Body: v4Row, Status: 201, Bind: map[string]string{"row": "id"}},
	{Hidden: true, Method: "POST", Path: "/rest/commit", Cand: "cand", Body: `{"message": "Add eth0's address", ` + commitAck + `}`, Status: 200},
	{Hidden: true, Method: "POST", Path: "/rest/commit/confirm", Body: `{}`, Status: 200},
	{Name: "status", Method: "GET", Path: "/rest/status", Status: 200, Resp: `{"running": 1, "head": 1, "alarms": []}`},
	{Name: "alarm", Method: "GET", Path: "/rest/alarm", Status: 200,
		Resp: `{
  "alarms": [],
  "counts": {"critical": 0, "error": 0, "warning": 0, "info": 0, "acknowledged": 0, "highest": "none"}
}`},
	{Name: "history", Method: "GET", Path: "/rest/history?limit=10", Status: 200,
		Resp: `{
  "commits": [
    {
      "rev": 1,
      "parent": 0,
      "time": "2026-11-16T09:30:00Z",
      "author": "admin",
      "via": "api",
      "source": "api",
      "message": "Add eth0's address",
      "status": "applied",
      "prev-hash": ""
    }
  ]
}`},
	{Name: "history-one", Method: "GET", Path: "/rest/history/1", Status: 200,
		Resp: `{
  "rev": 1,
  "parent": 0,
  "author": "admin",
  "message": "Add eth0's address",
  "status": "applied",
  "diff": [
    ` + addrRow + `
  ]
}`},
	{Name: "history-diff", Method: "GET", Path: "/rest/history/diff?from=0&to=1", Status: 200,
		Resp: `{
  "from": 0,
  "to": 1,
  "rows": [
    ` + addrRow + `
  ]
}`},
	{Name: "history-verify", Method: "GET", Path: "/rest/history/verify", Status: 200, Resp: `{"ok": true, "detail": {}}`},
	{Name: "audit", Method: "GET", Path: "/rest/audit?event=commit&limit=2", Status: 200,
		Resp: `{
  "entries": [
    {
      "seq": 4,
      "time": "2026-11-16T09:30:00Z",
      "user": "admin",
      "via": "api",
      "event": "commit.start",
      "result": "success",
      "detail": "Add eth0's address",
      "prev-hash": "f96ea41dcb403f76112da20cebff35ad4bbffa0d8781299e97a8e7da480a445c",
      "hash": "66da0d7e2de296c2b1daa5d4a71560792077afc8cb30e6353ea365cedc1377f7"
    },
    {
      "seq": 5,
      "event": "commit.record",
      "commit-id": 1,
      "result": "success"
    }
  ]
}`},
	{Name: "audit-verify", Method: "GET", Path: "/rest/audit/verify", Status: 200, Resp: `{"ok": true, "break": null}`},
}

var configSteps = []step{
	{Hidden: true, Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand": "id"}},
	{Hidden: true, Method: "POST", Path: "/rest/ip/address", Cand: "cand", Body: v4Row, Status: 201, Bind: map[string]string{"row": "id"}},
	{Hidden: true, Method: "POST", Path: "/rest/commit", Cand: "cand", Body: `{"message": "Add eth0's address", ` + commitAck + `}`, Status: 200},
	{Hidden: true, Method: "POST", Path: "/rest/commit/confirm", Body: `{}`, Status: 200},
	{Name: "export-cli", Method: "GET", Path: "/rest/export?path=/ip/address", Status: 200, Text: true,
		Resp: `# Flintwall config, schema version ` + strconv.Itoa(schema.Version) + `, box flintwall, revision 1 (running), 2026-11-16T09:30:00Z
# subtree /ip/address: importing this replaces only what's under it
/ip/address add address=192.0.2.10/24 interface=eth0
`},
	{Name: "export-json", Method: "GET", Path: "/rest/export?format=json", Status: 200,
		Resp: `{
  "format": "flintwall-config",
  "schema-version": ` + strconv.Itoa(schema.Version) + `,
  "objects": {
    "/ip/address": [
      {"id": "` + exRow + `", "fields": {"address": "192.0.2.10/24", "interface": "eth0"}}
    ]
  }
}`},
	{Hidden: true, Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand2": "id"}},
	{Name: "import", Method: "POST", Path: "/rest/import", Cand: "cand2", Body: `{"text": "/ip/address add address=198.51.100.10/24 interface=eth1\n", "mode": "merge"}`, Status: 200,
		Resp: `{"candidate": {"id": "` + exCand2 + `", "base": 1, "pending": 1}}`},
}

var sessionSteps = []step{
	{Name: "start", Method: "POST", Path: "/rest/session", Body: `{"via": "cli", "interactive": true}`, Status: 201, Bind: map[string]string{"sess": "id"},
		Resp: `{
  "id": "` + exSess + `",
  "user": "admin",
  "via": "api",
  "started": "2026-11-16T09:30:00Z",
  "last-active": "2026-11-16T09:30:00Z",
  "interactive": true
}`},
	{Name: "mode", Method: "PATCH", Path: "/rest/session", Header: map[string]string{"X-Flintwall-Session": "{sess}"}, Body: `{"commit-mode": "auto"}`, Status: 200,
		Resp: `{"id": "` + exSess + `", "commit-mode": "auto"}`},
	{Name: "safe-on", Method: "POST", Path: "/rest/safe-mode", Header: map[string]string{"X-Flintwall-Session": "{sess}"}, Body: `{"action": "on", "timeout": "5m"}`, Status: 200,
		Resp: `{
  "owner": "admin",
  "session": "` + exSess + `",
  "since": "2026-11-16T09:30:00Z",
  "checkpoint": 0,
  "commits": 0,
  "grace": "30s",
  "deadline": "2026-11-16T09:35:00Z"
}`},
	{Name: "safe-get", Method: "GET", Path: "/rest/safe-mode", Status: 200,
		Resp: `{
  "confirm": null,
  "safe-mode": {"owner": "admin", "session": "` + exSess + `", "grace": "30s"}
}`},
	{Name: "safe-off", Method: "POST", Path: "/rest/safe-mode", Header: map[string]string{"X-Flintwall-Session": "{sess}"}, Body: `{"action": "off"}`, Status: 200, Resp: `{"safe-mode": null}`},
	{Name: "end", Method: "DELETE", Path: "/rest/session", Header: map[string]string{"X-Flintwall-Session": "{sess}"}, Status: 200, Resp: `{"ended": "` + exSess + `"}`},
}

var errorSteps = []step{
	{Hidden: true, Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand": "id"}},
	{Name: "type", Method: "POST", Path: "/rest/ip/address", Cand: "cand", Body: `{"interface": "eth0", "address": "nonsense"}`, Status: 400, Resp: `{
  "type": "urn:flintwall:problem:E-TYPE",
  "title": "Bad Request",
  "status": 400,
  "path": "/ip/address",
  "field": "address",
  "rule": "type",
  "problems": [
    {
      "severity": "error",
      "code": "E-TYPE",
      "path": "/ip/address",
      "id": "01M7HV81HCCGVMNR7NCAX086V2",
      "field": "address",
      "rule": "type",
      "message": "must be an IPv4 prefix with no zone, such as 192.0.2.0/24"
    }
  ]
}`},
	{Name: "unknown", Method: "POST", Path: "/rest/ip/address", Cand: "cand", Body: `{"interface": "eth0", "adress": "192.0.2.10/24"}`, Status: 400, Resp: `{
  "type": "urn:flintwall:problem:E-UNKNOWN",
  "title": "Bad Request",
  "status": 400,
  "detail": "/ip/address adress: no such field on /ip/address",
  "path": "/ip/address",
  "field": "adress",
  "rule": "unknown-field"
}`},
	{Name: "nocand", Method: "POST", Path: "/rest/ip/address", Body: v4Row, Status: 400, Resp: `{
  "type": "urn:flintwall:problem:E-CANDIDATE",
  "title": "Bad Request",
  "status": 400,
  "detail": "/rest/ip/address: this needs a candidate: send X-Flintwall-Candidate. Changes are always staged",
  "rule": "candidate-required"
}`},
	{Name: "nopath", Method: "GET", Path: "/rest/ip/adress", Status: 404, Resp: `{
  "type": "urn:flintwall:problem:E-PATH",
  "title": "Not Found",
  "status": 404,
  "detail": "/rest/ip/adress: no such path"
}`},
	{Name: "norow", Method: "GET", Path: "/rest/ip/address/" + exRow, Status: 404, Resp: `{
  "type": "urn:flintwall:problem:E-ROW",
  "title": "Not Found",
  "status": 404,
  "detail": "/ip/address: no row ` + exRow + `"
}`},
	{Name: "method", Method: "DELETE", Path: "/rest/status", Status: 405, Resp: `{
  "type": "urn:flintwall:problem:E-METHOD",
  "title": "Method Not Allowed",
  "status": 405,
  "detail": "/rest/status: DELETE isn't supported here"
}`},
	{Name: "nocandidate", Method: "POST", Path: "/rest/ip/address", Header: map[string]string{"X-Flintwall-Candidate": exCand2}, Body: v4Row, Status: 404, Resp: `{
  "type": "urn:flintwall:problem:E-CANDIDATE",
  "title": "Not Found",
  "status": 404,
  "detail": "no such candidate"
}`},
}

// tokenSteps make a token on the local socket, as an administrator: a group that may use the API, a
// user in it, and the token. A group's login-channels and a user's allowed-address are what the token's
// rights are cut down to.
var tokenSteps = []step{
	{Hidden: true, Method: "POST", Path: "/rest/candidate", Status: 201, Bind: map[string]string{"cand": "id"}},
	{Name: "group", Method: "POST", Path: "/rest/system/user/group", Cand: "cand",
		Body: `{"name": "api-ops", "path-rules": ["/ip:read,write", "/ipv6:read,write"], "permissions": ["commit"], "login-channels": ["api"]}`, Status: 201, Resp: `{"pending": 1}`},
	{Name: "user", Method: "POST", Path: "/rest/system/user", Cand: "cand",
		Body: `{"name": "automation", "group": "api-ops", "allowed-address": ["192.0.2.0/24", "2001:db8::/32"]}`, Status: 201, Resp: `{"pending": 2}`},
	{Name: "token", Method: "POST", Path: "/rest/system/user/api-token", Cand: "cand",
		Body: `{"name": "backup-script", "user": "automation", "scope": ["/ip:read,write", "/ipv6:read,write"], "permissions": ["commit"], "allowed-from": ["192.0.2.0/24", "2001:db8::/32"]}`, Status: 201,
		Resp: `{
  "pending": 3,
  "revealed": [
    {
      "path": "/system/user/api-token",
      "field": "secret",
      "value": "fwt_EXAMPLE0000000000_this-is-not-a-real-token-this-is-not-a-real"
    }
  ]
}`},
}
