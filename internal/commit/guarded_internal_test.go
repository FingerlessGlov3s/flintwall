package commit

import (
	"sort"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

// guardList is the settings outside /system/user worth a login or the secrets, written out from the owner's
// answers (A-3931 to A-3932, A-507) and a sweep of the schema: an independent list the schema's marks are
// held to both ways, so a mark cannot be dropped, or a setting marked, without this list changing with it.
var guardList = map[string]string{
	"field /system/service/ssh trusted-user-ca":   schema.GuardLogin,
	"field /system/service/ssh revoked-keys":      schema.GuardLogin,
	"field /system/ha disabled":                   schema.GuardLogin,
	"field /system/ha config-role":                schema.GuardLogin,
	"field /system/ha peer-certificate":           schema.GuardLogin,
	"field /system/ha/sync interface":             schema.GuardLogin,
	"field /system/ha/sync local-address":         schema.GuardLogin,
	"field /system/ha/sync peer-address":          schema.GuardLogin,
	"action /system/ha pair":                      schema.GuardLogin,
	"action /system/ha promote-config":            schema.GuardLogin,
	"action /system/ha resync-config":             schema.GuardLogin,
	"field /system/backup passphrase":             schema.GuardSecrets,
	"field /system/backup include-secrets":        schema.GuardSecrets,
	"field /system/backup backup-datasets":        schema.GuardSecrets,
	"rows /system/backup/target":                  schema.GuardSecrets,
	"field /system/addon/settings allow-unsigned": schema.GuardAddon,
	"field /system/addon/settings trusted-keys":   schema.GuardAddon,
}

func guardMarks(t *testing.T) (*schema.Registry, map[string]string) {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range reg.Paths() {
		o := reg.Object(p)
		if o.Guard != "" {
			got["rows "+p] = o.Guard
		}
		for _, f := range o.Fields {
			if f.Guard != "" {
				got["field "+p+" "+f.Name] = f.Guard
			}
		}
		for _, a := range o.Actions {
			if a.Guard != "" {
				got["action "+p+" "+a.Name] = a.Guard
			}
		}
	}
	return reg, got
}

func TestTheGuardListIsTheSchemasMarks(t *testing.T) {
	_, got := guardMarks(t)
	var diff []string
	for k, v := range guardList {
		if got[k] != v {
			diff = append(diff, "the schema marks "+k+" "+got[k]+", the list says "+v)
		}
	}
	for k, v := range got {
		if guardList[k] == "" {
			diff = append(diff, "the schema marks "+k+" "+v+", which the list does not name")
		}
	}
	sort.Strings(diff)
	for _, d := range diff {
		t.Error(d)
	}
}

// Every marked setting, from the schema itself, is held by the one rule: each field and object the registry
// marks is changed between two configs, and the change is refused to a narrow person, to a token holding every
// permission a token can, and (for a login setting) named among the ways in a web session gives its password
// for; and let through for an actor that holds what the guard asks, and for root and the box. A secrets setting
// is asked only while the backups carry secrets or volumes: the same change with neither is let through. A
// mark added tomorrow is held by this test with no new line in it.
func TestEveryGuardedSettingIsHeld(t *testing.T) {
	reg, got := guardMarks(t)
	e := &Engine{reg: reg, sessions: map[string]*Session{}}
	allow := func(string, string) bool { return true }
	perms := func(ps ...Perm) map[Perm]bool {
		m := map[Perm]bool{PermRead: true, PermWrite: true, PermCommit: true}
		for _, p := range ps {
			m[p] = true
		}
		return m
	}
	narrow := Actor{User: "ned", Via: "ssh", Perms: perms(), Allow: allow}
	tokenPerms := perms(PermRollback, PermSafeMode, PermSecrets, PermTools, PermCapture, PermReboot, PermUserAdmin, PermAddon, PermUpdate)
	token := Actor{User: "fay", Via: "api", Token: "t1", Perms: tokenPerms, Allow: allow}
	wide := Actor{User: "fay", Via: "ssh", Perms: AllPerms(), Allow: allow}
	web := wide
	web.Via = "web"
	root := Actor{User: "root", Via: "ssh", Perms: AllPerms()}
	for key, guard := range got {
		kind, rest, _ := strings.Cut(key, " ")
		if kind == "action" {
			continue // held on the product's path by TestGuardedPairingActions
		}
		path, field, _ := strings.Cut(rest, " ")
		o := reg.Object(path)
		id := schema.SingletonID
		if o.Kind != schema.Singleton {
			id = "row1"
		}
		yes, _ := schema.Bool.Normalize(true)
		secretsOn := schema.NewRow(schema.SingletonID, "").With("include-secrets", yes)
		put := func(c *schema.Config, p string, r schema.Row) *schema.Config {
			b := c.Edit()
			b.Put(p, r)
			return b.Done()
		}
		// prev and next differ in the marked setting alone; for a secrets setting, both carry the secrets
		// (include-secrets itself is turned on).
		prev := schema.EmptyConfig()
		if guard == schema.GuardSecrets && field != "include-secrets" {
			prev = put(prev, system.BackupPath, secretsOn)
		}
		var next *schema.Config
		switch {
		case field == "":
			next = put(prev, path, schema.NewRow(id, ""))
		case path == system.BackupPath:
			base, _ := prev.Row(system.BackupPath, schema.SingletonID)
			if base.ID == "" {
				base = schema.NewRow(schema.SingletonID, "")
			}
			next = put(prev, path, base.With(field, o.Field(field).Type.Example()))
		default:
			next = put(prev, path, schema.NewRow(id, "").With(field, o.Field(field).Type.Example()))
		}
		t.Run(key, func(t *testing.T) {
			if len(e.guardChanges(prev, next)) == 0 {
				t.Fatalf("the change of %s is not seen", key)
			}
			for who, a := range map[string]Actor{"a narrow person": narrow, "a token with every permission a token holds": token} {
				p := e.guardProblems(prev, next, a)
				want := "E-PERM"
				if guard == schema.GuardLogin {
					want = "E-GROUP-5"
					if a.Token != "" {
						want = "E-USER-7"
					}
				}
				if guard == schema.GuardSecrets && a.Token != "" || guard == schema.GuardAddon && a.Token != "" {
					// The token holds backup-secrets and addon: let through, as a person with them is.
					if len(p) != 0 {
						t.Errorf("%s holding the permission: %v", who, p)
					}
					continue
				}
				if len(p) == 0 || p[0].Code != want {
					t.Errorf("%s: %v, want %s", who, p, want)
				}
			}
			for who, a := range map[string]Actor{"a person who holds everything": wide, "root": root, "the box": System} {
				if p := e.guardProblems(prev, next, a); len(p) != 0 {
					t.Errorf("control: %s: %v", who, p)
				}
			}
			ways := e.webLoginWays(prev, next, web)
			named := false
			for _, w := range ways {
				named = named || strings.Contains(w, path)
			}
			if guard == schema.GuardLogin && !named {
				t.Errorf("a web session is not asked its password for it: %v", ways)
			}
			if guard != schema.GuardLogin && named {
				t.Errorf("a web session is asked its password for a %s setting: %v", guard, ways)
			}
			if guard == schema.GuardSecrets && field != "include-secrets" && field != "backup-datasets" {
				// Control: with no secrets or volumes going in, a narrow person may.
				drop := func(c *schema.Config) *schema.Config {
					b := c.Edit()
					if r, ok := c.Row(system.BackupPath, schema.SingletonID); ok {
						b.Put(system.BackupPath, schema.NewRow(schema.SingletonID, "").With(field, r.Get(field)))
					}
					return b.Done()
				}
				p0, n0 := drop(prev), drop(next)
				if backupsCarrySecrets(n0) {
					t.Fatal("the control still carries secrets")
				}
				if p := e.guardProblems(p0, n0, narrow); len(p) != 0 {
					t.Errorf("control: with no secrets going in: %v", p)
				}
			}
		})
	}
}
