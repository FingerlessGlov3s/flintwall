package system

import (
	"errors"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/schema"
)

// GroupPath is /system/user/group.
const GroupPath = auth.GroupPath

// BuiltinGroups are the groups in code, which a group of your own can't take the name of (A-1490).
var BuiltinGroups = []string{"full", "read"}

// groupRule is a path rule as written, <prefix>:<verbs>, in one spelling.
var groupRule = func() schema.StringType {
	t := schema.Canonical(256, func(s string) (string, error) {
		r, ok := auth.ParseRule(strings.TrimSpace(s))
		if !ok {
			return "", errors.New("must be <path-prefix>:<verbs>, such as /firewall:read,write or /system/user:!write")
		}
		return r.String(), nil
	})
	t.Sample = "/system/user:read"
	return t
}()

// Group is /system/user/group: permission sets by path prefix, for the users of the box (A-1490).
var Group = schema.Object{
	Path: GroupPath, Title: "User groups", Kind: schema.Collection, Key: "name",
	Help: "Groups of your own: path rules, permissions and the channels a member may log in on. A user's group names one of these, or a built-in: full (everything) and read (read everywhere, over ssh and the API). A change applies at the next request, in open sessions too.",
	Fields: []schema.Field{
		{Name: "name", Type: schema.Matching(32, `^[a-z][a-z0-9_.-]*$`, "must be 1 to 32 lowercase letters, digits, _, . and -, starting with a letter"),
			Required: true, Impact: live, Group: general, Help: "The group's name, which a user's group names. full and read are the built-in groups' and can't be used."},
		{Name: "path-rules", Type: schema.Set(groupRule, 128), Impact: live, Group: "Access",
			Help: "<path-prefix>:<verbs>, such as /firewall:read,write. The longest prefix that mentions the verb decides, a ! before a verb takes it away at that prefix, and a path no rule covers is refused. read never returns a secret's value. Some settings ask more than a write on their path: the SSH service's CA and revoked keys and HA pairing need a group that holds everything, the backups' secrets need backup-secrets, addon trust needs addon, and changing when a trigger's hold or kill acts needs write on what it acts on."},
		{Name: "permissions", Type: schema.Set(schema.Enum(auth.AllPerms...), len(auth.AllPerms)), Impact: live, Group: "Access",
			Help: permissionsHelp()},
		{Name: "login-channels", Type: schema.Set(schema.Enum(auth.Channels...), len(auth.Channels)), Default: []any{"console", "ssh", "web"}, Impact: live, Group: "Login",
			Help: "Where a member may log in. api is needed for API tokens."},
		{Name: "totp-required", Type: schema.Bool, Default: false, Impact: live, Group: "Login",
			Help: "Every member must give a TOTP code on a password login, and enrol first if they have not. A user's own totp-required is also honoured."},
		{Name: "comment", Type: schema.String(256), Impact: live, Group: general, Help: "A note for whoever reads this next."},
	},
	Status: []schema.StatusField{
		{Name: "members", Type: schema.String(1024), Help: "The users in this group."},
		{Name: "builtin", Type: schema.Bool, Help: "Always no for a row; the built-in groups are listed by the builtins action."},
	},
	Actions: []schema.Action{
		{Name: "builtins", Shows: schema.ShowsTable, ShowsKey: "groups", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Lists the built-in groups with their rules, permissions and channels."},
		{Name: "check", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Says whether a user may do something, and the rule that decides it: give user and path with verb, or user and permission.", Args: []schema.Field{
			{Name: "user", Type: userName, Required: true, Help: "The user to check."},
			{Name: "path", Type: schema.String(256), Help: "A path, with verb."},
			{Name: "verb", Type: schema.Enum("read", "write"), Default: "read", Help: "read or write, for path."},
			{Name: "permission", Type: schema.Enum(auth.AllPerms...), Help: "A permission to check instead of a path."},
		}},
	},
	Validate: func(c *schema.RowCheck) {
		name := c.Get("name").Str()
		if slices.Contains(BuiltinGroups, name) {
			c.Error("E-GROUP-1", "name", "reserved", "is a built-in group's name: pick another")
		}
		rules := c.Get("path-rules").Items()
		write := false
		for _, it := range rules {
			r, ok := auth.ParseRule(it.Str())
			if !ok {
				continue
			}
			if c.Registry != nil && !knownPrefix(c.Registry, r.Prefix) {
				c.Error("E-GROUP-2", "path-rules", "prefix", r.Prefix+" is not a path of this box: a rule's prefix must be a path, such as /firewall or /interface")
			}
			if slices.Contains(r.Verbs, auth.Write) {
				write = true
				if (r.Prefix == "/system/user" || strings.HasPrefix(r.Prefix, "/system/user/")) && !strings.HasPrefix(r.Prefix, TokenPath) && !permitted(c, auth.PermUserAdmin) {
					c.Warn("W-GROUP-1", "path-rules", "no-user-admin", "write on "+r.Prefix+" has no effect without the user-admin permission, which a path rule cannot grant")
				}
			}
		}
		if permitted(c, auth.PermCommit) && !write {
			c.Error("E-GROUP-4", "permissions", "commit-needs-write", "commit needs write on at least one path, or it has nothing to commit")
		}
		if permitted(c, auth.PermRollback) && !permitted(c, auth.PermCommit) {
			c.Error("E-GROUP-4", "permissions", "rollback-needs-commit", "rollback needs the commit permission as well")
		}
		if permitted(c, auth.PermShell) {
			c.Warn("W-GROUP-2", "permissions", "shell", "shell is root on the box, whatever the path rules say")
		}
		if permitted(c, auth.PermDNSRaw) {
			c.Warn("W-GROUP-5", "permissions", "dns-raw", "dns-raw is root on the box through the resolver's custom text, whatever the path rules say")
		}
		if permitted(c, auth.PermCapture) {
			c.Warn("W-GROUP-3", "permissions", "capture", "capture exposes the contents of traffic")
		}
		if slices.ContainsFunc(c.Get("login-channels").Items(), func(v schema.Value) bool { return v.Str() == "api" }) &&
			!readsAnywhere(rules) {
			c.Warn("W-GROUP-4", "login-channels", "api-without-read", "the api channel is allowed, but no rule gives read anywhere, so a token for this group could do nothing")
		}
	},
}

func permitted(c *schema.RowCheck, perm string) bool {
	return slices.ContainsFunc(c.Get("permissions").Items(), func(v schema.Value) bool { return v.Str() == perm })
}

func readsAnywhere(rules []schema.Value) bool {
	for _, it := range rules {
		if r, ok := auth.ParseRule(it.Str()); ok && slices.Contains(r.Verbs, auth.Read) {
			return true
		}
	}
	return false
}

// knownPrefix reports whether a prefix is "/" or the path of an object, or leads to one.
func knownPrefix(reg *schema.Registry, prefix string) bool {
	if prefix == "/" {
		return true
	}
	for _, p := range reg.Paths() {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}

func permissionsHelp() string {
	var b strings.Builder
	b.WriteString("What a member may do beyond path rules.")
	for _, p := range auth.AllPerms {
		b.WriteString(" " + p + ": " + strings.ToLower(auth.PermHelp[p][:1]) + auth.PermHelp[p][1:])
	}
	return b.String()
}
