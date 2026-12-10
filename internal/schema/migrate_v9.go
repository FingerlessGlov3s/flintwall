package schema

import "slices"

// migrateV9 is the migration from schema version 8 to 9 (A-5582, A-5583).
//
//   - A DHCP client's check-gateway is default-route-check, the name a PPP client's setting has (A-5582). An
//     absent field stays absent.
//   - A PPPoE client's add-default-route defaults to yes (A-5583). A row that never said stored no by default, so
//     the migration pins no on it: the upgrade changes no route. A row that said yes or no keeps it.
func migrateV9(objects map[string]any) error {
	if err := migrateTable(objects, renamesV9); err != nil {
		return err
	}
	rows, err := migrateRows(objects, v9PPPoE)
	if err != nil {
		return err
	}
	for _, f := range rows {
		if _, set := f["add-default-route"]; !set {
			f["add-default-route"] = false
		}
	}
	return nil
}

// v9PPPoE is the path whose add-default-route default changed in version 9.
const v9PPPoE = "/interface/pppoe-client"

// MigrateTextRowV9 brings the fields of one row of a version 8 text export to version 9, by the same rules.
func MigrateTextRowV9(path string, fields map[string]string) error {
	if err := migrateTextRow(path, fields, renamesV9); err != nil {
		return err
	}
	if _, set := fields["add-default-route"]; path == v9PPPoE && !set {
		fields["add-default-route"] = "no"
	}
	return nil
}

var renamesV9 = []rename{{Path: "/ip/dhcp-client", Field: "check-gateway", To: "default-route-check"}}

// RenamesV9 is the table of version 9 renames, copied, for the tests that check it against the registry.
func RenamesV9() []RenameInfo {
	out := make([]RenameInfo, 0, len(renamesV9))
	for _, r := range renamesV9 {
		out = append(out, RenameInfo{Path: r.Path, Old: r.Field, New: r.To})
	}
	return out
}

// stagedV9 is the version 9 migration for one staged change: the rename, by name, in what it sets and unsets, and
// the pin for a PPPoE row that is new in the candidate (no row of its id in the running config). A change to an
// existing row holds only what it changes, and the stored row already has its pin from migrateV9, so pinning
// there would write over a stored yes.
func stagedV9(c StagedChange, locate func(string) string) []StagedChange {
	if c.Path == "/ip/dhcp-client" {
		if v, ok := c.Set["check-gateway"]; ok {
			if _, taken := c.Set["default-route-check"]; !taken {
				c.Set["default-route-check"] = v
				delete(c.Set, "check-gateway")
			}
		}
		for i, n := range c.Unset {
			if n == "check-gateway" {
				c.Unset[i] = "default-route-check"
			}
		}
	}
	if c.Path == v9PPPoE && c.Set != nil && locate(c.ID) == "" {
		if _, set := c.Set["add-default-route"]; !set && !slices.Contains(c.Unset, "add-default-route") {
			c.Set["add-default-route"] = false
		}
	}
	return []StagedChange{c}
}
