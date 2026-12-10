package schema

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
)

// migrateV2 is the migration from schema version 1 to 2 (A-3057, A-3058). It is a pure function on
// the decoded document, and it reads the objects as the stored form: path to rows, each row
// {id, pos, fields}.
//
//   - scrub-own-communities was a yes/no that defaulted to yes, and is now auto, yes or no, auto by
//     default, which leaves a customer and a route-server client alone. A stored true is yes and a
//     stored false is no. A peer or template with a role of customer or rs-client that stored nothing
//     scrubbed before and would stop, so it is pinned to yes: an upgrade changes nothing silently.
//   - alias-lengths was one range for both families, and is now IPv4's, with alias-lengths-ipv6 beside
//     it. A range that runs past 32 fits only IPv6, so it moves there. + and - fit both, and so does a
//     range of 32 or under (an IPv6 entry that short is rare, and the range stays valid for it), so
//     those are copied to the IPv6 setting and the IPv4 one keeps its value.
//   - a sensor's warn and crit were any text the number reader took (+85, 1e2, 85.) and are now a plain
//     decimal number. A value the old reading took is rewritten in the new form; one it
//     ignored (text, nan, inf) or that doesn't fit the new form (too large, too fine) is dropped, so the
//     driver's own limit applies, as it did while the text was ignored.
func migrateV2(objects map[string]any) error {
	// What each template stored, before it is migrated: a peer that stored nothing inherited it.
	templateNo := map[string]bool{}
	trows, err := migrateRowsWithID(objects, "/routing/bgp/template")
	if err != nil {
		return err
	}
	for _, r := range trows {
		if v, ok := r.fields["scrub-own-communities"]; ok && (v == false || v == "no") {
			templateNo[r.id] = true
		}
	}
	for _, path := range []string{"/routing/bgp/peer", "/routing/bgp/template"} {
		rows, err := migrateRowsWithID(objects, path)
		if err != nil {
			return err
		}
		for _, row := range rows {
			fields := row.fields
			switch v := fields["scrub-own-communities"].(type) {
			case bool:
				fields["scrub-own-communities"] = map[bool]string{true: "yes", false: "no"}[v]
			case nil:
				// Pinned only where the peer scrubbed before: a peer whose template stored no inherited that
				// no, and its own role does not change that.
				t, _ := fields["template"].(string)
				if r, _ := fields["role"].(string); (r == "customer" || r == "rs-client") && !templateNo[t] {
					fields["scrub-own-communities"] = "yes"
				}
			case string:
				// Already in the new form.
			default:
				return fmt.Errorf("%s: scrub-own-communities is neither yes nor no", path)
			}
		}
	}
	sensors, err := migrateRows(objects, "/system/health/sensor")
	if err != nil {
		return err
	}
	for _, fields := range sensors {
		for _, f := range []string{"warn", "crit"} {
			v, ok := fields[f].(string)
			if !ok {
				continue
			}
			if n, ok := sensorNumber(v); ok {
				fields[f] = n
			} else {
				delete(fields, f)
			}
		}
	}
	rows, err := migrateRows(objects, "/routing/prefix-list")
	if err != nil {
		return err
	}
	for _, fields := range rows {
		l, ok := fields["alias-lengths"].(string)
		if !ok {
			continue
		}
		var lo, hi int
		if n, _ := fmt.Sscanf(l, "{%d,%d}", &lo, &hi); n == 2 && hi > 32 {
			delete(fields, "alias-lengths")
		}
		if _, set := fields["alias-lengths-ipv6"]; !set {
			fields["alias-lengths-ipv6"] = l
		}
	}
	return nil
}

// migrateRows returns the field maps of the rows at path, none when the document has no such object.
func migrateRows(objects map[string]any, path string) ([]map[string]any, error) {
	raw, ok := objects[path]
	if !ok {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: rows must be a list", path)
	}
	var out []map[string]any
	for _, r := range list {
		row, ok := r.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: a row must be a JSON object", path)
		}
		fields, ok := row["fields"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: row fields must be a JSON object", path)
		}
		out = append(out, fields)
	}
	return out, nil
}

var plainSensorNumber = regexp.MustCompile(`^-?[0-9]{1,9}(\.[0-9]{1,6})?$`)

// sensorNumber is a stored sensor limit in the plain form, when the old reading took it as a finite
// number and the plain form can say it.
func sensorNumber(v string) (string, bool) {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "", false
	}
	n := strconv.FormatFloat(f, 'f', -1, 64)
	if !plainSensorNumber.MatchString(n) {
		return "", false
	}
	return n, true
}

type migrationRow struct {
	id     string
	fields map[string]any
}

// migrateRowsWithID is migrateRows with each row's id.
func migrateRowsWithID(objects map[string]any, path string) ([]migrationRow, error) {
	raw, ok := objects[path]
	if !ok {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: rows must be a list", path)
	}
	var out []migrationRow
	for _, r := range list {
		row, ok := r.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: a row must be a JSON object", path)
		}
		fields, ok := row["fields"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: row fields must be a JSON object", path)
		}
		id, _ := row["id"].(string)
		out = append(out, migrationRow{id, fields})
	}
	return out, nil
}
