package schema

import "fmt"

// migrateV3 is the migration from schema version 2 to 3 (A-3465, A-3466): one word for no limit,
// switches that read yes and no, and disabled in place of enabled. It is driven by renamesV3, and is a
// pure function on the decoded document, which it reads as the stored form: path to rows, each row
// {id, pos, fields}.
//
//   - A stored enabled becomes disabled with the opposite value. An absent one stays absent: the new
//     default is the old default inverted, so the meaning holds.
//   - A stored word is mapped. An enum that becomes a bool stores true or false.
//   - A stored value the table does not know for an enum it names is an error: the config was not one
//     this build's version 2 wrote, and guessing would flip a setting.
//
// Personal rows (the preferences) are not config and are not seen here.
func migrateV3(objects map[string]any) error { return migrateTable(objects, renamesV3) }

// migrateTable runs one version's table of renames over the stored form of a config.
func migrateTable(objects map[string]any, table []rename) error {
	for _, r := range table {
		if r.Arg != "" {
			continue
		}
		rows, err := migrateRows(objects, r.Path)
		if err != nil {
			return err
		}
		for _, fields := range rows {
			if err := r.apply(fields); err != nil {
				return fmt.Errorf("%s: %w", r.Path, err)
			}
		}
	}
	return nil
}

func (r rename) apply(fields map[string]any) error {
	v, ok := fields[r.Field]
	if !ok {
		return nil
	}
	to := r.To
	if to == "" {
		to = r.Field
	}
	var nv any
	switch {
	case r.Invert:
		b, isBool := v.(bool)
		if !isBool {
			return fmt.Errorf("%s is neither true nor false", r.Field)
		}
		nv = !b
	case r.ToBool != nil:
		s, _ := v.(string)
		b, known := r.ToBool[s]
		if !known {
			return fmt.Errorf("%s holds a value this version did not write", r.Field)
		}
		nv = b
	case r.Words != nil:
		s, isStr := v.(string)
		switch {
		case isStr && r.Words[s] != "":
			nv = r.Words[s]
		case r.Closed:
			return fmt.Errorf("%s holds a value this version did not write", r.Field)
		default:
			nv = v
		}
	default:
		nv = v
	}
	if to != r.Field {
		if _, taken := fields[to]; taken {
			return fmt.Errorf("%s and %s are both set", r.Field, to)
		}
		delete(fields, r.Field)
	}
	fields[to] = nv
	return nil
}

// MigrateTextRowV3 brings the fields of one row of a version 2 text export, as the words field=value
// give them, to version 3, by the same table the stored form is migrated by. The values are text: a
// switch is yes or no, and a word is the word.
func MigrateTextRowV3(path string, fields map[string]string) error {
	return migrateTextRow(path, fields, renamesV3)
}

// migrateTextRow is one version's table of renames over one row of a text export.
func migrateTextRow(path string, fields map[string]string, table []rename) error {
	for _, r := range table {
		if r.Path != path || r.Arg != "" {
			continue
		}
		v, ok := fields[r.Field]
		if !ok {
			continue
		}
		to := r.To
		if to == "" {
			to = r.Field
		}
		var nv string
		switch {
		case r.Invert:
			switch v {
			case "yes", "true":
				nv = "no"
			case "no", "false":
				nv = "yes"
			default:
				return fmt.Errorf("%s is neither yes nor no", r.Field)
			}
		case r.ToBool != nil:
			b, known := r.ToBool[v]
			if !known {
				return fmt.Errorf("%s holds a value this version did not write", r.Field)
			}
			nv = map[bool]string{true: "yes", false: "no"}[b]
		case r.Words != nil:
			if w := r.Words[v]; w != "" {
				nv = w
			} else if r.Closed {
				return fmt.Errorf("%s holds a value this version did not write", r.Field)
			} else {
				nv = v
			}
		default:
			nv = v
		}
		if to != r.Field {
			if _, taken := fields[to]; taken {
				return fmt.Errorf("%s and %s are both given", r.Field, to)
			}
			delete(fields, r.Field)
		}
		fields[to] = nv
	}
	return nil
}
