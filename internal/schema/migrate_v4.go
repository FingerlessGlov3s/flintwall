package schema

// migrateV4 is the migration from schema version 3 to 4 (A-3602, A-3603): the switches named after what
// they switch (schedule, serial, display), and none in place of the free-text words for off and never.
// It is driven by renamesV4, by the same rules as migrateV3: an absent field stays absent, a stored word
// is mapped, and a closed enum refuses a word this version did not write.
func migrateV4(objects map[string]any) error { return migrateTable(objects, renamesV4) }

// MigrateTextRowV4 brings the fields of one row of a version 3 text export to version 4.
func MigrateTextRowV4(path string, fields map[string]string) error {
	return migrateTextRow(path, fields, renamesV4)
}
