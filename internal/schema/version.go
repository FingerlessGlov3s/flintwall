//go:build !schematest

package schema

// Version is the schema version of configs this build writes. A release that changes the meaning of
// stored config raises it and ships a migration.
const Version = 9

// Migrations is every migration this build carries, oldest first.
var Migrations = []Migration{{From: 1, Apply: migrateV2}, {From: 2, Apply: migrateV3}, {From: 3, Apply: migrateV4}, {From: 4, Apply: migrateV5}, {From: 5, Apply: migrateV6}, {From: 6, Apply: migrateV7}, {From: 7, Apply: migrateV8}, {From: 8, Apply: migrateV9}}
