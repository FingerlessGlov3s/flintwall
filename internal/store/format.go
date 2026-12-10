package store

import (
	"errors"
	"fmt"
)

// The stored formats (update flow, m10-plan stage 12). Each file the state dataset keeps for the core to
// read again after an update carries its format number, so an older core that is activated over a newer
// one's state says so and stops, instead of reading a file it half understands. A file with no number was
// written before the numbers existed and is format 1. The audit log's entries carry a number only from
// format 2 on, so the entries of format 1 (and their hashes) are the bytes they always were.
const (
	SecretFormat = 1 // one secret's file
	AnchorFormat = 1 // the commit log's anchor
	AuditFormat  = 1 // an audit entry
	// ManagedFormat is the managed store's file, which the commit engine reads.
	ManagedFormat = 1
	// KeepAuthFormat is the users and keys a newer core leaves for an older one to apply at its start
	// (keep-auth, A-1882): the commit engine reads it.
	KeepAuthFormat = 1
	// CandidateFormat is a candidate's file, which the commit engine reads. Format 1 is the whole
	// candidate in one JSON document with no number (<id>.json); format 2 is the journal (<id>.jsonl),
	// whose first record carries the number (A-2093); format 3 adds the schema version the changes were
	// staged under, so an update that moves the schema can migrate them (A-4072).
	CandidateFormat = 3

	// maxFormat is the highest number any of the above reads through Dir.Load, which refuses a key it
	// does not know, and tells a file of a newer format from a damaged one with it. A journal candidate
	// is not read through Dir.Load, and a whole one is format 1.
	maxFormat = max(SecretFormat, AnchorFormat, AuditFormat, ManagedFormat, KeepAuthFormat)
)

// ErrNewerFormat marks a stored file written by a newer Flintwall than this one can read.
var ErrNewerFormat = errors.New("written by a newer Flintwall")

// CheckFormat refuses a file whose number is above what this build reads. A zero is a file from before
// the numbers, which is format 1.
func CheckFormat(what string, found, supported int) error {
	if found > supported {
		return fmt.Errorf("%s is format %d, %w (this one reads up to format %d): activate the newer version again, or restore from a backup made on this one",
			what, found, ErrNewerFormat, supported)
	}
	return nil
}
