package netattach

import "strings"

// Swept is what Sweep did.
type Swept struct {
	// Removed are the plain files it removed: the leftovers of a manager that was killed before it
	// could unbind them (the binds were in its own mount namespace, so only the files stayed).
	Removed []string
	// Bound are the names it left alone because something is still bound there.
	Bound []string
}

// idOfName is the container id a namespace file is named for, from fw-<id>.
func idOfName(name string) (string, bool) {
	id, ok := strings.CutPrefix(name, "fw-")
	return id, ok && id != ""
}
