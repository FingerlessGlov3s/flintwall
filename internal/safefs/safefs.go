// Package safefs is how root works with files in a directory another user can write in: a daemon's
// own run or state directory. Nothing here follows a symbolic link at the name it is given, an owner
// or mode is set on an open descriptor, never by path, a new file is always a fresh one (O_EXCL), and
// a read refuses anything that is not a regular file and stops at a size limit. A directory made for
// a daemon must sit in one that only root (or the caller) can change, so the daemon can't swap the
// directory itself (A-1960).
//
// A daemon that parses what the network sends runs as its own user so that a fault in it stays
// there. Root writing, chowning or reading by path where that user can plant a link undoes that: the
// daemon points the name at a file of its choosing and waits for root to act on it.
package safefs

import "errors"

// ErrLink is returned when the name is a symbolic link.
var ErrLink = errors.New("is a symbolic link, which is not followed here")

// ErrNotRegular is returned for a read of something that is not a regular file: a FIFO, a device, a
// socket or a directory.
var ErrNotRegular = errors.New("is not a regular file")

// ErrTooLarge is returned for a read of a file over its limit.
var ErrTooLarge = errors.New("is larger than it can be")

// ErrUnsafeParent is returned when a directory would be made, or given to a user, inside one that
// someone other than root or this process can change.
var ErrUnsafeParent = errors.New("is in a directory another user can change")
