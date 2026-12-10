//go:build !unix

package box

import "errors"

// Lock is refused where there is no flock: fw-update only runs on the box.
func (u *Updater) Lock() (func(), error) {
	return nil, errors.New("fw-update's lock needs a Unix system")
}
