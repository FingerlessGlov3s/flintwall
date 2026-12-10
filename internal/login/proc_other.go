//go:build !linux

package login

import "errors"

// procStat has no /proc to read off Linux, so no session record is ever found: a login is
// taken as made by password, which fails closed.
func procStat(int) (int, uint64, error) { return 0, 0, errors.New("no /proc here") }
