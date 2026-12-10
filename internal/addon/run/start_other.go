//go:build !linux

package run

import "errors"

func (r *Runner) start(*proc) error { return refuse(errors.New("addons run only on Linux")) }
