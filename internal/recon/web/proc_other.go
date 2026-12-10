//go:build !linux

package web

import "errors"

// startProcess has nowhere to run the web process off Linux: the appliance is Linux, and a
// development build on another system serves nothing.
func startProcess(ProcSpec) (Proc, error) {
	return nil, errors.New("the web process runs on Linux only")
}
