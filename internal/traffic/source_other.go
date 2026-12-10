//go:build !linux

package traffic

import "errors"

// OpenSource needs a Linux packet socket.
func OpenSource(Spec) (Source, error) { return nil, errors.New("traffic needs Linux") }
