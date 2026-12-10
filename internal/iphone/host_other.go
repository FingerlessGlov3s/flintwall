//go:build !linux

package iphone

import (
	"context"
	"errors"
)

// OSHost has no pairing tools off Linux.
type OSHost struct{}

var errOS = errors.New("pairing needs the box's own system")

func (OSHost) Installed() bool                                      { return false }
func (OSHost) Prepare(int, int) error                               { return errOS }
func (OSHost) StartMux(context.Context) error                       { return errOS }
func (OSHost) StopMux(context.Context) error                        { return nil }
func (OSHost) MuxRunning() bool                                     { return false }
func (OSHost) Pair(context.Context, string, string) (string, error) { return "", errOS }
