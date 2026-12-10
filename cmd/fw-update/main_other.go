//go:build !linux

package main

import (
	"context"
	"errors"
	"io"

	"flintwall.org/flintwall/internal/update/box"
)

var errBox = errors.New("fw-update runs on a Flintwall box, which is Linux")

func newUpdater() (*box.Updater, error) { return nil, errBox }

func runTrial(context.Context, *box.Updater, io.Writer) error { return errBox }

func runSelfTest(context.Context, *box.Updater, []string, io.Writer) error {
	return errors.New("the self-test is Linux's")
}

func selfTestContinue(context.Context, *box.Updater) error { return nil }
