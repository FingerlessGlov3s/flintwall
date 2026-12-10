package netdev

import (
	"context"
	"errors"
	"time"
)

type (
	ctxT  = context.Context
	timeT = time.Time
)

var (
	baseTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	errBoom  = errors.New("no answer")
)

func bg() context.Context { return context.Background() }
