package box

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/bootenv"
)

// migrateTimeout bounds the new image's migrate and preflight, which run as root before the
// trial's watchdog exists.
const migrateTimeout = 5 * time.Minute

// runWithDeadline runs a command under a deadline. The runner kills the process when the
// context ends; the error says so, so a hang is told apart from a failure.
func runWithDeadline(run bootenv.Runner, d time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	out, err := run(ctx, name, args...)
	if err != nil && (errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded)) {
		return out, fmt.Errorf("%s did not finish within %s and was stopped: %s", strings.Join(append([]string{name}, args...), " "), d, strings.TrimSpace(out))
	}
	return out, err
}
