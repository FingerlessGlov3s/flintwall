package dns

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

// execAs runs a program as the resolver's account, with no supplementary groups and no ambient
// capabilities, for the config check: unbound-checkconf reads the custom text, and a check that
// runs as root would read whatever that text names as root (A-2060). With no account set (a
// build or a test without one) it runs as the caller. An account that is set and missing is an
// error, not a fall back to root.
func execAs(account string) func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	return func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		if account != "" {
			u, err := user.Lookup(account)
			if err != nil {
				return nil, fmt.Errorf("the resolver's account %s doesn't exist, so the config can't be checked as it", account)
			}
			uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
			gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("the resolver's account %s has no numeric ids", account)
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}}
			// The daemon's own directory may be one the account cannot enter, which unbound-checkconf reports.
			cmd.Dir = "/"
		}
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		return cmd.CombinedOutput()
	}
}
