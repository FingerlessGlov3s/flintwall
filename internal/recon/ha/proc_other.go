//go:build !linux

package ha

import (
	"errors"
	"os"
	"os/exec"
	"time"
)

// keepalived and conntrackd run only on Linux; these let the subsystem's logic build elsewhere.

func startDetached([]string, *os.File) (*exec.Cmd, error) {
	return nil, errors.New("conntrackd runs only on Linux")
}

func procAlive(int, string) bool { return false }

func procStarted(int) time.Time { return time.Time{} }

func signalPID(int, string) error { return errors.New("signals need Linux") }

func exitDetail(err error) string {
	if err == nil {
		return "exited with status 0"
	}
	return err.Error()
}

func setSched(int, string, int) (string, error) { return "", errors.New("scheduling policies need Linux") }
