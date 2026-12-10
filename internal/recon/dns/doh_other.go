//go:build !linux

package dns

import "errors"

func spawnDoH(self, conf, logPath, as string) (int, error) {
	return 0, errors.New("the DoH forwarder runs on Linux only")
}
