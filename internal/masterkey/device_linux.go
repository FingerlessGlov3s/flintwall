package masterkey

import (
	"os"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// Device returns a way to open the TPM at path, the kernel's resource manager /dev/tpmrm0 on a
// box, or nil when there's no such device: the box has no TPM, or its driver isn't loaded.
func Device(path string) OpenTPM {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	return func() (transport.TPMCloser, error) { return linuxtpm.Open(path) }
}

// Advertised reports whether the kernel has registered a TPM (an entry under /sys/class/tpm),
// though its device node may not be usable yet.
func Advertised() bool {
	entries, err := os.ReadDir("/sys/class/tpm")
	return err == nil && len(entries) > 0
}
