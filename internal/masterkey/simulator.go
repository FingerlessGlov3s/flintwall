package masterkey

import (
	"fmt"
	"net"
	"strconv"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

// Simulator returns a way to open a TPM simulator speaking the reference implementation's TCP
// protocol, as ibmswtpm2's tpm_server does, with its platform port the one after addr's. Only the
// test build of flintwalld offers it: a shipped box's key is never sealed to something on a
// socket. Whoever started the simulator has powered it on and sent TPM2_Startup, as firmware does
// for a real TPM.
func Simulator(addr string) OpenTPM {
	return func() (transport.TPMCloser, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		p, err := strconv.Atoi(port)
		if err != nil {
			return nil, fmt.Errorf("simulator port %q: %w", port, err)
		}
		return tcp.Open(tcp.Config{CommandAddress: addr, PlatformAddress: net.JoinHostPort(host, strconv.Itoa(p+1))})
	}
}
