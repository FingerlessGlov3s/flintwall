package tool

import (
	"os"
	"strconv"
	"strings"
)

// listening reports a TCP socket listening on the port, from the kernel's own tables in the core's
// namespace, without connecting to it: a connection would be a test to iperf3.
func listening(port int) bool {
	for _, f := range []string{"/proc/net/tcp6", "/proc/net/tcp"} {
		b, err := os.ReadFile(f)
		if err == nil && listensIn(string(b), port) {
			return true
		}
	}
	return false
}

// listensIn reads /proc/net/tcp's form: the local address is ADDR:PORT in hex, and state 0A is LISTEN.
func listensIn(table string, port int) bool {
	want := strings.ToUpper(strconv.FormatInt(int64(port), 16))
	for len(want) < 4 {
		want = "0" + want
	}
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		if _, p, ok := strings.Cut(f[1], ":"); ok && strings.ToUpper(p) == want {
			return true
		}
	}
	return false
}
