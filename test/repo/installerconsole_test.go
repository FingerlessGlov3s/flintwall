package repotest

import (
	"strings"
	"testing"
)

// R8-PLATFORM-LAB-1 (A-4191): the installer's output is /dev/console, which its kernel line makes the serial port, and a
// machine with no UART there never drains it: the install stopped, with nothing on the display. The installer sends its
// output to the display then, and does it before its first line. OS test 69 is the proof on a VM with its serial port
// taken away; this holds the script to the rule where no VM is at hand. Control: the kernel line still names the serial
// port, which is why the rule is needed.
func TestInstallerOutputGoesToTheDisplayWhenTheMachineHasNoSerialPort(t *testing.T) {
	init := readRepo(t, "image/installer/overlay/usr/libexec/flintwall/installer-init")
	check := strings.Index(init, "/sys/class/tty/ttyS0/type")
	redirect := strings.Index(init, "exec >/dev/tty1 2>&1")
	first := strings.Index(init, `say "starting`)
	if check < 0 || redirect < 0 || first < 0 {
		t.Fatalf("the installer's init does not read ttyS0's type and redirect its output (type read %d, redirect %d, first line %d)", check, redirect, first)
	}
	if !(check < redirect && redirect < first) {
		t.Errorf("the redirect must come after the check and before the first line the installer says: %d %d %d", check, redirect, first)
	}
	if !strings.Contains(readRepo(t, "image/build/make-installer.sh"), "console=tty0 console=ttyS0,115200n8") {
		t.Error("control: the installer's kernel line no longer names the serial port, so this rule has nothing to guard (take the test out with it)")
	}
}
