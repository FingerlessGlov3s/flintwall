//go:build linux

package usbphone

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// vhci is the USB/IP host controller's sysfs directory.
const vhci = "/sys/devices/platform/vhci_hcd.0"

// Phone is one emulated phone: a TAP device for its network side, and while plugged in, a vhci port.
type Phone struct {
	Cfg Config
	Tap string // the TAP device's name

	tap  *os.File
	mu   sync.Mutex
	dev  *device
	sock *os.File
	port int
	done chan error
}

// New makes the phone's TAP device, in the namespace the caller is in. Nothing is plugged in yet.
func New(cfg Config, tapName string) (*Phone, error) {
	for _, m := range []string{"vhci_hcd", "tun"} {
		if out, err := exec.Command("modprobe", m).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("modprobe %s: %v: %s", m, err, out)
		}
	}
	f, err := openTap(tapName)
	if err != nil {
		return nil, err
	}
	p := &Phone{Cfg: cfg, Tap: tapName, tap: f, port: -1}
	go p.readTap()
	return p, nil
}

type ifreq struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [22]byte
}

func openTap(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var r ifreq
	copy(r.Name[:], name)
	r.Flags = unix.IFF_TAP | unix.IFF_NO_PI
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&r))); e != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %v", name, e)
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

// readTap hands each frame from the phone's network to the box, while plugged in.
func (p *Phone) readTap() {
	buf := make([]byte, 2048)
	for {
		n, err := p.tap.Read(buf)
		if err != nil {
			return
		}
		p.mu.Lock()
		d := p.dev
		p.mu.Unlock()
		if d != nil {
			d.Send(append([]byte(nil), buf[:n]...))
		}
	}
}

// Plug attaches the phone to a free high-speed vhci port. A new MAC can be given for this plug, as
// an Android phone gives a new one on each connection.
func (p *Phone) Plug(mac []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev != nil {
		return errors.New("already plugged in")
	}
	if mac != nil {
		p.Cfg.HostMAC = append([]byte(nil), mac...)
	}
	port, err := freePort()
	if err != nil {
		return err
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	mine, kernels := os.NewFile(uintptr(fds[0]), "usbip"), fds[1]
	d := newDevice(p.Cfg, mine, func(f []byte) { p.tap.Write(f) })
	// speed 3 is high speed; the device id is any non-zero number
	devid := 0x00010000 | (port + 2)
	if err := os.WriteFile(vhci+"/attach", []byte(fmt.Sprintf("%d %d %d %d", port, kernels, devid, 3)), 0); err != nil {
		mine.Close()
		unix.Close(kernels)
		return fmt.Errorf("attaching to vhci port %d: %w", port, err)
	}
	unix.Close(kernels) // the kernel holds its own reference
	p.dev, p.sock, p.port = d, mine, port
	p.done = make(chan error, 1)
	go func(done chan error) { done <- d.serve(mine) }(p.done)
	return nil
}

// Unplug detaches the phone, as pulling the cable does.
func (p *Phone) Unplug() error {
	p.mu.Lock()
	port, sock, done := p.port, p.sock, p.done
	p.dev, p.sock, p.port = nil, nil, -1
	p.mu.Unlock()
	if port < 0 {
		return nil
	}
	err := os.WriteFile(vhci+"/detach", []byte(strconv.Itoa(port)), 0)
	sock.Close()
	<-done
	return err
}

// Requests is what the kernel has asked of the device in this plug, by request type and number.
func (p *Phone) Requests() map[string]int {
	p.mu.Lock()
	d := p.dev
	p.mu.Unlock()
	out := map[string]int{}
	if d == nil {
		return out
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, v := range d.Requests {
		out[k] = v
	}
	return out
}

// Close unplugs and removes the TAP device.
func (p *Phone) Close() error {
	p.Unplug()
	return p.tap.Close()
}

// freePort is the first high-speed vhci port with nothing attached.
func freePort() (int, error) {
	f, err := os.Open(vhci + "/status")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		// hub port sta spd dev sockfd local_busid; sta 004 is free
		if len(fs) >= 3 && fs[0] == "hs" && fs[2] == "004" {
			return strconv.Atoi(fs[1])
		}
	}
	return 0, errors.New("no free high-speed vhci port")
}
