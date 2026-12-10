//go:build linux

package run

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// From the kernel's uapi headers (linux/bpf.h).
const (
	bpfProgTypeCgroupSockAddr = 18
	bpfCgroupInet4Bind        = 8
	bpfCgroupInet6Bind        = 9
)

// AttachBindHook loads the bind hook and attaches it to the cgroup at dir, for IPv4 and IPv6 binds,
// before any of the addon's processes is in it. With no flags a cgroup holds one program per hook,
// and a new one replaces the last, so each start sets the manifest's ports as they are now. The
// cgroup keeps the program once its descriptor is closed.
func AttachBindHook(dir string, tcp, udp []uint16) error {
	cg, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("the bind hook: %w", err)
	}
	defer unix.Close(cg)
	prog := BindProgram(tcp, udp)
	license := []byte("GPL\x00")
	for _, hook := range []uint32{bpfCgroupInet4Bind, bpfCgroupInet6Bind} {
		var load [128]byte
		put32(load[0:], bpfProgTypeCgroupSockAddr)
		put32(load[4:], uint32(len(prog)/8))
		put64(load[8:], uint64(uintptr(unsafe.Pointer(&prog[0]))))
		put64(load[16:], uint64(uintptr(unsafe.Pointer(&license[0]))))
		copy(load[48:64], "addon_bind")
		put32(load[68:], hook) // expected_attach_type
		fd, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_LOAD, uintptr(unsafe.Pointer(&load[0])), unsafe.Sizeof(load))
		runtime.KeepAlive(prog)
		runtime.KeepAlive(license)
		if errno != 0 {
			return fmt.Errorf("the bind hook: loading: %w", errno)
		}
		var attach [32]byte
		put32(attach[0:], uint32(cg))
		put32(attach[4:], uint32(fd))
		put32(attach[8:], hook)
		_, _, errno = unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_ATTACH, uintptr(unsafe.Pointer(&attach[0])), unsafe.Sizeof(attach))
		unix.Close(int(fd))
		if errno != 0 {
			return fmt.Errorf("the bind hook: attaching: %w", errno)
		}
	}
	return nil
}

func put32(b []byte, v uint32) { *(*uint32)(unsafe.Pointer(&b[0])) = v }
func put64(b []byte, v uint64) { *(*uint64)(unsafe.Pointer(&b[0])) = v }
