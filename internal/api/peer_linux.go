//go:build linux

package api

import (
	"errors"
	"net"
	"net/http"
	"os/user"
	"strconv"
	"syscall"

	"flintwall.org/flintwall/internal/commit"
)

// PeerIdentity identifies a request by the local socket's peer credentials. It's the
// kernel's word on who connected, so nothing a client sends can change it.
//
// The engine decides what the account may do, from the running config (A-146): root is
// the administrator, a Flintwall user has its group, and any other account can read.
func PeerIdentity(r *http.Request) (commit.Actor, error) {
	c, _ := r.Context().Value(connKey{}).(net.Conn)
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return commit.Actor{}, errors.New("not a local socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return commit.Actor{}, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return commit.Actor{}, err
	}
	if credErr != nil {
		return commit.Actor{}, credErr
	}
	name := "uid" + strconv.Itoa(int(cred.Uid))
	if u, err := user.LookupId(strconv.Itoa(int(cred.Uid))); err == nil {
		name = u.Username
	}
	a := commit.Actor{User: name, Via: "api", Peer: true, UID: int(cred.Uid), PID: int(cred.Pid), Perms: map[commit.Perm]bool{commit.PermRead: true}}
	if cred.Uid == 0 {
		a.Perms = commit.AllPerms()
	}
	return a, nil
}

// connOwner is the uid the kernel says is on the other end of a local connection.
func connOwner(c net.Conn) (int, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var cred *syscall.Ucred
	var credErr error
	if raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}) != nil || credErr != nil || cred == nil {
		return 0, false
	}
	return int(cred.Uid), true
}
