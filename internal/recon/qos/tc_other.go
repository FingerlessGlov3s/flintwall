//go:build !linux

package qos

import (
	"errors"

	"github.com/vishvananda/netlink"
)

var errNotLinux = errors.New("shaping needs Linux")

const handleRootOther = handleRoot

func ReadDevices() (map[string]*DevState, error)       { return nil, errNotLinux }
func ReadDevice(string) *DevState                      { return nil }
func ReadQdiscs(int) ([]QdiscState, error)             { return nil, errNotLinux }
func ReadDefaultQdisc() (string, bool)                 { return "", false }
func WriteDefaultQdisc(string) error                   { return errNotLinux }
func SetQdisc(int, uint32, uint32, Qdisc, bool) error  { return errNotLinux }
func DelQdisc(int, uint32, uint32) error               { return errNotLinux }
func SetClass(int, Class) error                        { return errNotLinux }
func DelClass(int, uint16, uint16) error               { return errNotLinux }
func SetFw(netlink.Link, uint32, uint32, uint16) error { return errNotLinux }
func DelFw(netlink.Link, uint32) error                 { return errNotLinux }
func SetRedirect(netlink.Link, int, bool) error        { return errNotLinux }
func DelRedirect(netlink.Link) error                   { return errNotLinux }
func MakeIFB(string, string) (int, error)              { return 0, errNotLinux }
func DelLink(string) error                             { return errNotLinux }
func SetTxQLen(string, uint32) error                   { return errNotLinux }
func WriteBQL(string, int, string, int64, int64) error { return errNotLinux }
func LinkByName(string) (netlink.Link, error)          { return nil, errNotLinux }
