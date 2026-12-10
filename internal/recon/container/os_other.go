//go:build !linux

package container

import (
	"net/netip"

	"flintwall.org/flintwall/internal/container/component"
)

// LinuxOS stands for the box's on a build machine: nothing is installed, so nothing ever runs.
type LinuxOS struct {
	State, ComponentDS, Mountpoint, Run, Nft, Pool, UsernsFile, CgroupParent, NSDir string
}

func (*LinuxOS) Installed() []component.Index      { return nil }
func (*LinuxOS) Mounted() string                   { return "" }
func (*LinuxOS) Mount(string) error                { return nil }
func (*LinuxOS) Unmount() error                    { return nil }
func (*LinuxOS) ManagerRunning() bool              { return false }
func (*LinuxOS) StartManager(string, string) error { return nil }
func (*LinuxOS) StopManager() error                { return nil }
func (*LinuxOS) ReadCgroup(string) string          { return "" }
func (*LinuxOS) WriteCgroup(string, string) error  { return nil }
func (*LinuxOS) RemoveCgroup() error               { return nil }
func (*LinuxOS) UsernsMax() int                    { return 0 }
func (*LinuxOS) SetUsernsMax(int) error            { return nil }
func (*LinuxOS) ChainLoaded(string) bool           { return false }
func (*LinuxOS) MemTotal() int64                   { return 0 }
func (*LinuxOS) CPUs() int                         { return 1 }
func (*LinuxOS) LoadNeighbour(string) error        { return nil }
func (*LinuxOS) Prefixes6(string) []netip.Prefix   { return nil }
func (*LinuxOS) ReadProc(int, string) string       { return "" }
func (*LinuxOS) BridgeState(string) (int, []netip.Prefix, bool) { return 0, nil, false }
func (*LinuxOS) ForeignTables() ([]string, bool)   { return nil, false }

func (*LinuxOS) ManagerPool() string          { return "" }
func (*LinuxOS) QuotaOf(string) (int64, bool) { return 0, false }
func (*LinuxOS) SetQuota(string, int64) error { return nil }
func (*LinuxOS) PoolUsable(string) error      { return nil }
func (*LinuxOS) PoolInUse(string) bool        { return false }
