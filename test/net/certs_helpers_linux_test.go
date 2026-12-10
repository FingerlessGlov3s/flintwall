//go:build linux

package nettest

import "fmt"

// certPEM is a certificate row's chain, as export gives it: the row read through REST holds only
// what's configured, and a certificate the core made is in the dynamic layer.
func (b *Box) certPEM(id string) string {
	b.t.Helper()
	code, out := b.runAction("/rest/system/certificate/"+id+"/action/export", obj{})
	if code != 200 {
		return ""
	}
	return fmt.Sprint(out["certificate"])
}
