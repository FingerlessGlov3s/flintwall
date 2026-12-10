package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// hostPrefix is an interface address: a prefix with its host part.
var hostPrefix = schema.PrefixType{AllowHost: true}

// kernelAddrs answers the kernel's address table as the address subsystem does: every address it wrote is on its
// record, so it says owner static, dynamic no, of each, a lease's address included.
type kernelAddrs struct{ path string }

func (k *kernelAddrs) Name() string                                      { return "kerneladdrs" }
func (k *kernelAddrs) DependsOn() []string                               { return nil }
func (k *kernelAddrs) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (k *kernelAddrs) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (k *kernelAddrs) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (k *kernelAddrs) Check(context.Context, []recon.Op) error           { return nil }
func (k *kernelAddrs) Apply(context.Context, []recon.Op) error           { return nil }
func (k *kernelAddrs) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (k *kernelAddrs) ViewPaths() []string                               { return []string{k.path} }
func (k *kernelAddrs) View(_ context.Context, _ string, q map[string]string) ([]map[string]any, error) {
	if _, probe := q["probe"]; probe {
		return nil, nil
	}
	row := func(addr, iface string) map[string]any {
		return map[string]any{"id": addr + " " + iface, "address": addr, "interface": iface, "owner": "static", "dynamic": false}
	}
	return []map[string]any{
		row("192.0.2.114/24", "eth1"), row("2001:db8:70::114/64", "eth1"), // the leases' addresses
		row("203.0.113.1/24", "eth2"), row("2001:db8:71::1/64", "eth2"), // the configuration's, written by the core
		row("192.0.2.114/24", "eth2"), // a lease's address on another interface is not the lease's
	}, nil
}

// A-5404, lab 8 finding 4. The kernel's address table (print kernel, ?view=kernel) says of a lease's address what plain
// print and the row's status say: dynamic, and the DHCP client's, not static because the core wrote it. IPv4 and IPv6.
// The controls: the configuration's addresses stay static, and an address equal to a lease's on another interface is
// not taken for it.
func TestKernelViewOfAPublishedAddressSaysWhoseItIs(t *testing.T) {
	const path = "/test/kaddr"
	obj := &schema.Object{Path: path, Title: "Kernel addresses", Help: "Addresses, with the kernel's table.", Kind: schema.Collection, KernelView: true,
		Fields: []schema.Field{{Name: "address", Type: hostPrefix, Help: "Address."}, {Name: "interface", Type: schema.String(32), Help: "Interface."}},
		Status: []schema.StatusField{{Name: "owner", Type: schema.String(128), Help: "Whose."}, {Name: "dynamic", Type: schema.Bool, Help: "Not a row's."}}}
	owners := map[string]string{"lease4": "/ip/dhcp-client eth1", "lease6": "/ipv6/dhcp-client eth1"}
	addrs := map[string]string{"lease4": "192.0.2.114/24", "lease6": "2001:db8:70::114/64"}
	b := newBoxWith(t, testbox.With{Objects: []*schema.Object{obj}, Subsystems: []recon.Subsystem{&kernelAddrs{path: path}}}, func(o *commit.Options) {
		o.Dynamic = func(*schema.Config, map[schema.PoolName]map[string]uint32, bool) schema.Layer {
			l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
			for id, a := range addrs {
				k := schema.RowKey{Path: path, ID: id}
				v, err := hostPrefix.Normalize(a)
				if err != nil {
					t.Fatal(err)
				}
				in, err := schema.String(32).Normalize("eth1")
				if err != nil {
					t.Fatal(err)
				}
				l.Rows[k] = schema.NewRow(id, "").With("address", v).With("interface", in)
				l.RowOwners[k] = owners[id]
			}
			return l
		}
	})
	r := b.call("GET", "/rest"+path+"?view=kernel", nil, nil)
	if r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	var doc struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(r.body, &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]any{}
	for _, row := range doc.Rows {
		got[row["address"].(string)+" "+row["interface"].(string)] = row
	}
	for id, a := range addrs {
		row := got[a+" eth1"]
		if row == nil || row["dynamic"] != true || row["owner"] != owners[id] {
			t.Errorf("%s, a lease's address: %v, want dynamic and owner %q", a, row, owners[id])
		}
	}
	for _, k := range []string{"203.0.113.1/24 eth2", "2001:db8:71::1/64 eth2", "192.0.2.114/24 eth2"} {
		if row := got[k]; row == nil || row["dynamic"] != false || row["owner"] != "static" {
			t.Errorf("control, %s: %v, want static and not dynamic", k, row)
		}
	}
}
