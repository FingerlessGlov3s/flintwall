package certificate

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// A certificate's in-use-by names the services that really use it (the web and API services read it
// live), not a consumer that does not exist. management is the default of both; a service that names
// another row stops being a user of management, and is a user of that row.
func TestInUseByNamesTheWebServices(t *testing.T) {
	reg := mustReg(t)
	const certID = "01J0000000000000000000CE01"
	build := func(web, api string) *schema.Effective {
		b := schema.EmptyConfig().Edit()
		b.Put(system.CertPath, schema.NewRow(certID, "").With("name", mustVal(t, reg, system.CertPath, "name", "own")))
		if web != "" {
			b.Put(system.WebServicePath, schema.NewRow(schema.SingletonID, "").With("certificate", mustVal(t, reg, system.WebServicePath, "certificate", web)))
		}
		if api != "" {
			b.Put(system.APIServicePath, schema.NewRow(schema.SingletonID, "").With("certificate", mustVal(t, reg, system.APIServicePath, "certificate", api)))
		}
		return &schema.Effective{Registry: reg, Config: b.Done()}
	}
	web, api := system.WebServicePath+" certificate: live", system.APIServicePath+" certificate: live"
	got := InUseBy(build("", ""), system.Management)
	if !slices.Contains(got, web) || !slices.Contains(got, api) {
		t.Errorf("by default management is used by both: %v", got)
	}
	got = InUseBy(build(certID, ""), system.Management)
	if slices.Contains(got, web) || !slices.Contains(got, api) {
		t.Errorf("web names another row: management %v", got)
	}
	if got := InUseBy(build(certID, ""), certID); !slices.Contains(got, web) || slices.Contains(got, api) {
		t.Errorf("the row web names: %v", got)
	}
	for _, s := range InUseBy(build("", ""), system.Management) {
		if s == "/system/service/web and /system/service/api, from M8: live" {
			t.Error("the old claim of a consumer that does not exist")
		}
	}
}

func mustVal(t *testing.T, reg *schema.Registry, path, field string, v any) schema.Value {
	t.Helper()
	val, err := reg.Object(path).Field(field).Type.Normalize(v)
	if err != nil {
		t.Fatal(err)
	}
	return val
}
