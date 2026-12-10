// Package all lists every object type in the product. Everything generated from the
// schema starts here, so an object can't exist on one surface and not another.
package all

import (
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/container"
	"flintwall.org/flintwall/internal/schema/dhcp"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	"flintwall.org/flintwall/internal/schema/dns"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/nd"
	"flintwall.org/flintwall/internal/schema/platform"
	"flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/schema/qos"
	"flintwall.org/flintwall/internal/schema/routing"
	"flintwall.org/flintwall/internal/schema/services"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/schema/tool"
)

// Objects returns every object type.
func Objects() []*schema.Object {
	out := []*schema.Object{&system.Identity, &system.Drift, &system.Allocation, &system.User, &system.Group, &system.Secret, &system.Token, &system.UserSettings, &system.SSHKey,
		&system.RootKey, &system.Session, &system.SSHService, &system.WebService, &system.APIService, &system.Shell, &system.Note, &system.Resource, &system.CPU, &system.Reboot, &system.Console, &system.Settings, &system.Preferences, &system.UIState, &system.MasterKey, &system.Backup, &system.BackupTarget, &system.Addon, &system.AddonSettings, &system.Health, &system.HealthHistory, &system.HealthSettings, &system.Clock, &system.Snapshot, &system.SnapshotSettings, &system.HealthSensor, &system.HealthSensorReading, &system.Notification, &system.StaleLiterals}
	out = append(out, system.CertObjects()...)
	out = append(out, system.UpdateObjects()...)
	out = append(out, system.TriggerObjects...)
	out = append(out, system.LoggingObjects...)
	out = append(out, iface.Objects()...)
	out = append(out, ipcfg.Objects()...)
	out = append(out, routing.Objects()...)
	out = append(out, dhcp.Objects()...)
	out = append(out, ppp.Objects()...)
	out = append(out, nd.Objects()...)
	out = append(out, services.Objects()...)
	out = append(out, platform.Objects()...)
	out = append(out, dns.Objects()...)
	out = append(out, dhcpsrv.Objects()...)
	out = append(out, qos.Objects()...)
	out = append(out, tool.Objects()...)
	out = append(out, container.Objects()...)
	out = append(out, ha.Objects()...)
	out = append(out, firewall.Objects()...)
	applyViewPaging(out)
	applyListColumns(out)
	return out
}

// Registry builds the product's schema registry.
func Registry() (*schema.Registry, error) { return RegistryWith(nil) }

// RegistryWith builds it with installed addons' objects too, which the daemon reads from the addon
// store before the managed store loads, so an addon's managed rows survive a reboot whether or not
// it runs (audit, wrong item 4).
func RegistryWith(addons []*schema.Object) (*schema.Registry, error) {
	objs, err := applySections(Objects())
	if err != nil {
		return nil, err
	}
	// An addon's own views are paged only if they name a key, so only the product's are checked here.
	if err := schema.CheckViewKeys(objs); err != nil {
		return nil, err
	}
	reg, err := schema.NewRegistry(append(objs, addons...), iface.Lint, routing.Lint, firewall.Lint, system.Lint, system.TriggerLint, system.AddonLint, system.AddonWANLint, AddonListenLint, services.Lint, dns.Lint, container.Lint, system.LoggingLint, ha.Lint, PortLint)
	if err == nil {
		reg.SetBoxPorts(BoxPorts)
	}
	return reg, err
}
