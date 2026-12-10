package web_test

import (
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/schema/tool"
)

// uxh2TourObjects are the objects the object-form part of the browser tour opens as the product declares them (T-UI-29): the
// tunnels and the VLAN whose forms were regrouped, the notification whose sections were folded, Wake-on-LAN, which
// has no traffic or log to show, and the addon settings, whose fields are guarded. They are only declared: nothing here makes an interface.
func uxh2TourObjects() []*schema.Object {
	return []*schema.Object{&iface.GRE, &iface.WireGuard, &iface.VLAN, &system.Notification, &tool.Wol, &system.AddonSettings}
}
