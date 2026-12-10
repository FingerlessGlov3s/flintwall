// Package upnp is port-mapping's UPnP IGD:1 and IGD:2 (A-334, A-718): the device description with
// generic values, the SOAP control messages of WANIPConnection:1 and :2, WANIPv6FirewallControl:1
// and WANCommonInterfaceConfig:1, eventing (off unless turned on, and then callbacks only to the
// subscriber's own address), and SSDP's search answers and announcements. Every request goes
// through the same table as NAT-PMP and PCP, so a device maps only itself, within the same quotas,
// rules and lifetimes. It's written from the UPnP Forum's IGD:1 and IGD:2 device and service
// templates as remembered (unverified: they weren't read while writing this), and from what
// common clients send.
package upnp

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
)

// Mapper is the instance: the same table NAT-PMP and PCP use.
type Mapper interface {
	Map(r table.Request) (table.Mapping, table.Code)
	Of(dev netip.Addr) []table.Mapping
	External() (netip.Addr, table.Code)
}

// Version is which IGD a device is described as. IGD:2 answers IGD:1's searches and actions too.
type Version int

const (
	Off  Version = 0
	IGD1 Version = 1
	IGD2 Version = 2
)

// ParseVersion reads the instance's upnp setting.
func ParseVersion(s string) (Version, error) {
	switch s {
	case "", "off":
		return Off, nil
	case "igd1":
		return IGD1, nil
	case "igd2":
		return IGD2, nil
	}
	return Off, fmt.Errorf("upnp %q: off, igd1 or igd2", s)
}

// URNs.
const (
	urnIGD      = "urn:schemas-upnp-org:device:InternetGatewayDevice:"
	urnWANDev   = "urn:schemas-upnp-org:device:WANDevice:"
	urnWANConn  = "urn:schemas-upnp-org:device:WANConnectionDevice:"
	urnIPConn   = "urn:schemas-upnp-org:service:WANIPConnection:"
	urnCommon   = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
	urnIPv6FC   = "urn:schemas-upnp-org:service:WANIPv6FirewallControl:1"
	pathDesc    = "/rootDesc.xml"
	pathIPConn  = "/ctl/IPConn"
	pathCommon  = "/ctl/CmnIfCfg"
	pathIPv6FC  = "/ctl/IP6FCtl"
	pathEvIP    = "/evt/IPConn"
	scpdIPConn  = "/WANIPCn.xml"
	scpdCommon  = "/WANCfg.xml"
	scpdIPv6FC  = "/WANIP6FC.xml"
	maxIGD2Life = 7 * 24 * time.Hour
)

// Config is one instance's UPnP.
type Config struct {
	Version  Version
	UUID     string // the device's, kept in the instance's state so it's stable
	Eventing bool
	// Pinholes says IPv6 pinholes are on (ipv6-pinholes), for GetFirewallStatus. The table refuses
	// them when off either way.
	Pinholes bool
	// MaxLifetime is the instance's, for IGD:1's lease 0.
	MaxLifetime time.Duration
}

func (c Config) v() string { return fmt.Sprint(int(c.Version)) }

// ST values a search may name, and what each answers with.
func (c Config) targets() []string {
	v := c.v()
	out := []string{"upnp:rootdevice", "uuid:" + c.UUID, urnIGD + v, urnWANDev + v, urnWANConn + v, urnIPConn + v, urnCommon}
	if c.Version == IGD2 {
		out = append(out, urnIGD+"1", urnWANDev+"1", urnWANConn+"1", urnIPConn+"1", urnIPv6FC)
	}
	return out
}

// usn is a target's unique service name.
func (c Config) usn(st string) string {
	if st == "uuid:"+c.UUID {
		return st
	}
	return "uuid:" + c.UUID + "::" + st
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// Description is the root device's XML. Generic values, and no presentationURL, serial or model
// that would say what the box is (audit: "UPnP description").
func (c Config) Description() string {
	v := c.v()
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>` + map[Version]string{IGD1: "0", IGD2: "1"}[c.Version] + `</minor></specVersion>
<device>
<deviceType>` + urnIGD + v + `</deviceType>
<friendlyName>Internet Gateway Device</friendlyName>
<manufacturer>Generic</manufacturer>
<modelName>Internet Gateway Device</modelName>
<UDN>uuid:` + xmlEscape(c.UUID) + `</UDN>
<serviceList/>
<deviceList>
<device>
<deviceType>` + urnWANDev + v + `</deviceType>
<friendlyName>WAN Device</friendlyName>
<manufacturer>Generic</manufacturer>
<modelName>WAN Device</modelName>
<UDN>uuid:` + xmlEscape(c.UUID) + `-wan</UDN>
<serviceList>
<service><serviceType>` + urnCommon + `</serviceType><serviceId>urn:upnp-org:serviceId:WANCommonIFC1</serviceId><SCPDURL>` + scpdCommon + `</SCPDURL><controlURL>` + pathCommon + `</controlURL><eventSubURL></eventSubURL></service>
</serviceList>
<deviceList>
<device>
<deviceType>` + urnWANConn + v + `</deviceType>
<friendlyName>WAN Connection Device</friendlyName>
<manufacturer>Generic</manufacturer>
<modelName>WAN Connection Device</modelName>
<UDN>uuid:` + xmlEscape(c.UUID) + `-conn</UDN>
<serviceList>
<service><serviceType>` + urnIPConn + v + `</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><SCPDURL>` + scpdIPConn + `</SCPDURL><controlURL>` + pathIPConn + `</controlURL><eventSubURL>` + pathEvIP + `</eventSubURL></service>
`)
	if c.Version == IGD2 {
		b.WriteString(`<service><serviceType>` + urnIPv6FC + `</serviceType><serviceId>urn:upnp-org:serviceId:WANIPv6Firewall1</serviceId><SCPDURL>` + scpdIPv6FC + `</SCPDURL><controlURL>` + pathIPv6FC + `</controlURL><eventSubURL></eventSubURL></service>
`)
	}
	b.WriteString(`</serviceList>
</device>
</deviceList>
</device>
</deviceList>
</device>
</root>
`)
	return b.String()
}

// arg is one SCPD argument: its name, direction and state variable.
type arg struct{ name, dir, sv string }

type action struct {
	name string
	igd2 bool // WANIPConnection:2 only
	args []arg
}

var ipConnActions = []action{
	{name: "GetConnectionTypeInfo", args: []arg{{"NewConnectionType", "out", "ConnectionType"}, {"NewPossibleConnectionTypes", "out", "PossibleConnectionTypes"}}},
	{name: "GetStatusInfo", args: []arg{{"NewConnectionStatus", "out", "ConnectionStatus"}, {"NewLastConnectionError", "out", "LastConnectionError"}, {"NewUptime", "out", "Uptime"}}},
	{name: "GetNATRSIPStatus", args: []arg{{"NewRSIPAvailable", "out", "RSIPAvailable"}, {"NewNATEnabled", "out", "NATEnabled"}}},
	{name: "GetExternalIPAddress", args: []arg{{"NewExternalIPAddress", "out", "ExternalIPAddress"}}},
	{name: "AddPortMapping", args: mappingArgs("in")},
	{name: "AddAnyPortMapping", igd2: true, args: append(mappingArgs("in"), arg{"NewReservedPort", "out", "ExternalPort"})},
	{name: "DeletePortMapping", args: []arg{{"NewRemoteHost", "in", "RemoteHost"}, {"NewExternalPort", "in", "ExternalPort"}, {"NewProtocol", "in", "PortMappingProtocol"}}},
	{name: "DeletePortMappingRange", igd2: true, args: []arg{{"NewStartPort", "in", "ExternalPort"}, {"NewEndPort", "in", "ExternalPort"}, {"NewProtocol", "in", "PortMappingProtocol"}, {"NewManage", "in", "A_ARG_TYPE_Manage"}}},
	{name: "GetSpecificPortMappingEntry", args: append([]arg{{"NewRemoteHost", "in", "RemoteHost"}, {"NewExternalPort", "in", "ExternalPort"}, {"NewProtocol", "in", "PortMappingProtocol"}}, mappingArgs("out")[3:]...)},
	{name: "GetGenericPortMappingEntry", args: append([]arg{{"NewPortMappingIndex", "in", "PortMappingNumberOfEntries"}}, mappingArgs("out")...)},
	{name: "GetListOfPortMappings", igd2: true, args: []arg{{"NewStartPort", "in", "ExternalPort"}, {"NewEndPort", "in", "ExternalPort"}, {"NewProtocol", "in", "PortMappingProtocol"}, {"NewManage", "in", "A_ARG_TYPE_Manage"}, {"NewNumberOfPorts", "in", "PortMappingNumberOfEntries"}, {"NewPortListing", "out", "A_ARG_TYPE_PortListing"}}},
}

func mappingArgs(dir string) []arg {
	out := []arg{{"NewRemoteHost", dir, "RemoteHost"}, {"NewExternalPort", dir, "ExternalPort"}, {"NewProtocol", dir, "PortMappingProtocol"},
		{"NewInternalPort", dir, "InternalPort"}, {"NewInternalClient", dir, "InternalClient"}, {"NewEnabled", dir, "PortMappingEnabled"},
		{"NewPortMappingDescription", dir, "PortMappingDescription"}, {"NewLeaseDuration", dir, "PortMappingLeaseDuration"}}
	return out
}

var commonActions = []action{
	{name: "GetCommonLinkProperties", args: []arg{{"NewWANAccessType", "out", "WANAccessType"}, {"NewLayer1UpstreamMaxBitRate", "out", "Layer1UpstreamMaxBitRate"}, {"NewLayer1DownstreamMaxBitRate", "out", "Layer1DownstreamMaxBitRate"}, {"NewPhysicalLinkStatus", "out", "PhysicalLinkStatus"}}},
}

var ipv6FCActions = []action{
	{name: "GetFirewallStatus", args: []arg{{"FirewallEnabled", "out", "FirewallEnabled"}, {"InboundPinholeAllowed", "out", "InboundPinholeAllowed"}}},
	{name: "GetOutboundPinholeTimeout", args: []arg{{"RemoteHost", "in", "A_ARG_TYPE_IPv6Address"}, {"RemotePort", "in", "A_ARG_TYPE_Port"}, {"InternalClient", "in", "A_ARG_TYPE_IPv6Address"}, {"InternalPort", "in", "A_ARG_TYPE_Port"}, {"Protocol", "in", "A_ARG_TYPE_Protocol"}, {"OutboundPinholeTimeout", "out", "A_ARG_TYPE_OutboundPinholeTimeout"}}},
	{name: "AddPinhole", args: []arg{{"RemoteHost", "in", "A_ARG_TYPE_IPv6Address"}, {"RemotePort", "in", "A_ARG_TYPE_Port"}, {"InternalClient", "in", "A_ARG_TYPE_IPv6Address"}, {"InternalPort", "in", "A_ARG_TYPE_Port"}, {"Protocol", "in", "A_ARG_TYPE_Protocol"}, {"LeaseTime", "in", "A_ARG_TYPE_LeaseTime"}, {"UniqueID", "out", "A_ARG_TYPE_UniqueID"}}},
	{name: "UpdatePinhole", args: []arg{{"UniqueID", "in", "A_ARG_TYPE_UniqueID"}, {"NewLeaseTime", "in", "A_ARG_TYPE_LeaseTime"}}},
	{name: "DeletePinhole", args: []arg{{"UniqueID", "in", "A_ARG_TYPE_UniqueID"}}},
}

// state variables' types, for the SCPDs.
var svTypes = map[string]string{
	"ConnectionType": "string", "PossibleConnectionTypes": "string", "ConnectionStatus": "string", "LastConnectionError": "string",
	"Uptime": "ui4", "RSIPAvailable": "boolean", "NATEnabled": "boolean", "ExternalIPAddress": "string",
	"PortMappingNumberOfEntries": "ui2", "PortMappingEnabled": "boolean", "PortMappingLeaseDuration": "ui4",
	"RemoteHost": "string", "ExternalPort": "ui2", "InternalPort": "ui2", "PortMappingProtocol": "string",
	"InternalClient": "string", "PortMappingDescription": "string", "A_ARG_TYPE_Manage": "boolean", "A_ARG_TYPE_PortListing": "string",
	"WANAccessType": "string", "Layer1UpstreamMaxBitRate": "ui4", "Layer1DownstreamMaxBitRate": "ui4", "PhysicalLinkStatus": "string",
	"FirewallEnabled": "boolean", "InboundPinholeAllowed": "boolean", "A_ARG_TYPE_IPv6Address": "string", "A_ARG_TYPE_Port": "ui2",
	"A_ARG_TYPE_Protocol": "ui2", "A_ARG_TYPE_LeaseTime": "ui4", "A_ARG_TYPE_UniqueID": "ui2", "A_ARG_TYPE_OutboundPinholeTimeout": "ui4",
}

// evented are the state variables that send events.
var evented = map[string]bool{"ConnectionStatus": true, "ExternalIPAddress": true, "PortMappingNumberOfEntries": true}

// SCPD is a service's description, from its actions.
func (c Config) SCPD(actions []action) string {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\"?>\n<scpd xmlns=\"urn:schemas-upnp-org:service-1-0\">\n<specVersion><major>1</major><minor>0</minor></specVersion>\n<actionList>\n")
	used := map[string]bool{}
	for _, a := range actions {
		if a.igd2 && c.Version != IGD2 {
			continue
		}
		b.WriteString("<action><name>" + a.name + "</name><argumentList>")
		for _, g := range a.args {
			b.WriteString("<argument><name>" + g.name + "</name><direction>" + g.dir + "</direction><relatedStateVariable>" + g.sv + "</relatedStateVariable></argument>")
			used[g.sv] = true
		}
		b.WriteString("</argumentList></action>\n")
	}
	b.WriteString("</actionList>\n<serviceStateTable>\n")
	for _, sv := range sortedKeys(used) {
		ev := "no"
		if evented[sv] {
			ev = "yes"
		}
		b.WriteString("<stateVariable sendEvents=\"" + ev + "\"><name>" + sv + "</name><dataType>" + svTypes[sv] + "</dataType></stateVariable>\n")
	}
	b.WriteString("</serviceStateTable>\n</scpd>\n")
	return b.String()
}
