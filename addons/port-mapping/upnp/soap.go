package upnp

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
)

// UPnP's error codes, as IGD's services name them.
const (
	errInvalidAction     = 401
	errInvalidArgs       = 402
	errActionFailed      = 501
	errNotAuthorized     = 606
	errArrayIndexInvalid = 713
	errNoSuchEntry       = 714
	errWildcardExtPort   = 716
	errConflict          = 718
	errRemoteHostWild    = 726
	errNoPortMaps        = 728
	errIntPortWildcard   = 732
	// WANIPv6FirewallControl's.
	errPinholeSpace      = 701
	errNoSuchPinhole     = 704
	errProtocolNotSupp   = 705
	errIntPortWildcardV6 = 706
	errProtoWildcard     = 707
	errInvalidLayer3Addr = 708
	errInboundNotAllowed = 703
)

// Fault is a SOAP fault with UPnP's error.
type Fault struct {
	Code int
	Desc string
}

func (f *Fault) Error() string { return fmt.Sprintf("UPnP error %d: %s", f.Code, f.Desc) }

func fault(code int, desc string) *Fault { return &Fault{code, desc} }

// Handler serves one instance's description, control and eventing. Each request's device is its
// source address, never what it says.
type Handler struct {
	C      Config
	M      Mapper
	Now    func() time.Time
	Events *Events

	mu sync.Mutex
	// pinholes are UPnP's UniqueIDs for IPv6 pinholes, each a mapping's key with its device.
	pinholes map[uint16]pinhole
	nextID   uint16
	started  time.Time
}

type pinhole struct {
	key string
	dev netip.Addr
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// source is a request's device.
func source(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.C.Version == Off {
		http.NotFound(w, r)
		return
	}
	src, ok := source(r)
	if !ok {
		http.Error(w, "no source", http.StatusBadRequest)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == pathDesc:
		writeXML(w, h.C.Description())
	case r.Method == http.MethodGet && r.URL.Path == scpdIPConn:
		writeXML(w, h.C.SCPD(ipConnActions))
	case r.Method == http.MethodGet && r.URL.Path == scpdCommon:
		writeXML(w, h.C.SCPD(commonActions))
	case r.Method == http.MethodGet && r.URL.Path == scpdIPv6FC && h.C.Version == IGD2:
		writeXML(w, h.C.SCPD(ipv6FCActions))
	case r.Method == http.MethodPost && (r.URL.Path == pathIPConn || r.URL.Path == pathCommon || r.URL.Path == pathIPv6FC && h.C.Version == IGD2):
		h.control(w, r, src)
	case (r.Method == "SUBSCRIBE" || r.Method == "UNSUBSCRIBE") && r.URL.Path == pathEvIP:
		h.subscribe(w, r, src)
	default:
		http.NotFound(w, r)
	}
}

func writeXML(w http.ResponseWriter, s string) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	io.WriteString(w, s)
}

// call is one SOAP request: the service's URN, the action and its arguments.
type call struct {
	urn, action string
	args        map[string]string
}

// parseCall reads a SOAP envelope: the first element in Body is the action, in its service's
// namespace, and its children the arguments. SOAPACTION must name the same.
func parseCall(r *http.Request) (call, error) {
	var c call
	d := xml.NewDecoder(io.LimitReader(r.Body, 64<<10))
	depth, inBody := 0, false
	var cur string
	var text strings.Builder
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return c, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case !inBody && t.Name.Local == "Body":
				inBody = true
				depth = 0
			case inBody && depth == 1 && c.action == "":
				c.action, c.urn, c.args = t.Name.Local, t.Name.Space, map[string]string{}
			case inBody && depth == 2 && c.action != "":
				cur = t.Name.Local
				text.Reset()
			}
		case xml.CharData:
			if cur != "" {
				text.Write(t)
			}
		case xml.EndElement:
			if inBody && depth == 2 && cur != "" {
				c.args[cur] = strings.TrimSpace(text.String())
				cur = ""
			}
			depth--
		}
	}
	if c.action == "" {
		return c, errors.New("no action in the body")
	}
	sa := strings.Trim(r.Header.Get("SOAPACTION"), `"`)
	if sa != c.urn+"#"+c.action {
		return c, fmt.Errorf("SOAPACTION %q doesn't name %s#%s", sa, c.urn, c.action)
	}
	return c, nil
}

func (h *Handler) control(w http.ResponseWriter, r *http.Request, src netip.Addr) {
	c, err := parseCall(r)
	if err != nil {
		writeFault(w, fault(errInvalidAction, err.Error()))
		return
	}
	var out [][2]string
	var f *Fault
	switch {
	case r.URL.Path == pathIPConn && strings.HasPrefix(c.urn, urnIPConn):
		v, _ := strconv.Atoi(strings.TrimPrefix(c.urn, urnIPConn))
		if v < 1 || v > int(h.C.Version) {
			f = fault(errInvalidAction, "this device is IGD:"+h.C.v())
			break
		}
		out, f = h.ipConn(c, src, v)
	case r.URL.Path == pathCommon && c.urn == urnCommon && c.action == "GetCommonLinkProperties":
		ext, code := h.M.External()
		status := "Up"
		if code != table.OK || !ext.IsValid() {
			status = "Down"
		}
		// The link's rates aren't known here, and 0 says so rather than guessing.
		out = [][2]string{{"NewWANAccessType", "Ethernet"}, {"NewLayer1UpstreamMaxBitRate", "0"}, {"NewLayer1DownstreamMaxBitRate", "0"}, {"NewPhysicalLinkStatus", status}}
	case r.URL.Path == pathIPv6FC && c.urn == urnIPv6FC:
		out, f = h.ipv6FC(c, src)
	default:
		f = fault(errInvalidAction, c.urn+"#"+c.action+" isn't served here")
	}
	if f != nil {
		writeFault(w, f)
		return
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>` + "\n" + `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	b.WriteString(`<u:` + c.action + `Response xmlns:u="` + xmlEscape(c.urn) + `">`)
	for _, kv := range out {
		b.WriteString("<" + kv[0] + ">" + xmlEscape(kv[1]) + "</" + kv[0] + ">")
	}
	b.WriteString(`</u:` + c.action + `Response></s:Body></s:Envelope>`)
	writeXML(w, b.String())
}

func writeFault(w http.ResponseWriter, f *Fault) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>%s</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`, f.Code, xmlEscape(f.Desc))
}

func port(s string) (uint16, bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	return uint16(n), err == nil
}

func proto(s string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "TCP":
		return "tcp", true
	case "UDP":
		return "udp", true
	}
	return "", false
}

// codeFault is a table refusal as UPnP says it.
func codeFault(c table.Code, v int) *Fault {
	switch c {
	case table.OK:
		return nil
	case table.NotAuthorized, table.AddressMismatch:
		return fault(errNotAuthorized, "not authorized: a device maps only itself, within the rules")
	case table.CannotProvide:
		return fault(errConflict, "the external port is taken")
	case table.NoResources, table.UserExQuota:
		if v >= 2 {
			return fault(errNoPortMaps, "no more mappings for this device, or in all")
		}
		return fault(errActionFailed, "no more mappings for this device, or in all")
	case table.UnsuppProtocol:
		return fault(errInvalidArgs, "TCP or UDP")
	}
	return fault(errActionFailed, "no usable external address")
}

// own is the device's IPv4 mappings, by protocol and external port.
func (h *Handler) own(dev netip.Addr) []table.Mapping {
	var out []table.Mapping
	for _, m := range h.M.Of(dev) {
		if m.Internal.Is4() {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExternalPort != out[j].ExternalPort {
			return out[i].ExternalPort < out[j].ExternalPort
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

func (h *Handler) lease(m table.Mapping) string {
	left := m.Expires.Sub(h.now())
	if left < 0 {
		left = 0
	}
	return strconv.Itoa(int(left.Seconds()))
}

func mappingOut(m table.Mapping, lease string, withKey bool) [][2]string {
	out := [][2]string{}
	if withKey {
		out = append(out, [2]string{"NewRemoteHost", ""}, [2]string{"NewExternalPort", strconv.Itoa(int(m.ExternalPort))}, [2]string{"NewProtocol", strings.ToUpper(m.Proto)})
	}
	return append(out, [2]string{"NewInternalPort", strconv.Itoa(int(m.InternalPort))}, [2]string{"NewInternalClient", m.Internal.String()},
		[2]string{"NewEnabled", "1"}, [2]string{"NewPortMappingDescription", m.Description}, [2]string{"NewLeaseDuration", lease})
}

// ipConn is WANIPConnection:1 and :2. A device sees, adds and deletes only its own mappings: a
// mapping of another device is "no such entry" when asked for, and not authorized when deleted.
func (h *Handler) ipConn(c call, src netip.Addr, v int) ([][2]string, *Fault) {
	a := c.args
	if !src.Is4() {
		return nil, fault(errNotAuthorized, "WANIPConnection maps IPv4 devices; IPv6 is WANIPv6FirewallControl's")
	}
	switch c.action {
	case "GetConnectionTypeInfo":
		return [][2]string{{"NewConnectionType", "IP_Routed"}, {"NewPossibleConnectionTypes", "IP_Routed"}}, nil
	case "GetStatusInfo":
		ext, code := h.M.External()
		st := "Connected"
		if code != table.OK || !ext.IsValid() {
			st = "Disconnected"
		}
		h.mu.Lock()
		if h.started.IsZero() {
			h.started = h.now()
		}
		up := int(h.now().Sub(h.started).Seconds())
		h.mu.Unlock()
		return [][2]string{{"NewConnectionStatus", st}, {"NewLastConnectionError", "ERROR_NONE"}, {"NewUptime", strconv.Itoa(up)}}, nil
	case "GetNATRSIPStatus":
		return [][2]string{{"NewRSIPAvailable", "0"}, {"NewNATEnabled", "1"}}, nil
	case "GetExternalIPAddress":
		ext, code := h.M.External()
		if code != table.OK || !ext.IsValid() {
			// An empty address says there's none to give, rather than a private one or a guess.
			return [][2]string{{"NewExternalIPAddress", ""}}, nil
		}
		return [][2]string{{"NewExternalIPAddress", ext.String()}}, nil
	case "AddPortMapping", "AddAnyPortMapping":
		if c.action == "AddAnyPortMapping" && v < 2 {
			return nil, fault(errInvalidAction, "AddAnyPortMapping is WANIPConnection:2's")
		}
		if rh := a["NewRemoteHost"]; rh != "" && rh != "0.0.0.0" {
			return nil, fault(errRemoteHostWild, "only a wildcard remote host: the port map has no remote address")
		}
		ext, ok1 := port(a["NewExternalPort"])
		in, ok2 := port(a["NewInternalPort"])
		pr, ok3 := proto(a["NewProtocol"])
		client, err := netip.ParseAddr(a["NewInternalClient"])
		life, err2 := strconv.ParseUint(a["NewLeaseDuration"], 10, 32)
		if !ok1 || !ok2 || !ok3 || err != nil || err2 != nil {
			return nil, fault(errInvalidArgs, "a port, a protocol, an internal client or a lease isn't valid")
		}
		if ext == 0 {
			return nil, fault(errWildcardExtPort, "external port 0 is a wildcard")
		}
		if in == 0 {
			return nil, fault(errIntPortWildcard, "internal port 0 is a wildcard")
		}
		if en := a["NewEnabled"]; en == "0" || strings.EqualFold(en, "false") {
			return nil, fault(errInvalidArgs, "a disabled mapping isn't kept: delete it instead")
		}
		lease := time.Duration(life) * time.Second
		switch {
		case life == 0 && v >= 2:
			return nil, fault(errInvalidArgs, "IGD:2 leases are 1 s to a week")
		case life == 0:
			lease = h.C.MaxLifetime // IGD:1's "for ever" is max-lifetime, and the lease says so
		case lease > maxIGD2Life:
			lease = maxIGD2Life
		}
		// A refresh of the device's own mapping of this internal port keeps its external port: a
		// request for another one is a conflict, not a second mapping of the same port.
		for _, m := range h.own(client) {
			if m.Proto == pr && m.InternalPort == in && m.ExternalPort != ext && client == src && c.action == "AddPortMapping" {
				return nil, fault(errConflict, fmt.Sprintf("internal port %d is mapped from %d already", in, m.ExternalPort))
			}
		}
		m, code := h.M.Map(table.Request{Proto: pr, Source: src, Internal: client, InternalPort: in, SuggestedExternal: ext, Lifetime: lease,
			PreferFailure: c.action == "AddPortMapping", Via: "upnp", Description: truncate(a["NewPortMappingDescription"], 128)})
		if f := codeFault(code, v); f != nil {
			return nil, f
		}
		if c.action == "AddAnyPortMapping" {
			return [][2]string{{"NewReservedPort", strconv.Itoa(int(m.ExternalPort))}}, nil
		}
		return nil, nil
	case "DeletePortMapping":
		ext, ok1 := port(a["NewExternalPort"])
		pr, ok2 := proto(a["NewProtocol"])
		if !ok1 || !ok2 {
			return nil, fault(errInvalidArgs, "a port or protocol isn't valid")
		}
		for _, m := range h.own(src) {
			if m.Proto == pr && m.ExternalPort == ext {
				_, code := h.M.Map(table.Request{Proto: pr, Source: src, Internal: src, InternalPort: m.InternalPort, Via: "upnp"})
				return nil, codeFault(code, v)
			}
		}
		// Not this device's: whether it's another's isn't said.
		if v >= 2 {
			return nil, fault(errNotAuthorized, "no such mapping of this device's")
		}
		return nil, fault(errNoSuchEntry, "no such mapping of this device's")
	case "DeletePortMappingRange":
		if v < 2 {
			return nil, fault(errInvalidAction, "DeletePortMappingRange is WANIPConnection:2's")
		}
		lo, ok1 := port(a["NewStartPort"])
		hi, ok2 := port(a["NewEndPort"])
		pr, ok3 := proto(a["NewProtocol"])
		if !ok1 || !ok2 || !ok3 || lo > hi {
			return nil, fault(errInvalidArgs, "a port range or protocol isn't valid")
		}
		n := 0
		for _, m := range h.own(src) {
			if m.Proto == pr && m.ExternalPort >= lo && m.ExternalPort <= hi {
				h.M.Map(table.Request{Proto: pr, Source: src, Internal: src, InternalPort: m.InternalPort, Via: "upnp"})
				n++
			}
		}
		if n == 0 {
			return nil, fault(730, "no mapping of this device's in the range")
		}
		return nil, nil
	case "GetSpecificPortMappingEntry":
		ext, ok1 := port(a["NewExternalPort"])
		pr, ok2 := proto(a["NewProtocol"])
		if !ok1 || !ok2 {
			return nil, fault(errInvalidArgs, "a port or protocol isn't valid")
		}
		for _, m := range h.own(src) {
			if m.Proto == pr && m.ExternalPort == ext {
				return mappingOut(m, h.lease(m), false), nil
			}
		}
		return nil, fault(errNoSuchEntry, "no such mapping of this device's")
	case "GetGenericPortMappingEntry":
		i, err := strconv.Atoi(a["NewPortMappingIndex"])
		own := h.own(src)
		if err != nil || i < 0 || i >= len(own) {
			return nil, fault(errArrayIndexInvalid, "past the device's own mappings")
		}
		return mappingOut(own[i], h.lease(own[i]), true), nil
	case "GetListOfPortMappings":
		if v < 2 {
			return nil, fault(errInvalidAction, "GetListOfPortMappings is WANIPConnection:2's")
		}
		lo, ok1 := port(a["NewStartPort"])
		hi, ok2 := port(a["NewEndPort"])
		pr, ok3 := proto(a["NewProtocol"])
		max, err := strconv.Atoi(a["NewNumberOfPorts"])
		if !ok1 || !ok2 || !ok3 || err != nil || lo > hi {
			return nil, fault(errInvalidArgs, "a port range, protocol or count isn't valid")
		}
		if max <= 0 {
			max = 1 << 16
		}
		var b strings.Builder
		b.WriteString(`<p:PortMappingList xmlns:p="urn:schemas-upnp-org:gw:WANIPConnection" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:schemas-upnp-org:gw:WANIPConnection http://www.upnp.org/schemas/gw/WANIPConnection-v2.xsd">`)
		n := 0
		for _, m := range h.own(src) {
			if m.Proto != pr || m.ExternalPort < lo || m.ExternalPort > hi || n >= max {
				continue
			}
			n++
			fmt.Fprintf(&b, "<p:PortMappingEntry><p:NewRemoteHost></p:NewRemoteHost><p:NewExternalPort>%d</p:NewExternalPort><p:NewProtocol>%s</p:NewProtocol><p:NewInternalPort>%d</p:NewInternalPort><p:NewInternalClient>%s</p:NewInternalClient><p:NewEnabled>1</p:NewEnabled><p:NewDescription>%s</p:NewDescription><p:NewLeaseTime>%s</p:NewLeaseTime></p:PortMappingEntry>",
				m.ExternalPort, strings.ToUpper(m.Proto), m.InternalPort, m.Internal, xmlEscape(m.Description), h.lease(m))
		}
		if n == 0 {
			return nil, fault(errNoSuchEntry, "no mapping of this device's in the range")
		}
		b.WriteString("</p:PortMappingList>")
		return [][2]string{{"NewPortListing", b.String()}}, nil
	}
	return nil, fault(errInvalidAction, c.action+" isn't an action of WANIPConnection")
}

// ipv6FC is WANIPv6FirewallControl:1: pinholes to the device's own global address and port, any
// remote host and port, through the same table as PCP's.
func (h *Handler) ipv6FC(c call, src netip.Addr) ([][2]string, *Fault) {
	a := c.args
	switch c.action {
	case "GetFirewallStatus":
		return [][2]string{{"FirewallEnabled", "1"}, {"InboundPinholeAllowed", boolStr(h.C.Pinholes)}}, nil
	case "GetOutboundPinholeTimeout":
		// Outbound state is conntrack's, whose timeouts are the firewall's, not this addon's.
		return nil, fault(errActionFailed, "outbound pinholes are the firewall's connection tracking")
	case "AddPinhole":
		if !h.C.Pinholes {
			return nil, fault(errInboundNotAllowed, "IPv6 pinholes are off")
		}
		if rh := a["RemoteHost"]; rh != "" && rh != "::" {
			return nil, fault(errNotAuthorized, "only a wildcard remote host: the port map has no remote address")
		}
		if rp := a["RemotePort"]; rp != "" && rp != "0" {
			return nil, fault(errNotAuthorized, "only a wildcard remote port")
		}
		client, err := netip.ParseAddr(a["InternalClient"])
		if err != nil || !client.Is6() || client.Is4In6() {
			return nil, fault(errInvalidLayer3Addr, "the internal client isn't an IPv6 address")
		}
		in, ok := port(a["InternalPort"])
		if !ok {
			return nil, fault(errInvalidArgs, "the internal port isn't valid")
		}
		if in == 0 {
			return nil, fault(errIntPortWildcardV6, "internal port 0 is a wildcard")
		}
		pr, f := protoNumber(a["Protocol"])
		if f != nil {
			return nil, f
		}
		life, err := strconv.ParseUint(a["LeaseTime"], 10, 32)
		if err != nil || life == 0 || life > 86400 {
			return nil, fault(errInvalidArgs, "LeaseTime is 1 to 86400 seconds")
		}
		m, code := h.M.Map(table.Request{Proto: pr, Source: src, Internal: client, InternalPort: in, SuggestedExternal: in,
			Lifetime: time.Duration(life) * time.Second, PreferFailure: true, Via: "upnp"})
		switch code {
		case table.OK:
		case table.NoResources, table.UserExQuota:
			return nil, fault(errPinholeSpace, "no more pinholes for this device, or in all")
		default:
			return nil, codeFault(code, 2)
		}
		id, ok := h.pinholeID(m, src)
		if !ok {
			return nil, fault(errPinholeSpace, "no more pinholes for this device, or in all")
		}
		return [][2]string{{"UniqueID", strconv.Itoa(int(id))}}, nil
	case "UpdatePinhole", "DeletePinhole":
		id, err := strconv.ParseUint(a["UniqueID"], 10, 16)
		if err != nil {
			return nil, fault(errInvalidArgs, "UniqueID isn't valid")
		}
		h.mu.Lock()
		p, ok := h.pinholes[uint16(id)]
		h.mu.Unlock()
		if !ok {
			return nil, fault(errNoSuchPinhole, "no such pinhole")
		}
		if p.dev != src {
			return nil, fault(errNotAuthorized, "not this device's pinhole")
		}
		var m *table.Mapping
		for _, x := range h.M.Of(src) {
			if x.Key() == p.key {
				x := x
				m = &x
			}
		}
		if m == nil {
			h.forget(uint16(id))
			return nil, fault(errNoSuchPinhole, "the pinhole has ended")
		}
		life := uint64(0)
		if c.action == "UpdatePinhole" {
			life, err = strconv.ParseUint(a["NewLeaseTime"], 10, 32)
			if err != nil || life == 0 || life > 86400 {
				return nil, fault(errInvalidArgs, "NewLeaseTime is 1 to 86400 seconds")
			}
		}
		_, code := h.M.Map(table.Request{Proto: m.Proto, Source: src, Internal: src, InternalPort: m.InternalPort, Lifetime: time.Duration(life) * time.Second, Via: "upnp"})
		if life == 0 {
			h.forget(uint16(id))
		}
		return nil, codeFault(code, 2)
	}
	return nil, fault(errInvalidAction, c.action+" isn't an action of WANIPv6FirewallControl")
}

func protoNumber(s string) (string, *Fault) {
	switch strings.TrimSpace(s) {
	case "6":
		return "tcp", nil
	case "17":
		return "udp", nil
	case "65535":
		return "", fault(errProtoWildcard, "every protocol is a wildcard")
	}
	return "", fault(errProtocolNotSupp, "TCP (6) or UDP (17)")
}

// pinholeID is a pinhole's UniqueID: the one it has, or the next free one. Entries whose mapping has
// ended (a lease that ran out is never asked about again) are dropped first, so the IDs are not used
// up by dead pinholes. It reports false when all 65,535 IDs belong to live pinholes.
func (h *Handler) pinholeID(m table.Mapping, dev netip.Addr) (uint16, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pinholes == nil {
		h.pinholes = map[uint16]pinhole{}
	}
	live := map[netip.Addr]map[string]bool{}
	for id, p := range h.pinholes {
		keys, ok := live[p.dev]
		if !ok {
			keys = map[string]bool{}
			for _, x := range h.M.Of(p.dev) {
				keys[x.Key()] = true
			}
			live[p.dev] = keys
		}
		if !keys[p.key] {
			delete(h.pinholes, id)
		}
	}
	for id, p := range h.pinholes {
		if p.key == m.Key() {
			return id, true
		}
	}
	for tries := 0; tries < 65535; tries++ {
		h.nextID++
		if h.nextID == 0 {
			continue
		}
		if _, used := h.pinholes[h.nextID]; !used {
			h.pinholes[h.nextID] = pinhole{key: m.Key(), dev: dev}
			return h.nextID, true
		}
	}
	return 0, false
}

func (h *Handler) forget(id uint16) {
	h.mu.Lock()
	delete(h.pinholes, id)
	h.mu.Unlock()
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// hostOf is a callback URL's host as an address, for the SUBSCRIBE check. It reads the URL with
// net/url, the parser the NOTIFY is sent with, so the check and the send see one host. A URL
// with userinfo, another scheme, a bad port or a name instead of an address is refused.
func hostOf(raw string) (netip.Addr, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.Host == "" {
		return netip.Addr{}, false
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return netip.Addr{}, false
		}
	}
	a, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}
