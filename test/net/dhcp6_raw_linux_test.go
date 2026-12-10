//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A DHCPv6 client, and a relay agent, written byte by byte from RFC 8415 in python and run from a
// namespace, so a test can send what no ordinary client would: a Renew with another host's DUID and
// IAID, a Solicit with a chosen DUID, a Relay-Forward from an address that is not link-local. Nothing
// here is the product's own encoder or Kea's. The script takes one JSON argument and prints one JSON
// line: the messages it got back, decoded.
const dhcp6Script = `
import socket, struct, sys, json, time, select
a = json.loads(sys.argv[1])
def opt(c, d): return struct.pack('>HH', c, len(d)) + d
def opts(b):
    r, i = [], 0
    while i + 4 <= len(b):
        c, l = struct.unpack('>HH', b[i:i+4]); r.append((c, b[i+4:i+4+l])); i += 4 + l
    return r
def pton(x): return socket.inet_pton(socket.AF_INET6, x)
def iapd(iaid, prefix=None):
    d = struct.pack('>III', iaid, 0, 0)
    if prefix:
        p, l = prefix.split('/')
        d += opt(26, struct.pack('>IIB', 0, 0, int(l)) + pton(p))
    return opt(25, d)
def decode(m):
    o = {'type': m[0], 'prefixes': [], 'status': [], 'serverid': ''}
    for c, d in opts(m[4:]):
        if c == 2: o['serverid'] = d.hex()
        if c == 13: o['status'].append(struct.unpack('>H', d[:2])[0])
        if c == 25:
            for c2, d2 in opts(d[12:]):
                if c2 == 26: o['prefixes'].append(socket.inet_ntop(socket.AF_INET6, d2[9:25]) + '/' + str(d2[8]))
                if c2 == 13: o['status'].append(struct.unpack('>H', d2[:2])[0])
    return o
relay = a.get('relay')
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
idx = socket.if_nametoindex(a['iface'])
scope = idx if a['src'].startswith('fe80') else 0
s.bind((a['src'], 547 if relay else 546, 0, scope))
dst = a.get('dst', 'ff02::1:2')
dscope = idx if dst.startswith('ff02') or dst.startswith('fe80') else 0
def send(inner):
    if relay:
        inner = bytes([12, 0]) + pton(relay['link']) + pton(relay['peer']) + opt(9, inner)
    s.sendto(inner, (dst, 547, 0, dscope))
def recv(xid, wait):
    end = time.time() + wait
    while time.time() < end:
        r, _, _ = select.select([s], [], [], max(0.05, end - time.time()))
        if not r: continue
        m, _ = s.recvfrom(4096)
        if relay:
            if m[0] != 13: continue
            inner = [d for c, d in opts(m[34:]) if c == 9]
            if not inner: continue
            m = inner[0]
        if m[1:4] == xid: return decode(m)
    return None
duid = bytes.fromhex(a['duid'])
iaid = a.get('iaid', 1)
xid = bytes([1, 2, 3])
def msg(t, x, *o): return bytes([t]) + x + opt(1, duid) + opt(8, b'\x00\x00') + b''.join(o)
out = {}
mode = a['mode']
if mode == 'exchange':
    send(msg(1, xid, iapd(iaid)))
    adv = recv(xid, a.get('wait', 3))
    out['advertise'] = adv
    if adv and a.get('request', True) and adv['type'] == 2:
        xid = bytes([4, 5, 6])
        pref = adv['prefixes'][0] if adv['prefixes'] else None
        send(msg(3, xid, opt(2, bytes.fromhex(adv['serverid'])), iapd(iaid, pref)))
        out['reply'] = recv(xid, a.get('wait', 3))
elif mode == 'renew':
    t = a.get('mtype', 5)
    o = [iapd(iaid, a['prefix'])]
    if t == 5: o.insert(0, opt(2, bytes.fromhex(a['server'])))
    send(msg(t, xid, *o))
    out['reply'] = recv(xid, a.get('wait', 3))
print(json.dumps(out))
`

// dhcp6 runs the script from a namespace and decodes what it printed.
func dhcp6(t testing.TB, ns *NS, args map[string]any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(args)
	out, err := exec.Command("ip", "netns", "exec", ns.Name, "python3", "-c", dhcp6Script, string(b)).CombinedOutput()
	if err != nil {
		t.Fatalf("the DHCPv6 script in %s: %v\n%s", ns.Name, err, out)
	}
	var res map[string]any
	line := strings.TrimSpace(string(out))
	if i := strings.LastIndex(line, "\n"); i >= 0 {
		line = line[i+1:]
	}
	if err := json.Unmarshal([]byte(line), &res); err != nil {
		t.Fatalf("the DHCPv6 script printed %q: %v", out, err)
	}
	return res
}

// msgAt reads one decoded message out of a result, or nil.
func msgAt(res map[string]any, key string) map[string]any {
	m, _ := res[key].(map[string]any)
	return m
}

// prefixesOf are the prefixes a decoded message carries.
func prefixesOf(m map[string]any) []string {
	var out []string
	if m == nil {
		return nil
	}
	l, _ := m["prefixes"].([]any)
	for _, p := range l {
		out = append(out, fmt.Sprint(p))
	}
	return out
}

// settledLL is a device's link-local address once it is no longer tentative.
func settledLL(t testing.TB, ns *NS, dev string) string {
	t.Helper()
	ll := ""
	eventually(t, 15*time.Second, ns.Name+" "+dev+" to have a link-local address", func() bool {
		ll = ""
		for _, line := range strings.Split(ns.IP("-6", "addr", "show", "dev", dev, "scope", "link"), "\n") {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "inet6" && !strings.Contains(line, "tentative") {
				ll = strings.Split(f[1], "/")[0]
			}
		}
		return ll != ""
	})
	return ll
}

// keaStat reads one of the box's kea-dhcp6 counters from its control socket.
func (l *dhcpLAN) keaStat(t *testing.T, family int, name string) int {
	t.Helper()
	res := l.keaCall(t, family, "statistic-get", map[string]any{"name": name})
	args, _ := res["arguments"].(map[string]any)
	series, _ := args[name].([]any)
	if len(series) == 0 {
		return 0
	}
	pair, _ := series[0].([]any)
	if len(pair) == 0 {
		return 0
	}
	n, _ := pair[0].(float64)
	return int(n)
}
