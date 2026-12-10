package dns

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// encryptedStatus is DoT's and DoH's part of /ip/dns status: what unbound has open for them, from
// the kernel's own socket list, the certificate written for it, and the DoH forwarder.
func (s *Subsystem) encryptedStatus(ctx context.Context, c *schema.Config) map[string]any {
	set := dnss.Settings(c)
	get := func(n string) schema.Value { return dnss.Get(&dnss.Resolver, set, n) }
	s.mu.Lock()
	applied := s.applied
	s.mu.Unlock()
	out := map[string]any{"encrypted-listeners": []string{}, "service-certificate-fingerprint": applied.ServiceFingerprint,
		"doh-forwarder": s.dohStatus(applied.DoH != "")}
	if applied.EncryptedWaiting != "" {
		out["service-certificate-fingerprint"] = "waiting: " + applied.EncryptedWaiting
	}
	ports := map[string]string{}
	if get("dot-server").Bool() {
		ports[strconv.FormatInt(get("dot-port").Int(), 10)] = "dot"
	}
	if get("doh-server").Bool() {
		ports[strconv.FormatInt(get("doh-port").Int(), 10)] = "doh"
	}
	if len(ports) == 0 {
		return out
	}
	text, err := s.o.Exec(ctx, nil, "ss", "-Hltnp")
	if err != nil {
		// The socket listing failed: an empty list would say DNS over TLS is not listening.
		delete(out, "encrypted-listeners")
		return out
	}
	var l []string
	for _, line := range strings.Split(string(text), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || !strings.Contains(line, `"unbound"`) {
			continue
		}
		local := f[3]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		if kind := ports[local[i+1:]]; kind != "" {
			l = append(l, kind+" "+local)
		}
	}
	sort.Strings(l)
	if l != nil {
		out["encrypted-listeners"] = l
	}
	return out
}
