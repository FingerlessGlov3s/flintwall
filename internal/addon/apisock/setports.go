package apisock

import (
	"encoding/json"
	"io"
	"net/http"
)

// setPortsMax is the most ports and ranges one set-ports call carries.
const setPortsMax = 64

// serveSetPorts replaces the ports of a dynamic service the addon is granted (A-710), such as
// vpn-manager's forwarded port: one of its running config rows names the service in a set-ports
// grant, and the service's owner is the addon. It's the firewall's set-ports, with no commit; the
// operator's own dest-nat and filter rows name the service with dst-service.
func (s *Server) serveSetPorts(sk *sock, w http.ResponseWriter, r *http.Request) {
	if !sk.m.Capabilities.SetPorts {
		http.Error(w, "this addon's manifest doesn't ask for set-ports", http.StatusForbidden)
		return
	}
	var body struct {
		Service string   `json:"service"`
		Ports   []string `json:"ports"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil || body.Service == "" {
		http.Error(w, "set-ports: {\"service\": \"<name>\", \"ports\": [\"<port or range>\", ...]}", http.StatusBadRequest)
		return
	}
	if len(body.Ports) > setPortsMax {
		http.Error(w, "set-ports: too many ports", http.StatusRequestEntityTooLarge)
		return
	}
	if !s.rate(sk, w, "set-ports") {
		return
	}
	out, err := s.e.AddonSetPorts(r.Context(), sk.m.Owner(), body.Service, body.Ports)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	s.log.Info("addon set a service's ports", "topic", "addon", "object", "addon:"+sk.name, "addon", sk.name, "service", body.Service, "ports", body.Ports)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
