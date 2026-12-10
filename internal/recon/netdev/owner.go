package netdev

// linkOwner is what made an interface, as /interface shows it: static for one of the config's rows,
// container/<name> for a container's host end, which the containers component makes and owns and
// netdev leaves alone (A-406), kernel for a port or loopback no row names, and external for
// anything else the kernel has.
func linkOwner(name, kind string, owned bool, others map[string]string) string {
	switch {
	case owned:
		return "static"
	case others[name] != "":
		return others[name]
	case kind == "ethernet" || kind == "loopback":
		return "kernel"
	}
	return "external"
}
