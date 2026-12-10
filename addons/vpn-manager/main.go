// vpn-manager keeps WireGuard tunnels connected to a VPN provider's servers, with forwarded ports
// (07-addons). It's an addon: it runs sandboxed as its own uid, and changes the box only through
// the addon API's managed layer, on what each of its tunnel rows grants it.
package main

func main() { run() }
