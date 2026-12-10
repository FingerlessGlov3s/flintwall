// ddns keeps DNS names pointing at the box's changing addresses (A-107, A-337): dyndns2, RFC 2136
// with TSIG, and a generic HTTP form. It's an addon: it runs sandboxed as its own uid, reads the
// box's addresses through the addon API, and reaches only the zones the operator grants it.
package main

func main() { run() }
