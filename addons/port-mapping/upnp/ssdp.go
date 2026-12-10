package upnp

import (
	"bufio"
	"bytes"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// SSDP: a device finds the gateway by M-SEARCH to 239.255.255.250:1900 (or [ff02::c]:1900), and
// the gateway announces itself with NOTIFY there. The server header names no OS or product.
const (
	SSDPPort  = 1900
	SSDPv4    = "239.255.255.250"
	SSDPv6    = "ff02::c"
	HTTPPort  = 5000
	maxAge    = 1800
	serverHdr = "Generic/1.0 UPnP/1.1 IGD/1.0"
)

// Answer is what an M-SEARCH gets: one response for each target it asks for, or none. location
// is the description's URL on the address the device reached.
func (c Config) Answer(msg []byte, location string) [][]byte {
	if c.Version == Off {
		return nil
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(msg)))
	if err != nil || req.Method != "M-SEARCH" || req.URL.String() != "*" || strings.Trim(req.Header.Get("MAN"), `"`) != "ssdp:discover" {
		return nil
	}
	st := req.Header.Get("ST")
	var sts []string
	switch {
	case st == "ssdp:all":
		sts = c.targets()
	case slices.Contains(c.targets(), st):
		sts = []string{st}
	}
	var out [][]byte
	for _, s := range sts {
		out = append(out, []byte("HTTP/1.1 200 OK\r\n"+
			"CACHE-CONTROL: max-age="+itoa(maxAge)+"\r\n"+
			"EXT:\r\n"+
			"LOCATION: "+location+"\r\n"+
			"SERVER: "+serverHdr+"\r\n"+
			"ST: "+s+"\r\n"+
			"USN: "+c.usn(s)+"\r\n"+
			"BOOTID.UPNP.ORG: 1\r\n"+
			"CONFIGID.UPNP.ORG: 1\r\n\r\n"))
	}
	return out
}

// Notify is the announcements of every target: alive with location, or byebye. host is the group
// and port, such as 239.255.255.250:1900.
func (c Config) Notify(alive bool, location, host string) [][]byte {
	if c.Version == Off {
		return nil
	}
	var out [][]byte
	for _, s := range c.targets() {
		msg := "NOTIFY * HTTP/1.1\r\nHOST: " + host + "\r\nNT: " + s + "\r\nUSN: " + c.usn(s) + "\r\n"
		if alive {
			msg += "NTS: ssdp:alive\r\nCACHE-CONTROL: max-age=" + itoa(maxAge) + "\r\nLOCATION: " + location + "\r\nSERVER: " + serverHdr + "\r\n"
		} else {
			msg += "NTS: ssdp:byebye\r\n"
		}
		msg += "BOOTID.UPNP.ORG: 1\r\nCONFIGID.UPNP.ORG: 1\r\n\r\n"
		out = append(out, []byte(msg))
	}
	return out
}

// AnnounceEvery is how often alive goes out: well inside max-age.
const AnnounceEvery = maxAge / 3

func itoa(n int) string { return strconv.Itoa(n) }
