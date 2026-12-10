package main

import (
	"errors"
	"strings"
	"testing"
	"unicode"

	"flintwall.org/flintwall/addons/port-mapping/instance"
	"flintwall.org/flintwall/sdk/addon"
)

// Only a refusal about the port is the port's: a 409, or a problem on the external port or the
// protocol. A 400 about the description, a rate limit, a published-rows limit, a busy core and a
// failed connection are not. The 409 and the external-port problem are the positive controls.
func TestPortRefusal(t *testing.T) {
	e := func(status int, code, field string) error {
		return &addon.Error{Status: status, Problems: []addon.Problem{{Code: code, Field: field}}}
	}
	for name, tc := range map[string]struct {
		err  error
		port bool
	}{
		"conflict":          {e(409, "E-DUP", ""), true},
		"taken":             {e(400, "E-FW-56", "external-port"), true},
		"own port":          {e(400, "E-FW-56", "external-port"), true},
		"protocol":          {e(400, "E-VALUE", "protocol"), true},
		"description":       {e(400, "E-VALUE", "description"), false},
		"to-address":        {e(400, "E-VALUE", "to-address"), false},
		"invalid, no field": {e(400, "E-VALUE", ""), false},
		"rate":              {e(429, "E-RATE", ""), false},
		"rate as 400":       {e(400, "E-RATE", "external-port"), false},
		"max":               {e(409, "E-MAXPUB", ""), false},
		"disabled":          {e(403, "E-ADDON", ""), false},
		"busy":              {e(500, "E-INTERNAL", ""), false},
		"transport":         {errors.New("connection refused"), false},
	} {
		var pr instance.PortRefused
		if got := errors.As(portRefusal(tc.err), &pr); got != tc.port {
			t.Errorf("%s: port refusal %v, want %v", name, got, tc.port)
		}
	}
	if portRefusal(nil) != nil {
		t.Error("nil became an error")
	}
}

// A device's description reaches the box without a control character, as the entry's field refuses
// them, and without breaking the length bound or a multi-byte character at its end.
func TestCleanDescription(t *testing.T) {
	got := cleanDescription("port-mapping lan upnp a\nb\tc\x00d\r\n", 256)
	if got != "port-mapping lan upnp a b c d" {
		t.Errorf("got %q", got)
	}
	for _, r := range cleanDescription("x\x1b[31m\u0085y", 256) {
		if unicode.IsControl(r) {
			t.Errorf("a control character %q survived", r)
		}
	}
	long := cleanDescription(strings.Repeat("é", 300), 256)
	if len(long) > 256 || strings.ContainsRune(long, '\uFFFD') {
		t.Errorf("long: %d bytes, %q", len(long), long[len(long)-4:])
	}
	if cleanDescription("plain text", 256) != "plain text" {
		t.Error("the control, plain text, was changed")
	}
}
