package e2e

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/testbox/reftopo"
)

// The reference topology's CLI lines are internal/testbox/reftopo's, shared with the web interface's run of
// them (M8's exit); TestTopologyLinesAreValid checks every line against the schema without a lab.

type wgKeys = reftopo.Keys

var (
	refZones = reftopo.Zones
	refPorts = reftopo.Ports
)

const refAcks = reftopo.Acks

func refTopology(k wgKeys, alicePW, bobPW, aliceKey string) []string {
	return reftopo.Lines(k, alicePW, bobPW, aliceKey)
}

// Every line of the topology is valid for the schema as the CLI would send it: each path exists,
// each field is the object's, and each value is its type's, so a mistake in the lines shows here,
// in seconds, rather than as the lab's first error.
func TestTopologyLinesAreValid(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	k := wgKeys{WG0: key(1), WG1: key(2), SitePub: key(3), PhonePub: key(4), LaptopPub: key(5)}
	lines := refTopology(k, "Lab-0123456789abcdef", "Lab-fedcba9876543210", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEA3bwEl9oOQz+bI/W3p7I+ERfwXwCWSvIy7Ed60/YI alice")
	checked := 0
	for _, l := range lines {
		words, err := schema.Tokenize(l)
		if err != nil {
			t.Errorf("%s: %v", l, err)
			continue
		}
		if len(words) < 2 || words[0] == "/commit" || words[0] == "/confirm" {
			continue
		}
		o := reg.Object(words[0])
		if o == nil {
			t.Errorf("%s: no object %s", l, words[0])
			continue
		}
		rest := words[2:]
		if words[1] == "set" && o.Kind != schema.Singleton && len(rest) > 0 && !strings.Contains(rest[0], "=") {
			rest = rest[1:]
		}
		for _, w := range rest {
			name, val, ok := strings.Cut(w, "=")
			f := o.Field(name)
			if !ok || f == nil {
				t.Errorf("%s: %s has no field %q", l, o.Path, name)
				continue
			}
			// A reference and a secret are the engine's to resolve: the row, or the store.
			if _, err := f.Type.Normalize(schema.TextInput(f.Type, val)); err != nil && !f.Secret() && !strings.Contains(err.Error(), "must refer to a row") {
				t.Errorf("%s: %s=%s: %v", l, name, val, err)
			}
			checked++
		}
	}
	if checked < 300 {
		t.Errorf("only %d values checked: this isn't checking the topology", checked)
	}
}
