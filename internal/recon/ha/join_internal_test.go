package ha

import (
	"strings"
	"testing"
)

// Leaving joining instances out of the group can leave a group of one, which keepalived's config
// test refuses: the group goes then, and a group of two stays.
func TestConfTextDropsAGroupOfOne(t *testing.T) {
	model := "vrrp_sync_group flintwall {\n\tgroup {\n\t\tfw_a\n\t\tfw_b\n\t}\n}\n\nvrrp_instance fw_a {\n}\nvrrp_instance fw_b {\n}\n"
	if got := confText(model, false, map[string]bool{"fw_b": true}); strings.Contains(got, "vrrp_sync_group") {
		t.Errorf("a group of one is left:\n%s", got)
	}
	if got := confText(model, false, nil); got != model {
		t.Errorf("control: with nothing joining, the file changed:\n%s", got)
	}
}
