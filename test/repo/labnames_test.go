package repotest

import (
	"regexp"
	"testing"
)

// The lab's own names are details of a real network, as its addresses are. A host or node name
// of the lab, a serial port of the development PC and a scratch path of its drive stay out of the tree;
// a note says "the lab host" or "<scratch>". (COM1 and COM2 are the names QEMU gives its serial ports and
// are not the PC's.)
var labNames = regexp.MustCompile(`\b[pP][vV][eE]-?[0-9]+\b|\bCOM([3-9]|[1-9][0-9])\b|\b[A-Za-z]:[/\\]+cache[/\\]|\b[A-Za-z]:[/\\]+Users[/\\]+[A-Za-z]`)

func TestNoLabNamesInTheTree(t *testing.T) {
	var found []string
	walkRepo(t, func(rel string, b []byte) {
		// The developer's own local settings file is ignored by git and never published.
		if rel == ".claude/settings.local.json" {
			return
		}
		if labNames.Match(b) {
			found = append(found, rel+": "+string(labNames.Find(b)))
		}
	})
	if len(found) > 0 {
		t.Errorf("lab names and local paths in the tree; say \"the lab host\" or \"<scratch>\" instead: %v", found)
	}
}

func TestLabNameCheckCanFail(t *testing.T) {
	for _, bad := range []string{"on pv" + "e-2 VM 9103", "on pv" + "e2", "Pv" + "e-12", "the adapter (CO" + "M8)", "logs in D" + ":/cache/claude/x", "C" + `:\cache\x`, "key at C" + ":/Users/jo/lab"} {
		if !labNames.MatchString(bad) {
			t.Errorf("%q should be found", bad)
		}
	}
	// Controls: what is allowed.
	for _, ok := range []string{"the lab host", "COM1 is the first QEMU port", "COM2", "<scratch>/ha.log", "preview 2", "key at C:/Users/<you>/lab", "the cache directory C is full"} {
		if labNames.MatchString(ok) {
			t.Errorf("%q should not be found", ok)
		}
	}
}
