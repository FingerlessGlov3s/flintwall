package tool

import "testing"

// A-4350: a refused filter's message is tcpdump's error, without the warning it gives first on any; a refusal of
// warnings only keeps them (the control that nothing is lost).
func TestFilterRefusalLeavesOutWarnings(t *testing.T) {
	got := TcpdumpRefusal("tcpdump: WARNING: any: That device doesn't support promiscuous mode\n(Promiscuous mode not supported on the \"any\" device)\ntcpdump: can't parse filter expression: syntax error\n")
	want := "tcpdump: can't parse filter expression: syntax error"
	if got != want {
		t.Fatalf("%q", got)
	}
	// What is not a warning stays, parentheses or not: the control that the cleaning is not too greedy.
	if got := TcpdumpRefusal("tcpdump: WARNING: x\n(note)\nsyntax error in filter expression: (a and b\n"); got != "syntax error in filter expression: (a and b" {
		t.Fatalf("%q", got)
	}
	if got := TcpdumpRefusal("tcpdump: WARNING: only this\n"); got != "tcpdump: WARNING: only this" {
		t.Fatalf("%q", got)
	}
}