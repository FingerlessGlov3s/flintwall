package nft

import (
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// The tool chain (A-520) is in every ruleset, empty, and input jumps to it second, right after
// loopback and before any zone's dispatch, so a tool's accept is reached from every interface. The
// control is output, which a tool never needs and which has no such jump.
func TestToolChainIsCompiledEmptyAndJumpedTo(t *testing.T) {
	for name, rows := range map[string]map[string][]map[string]any{
		"no zones":  nil,
		"two zones": {fw.ZonePath: {{"name": "LAN", "interfaces": []string{"eth1"}}, {"name": "WAN", "interfaces": []string{"eth0"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			out := compile(t, rows)
			var tool, input, output *Chain
			for _, ch := range out.Chains {
				switch ch.Name {
				case ToolChain:
					tool = ch
				case "input":
					input = ch
				case "output":
					output = ch
				}
			}
			if tool == nil || input == nil || output == nil {
				t.Fatalf("chains tool, input and output were expected: %v %v %v", tool, input, output)
			}
			if tool.Base != "" || len(tool.Rules) != 0 {
				t.Errorf("the tool chain is a regular chain, compiled empty: %+v", tool)
			}
			if len(input.Rules) < 2 || input.Rules[0].Tag != "implicit:loopback" || input.Rules[1].Tag != "implicit:tool" || input.Rules[1].Text[:len("jump "+ToolChain)] != "jump "+ToolChain {
				t.Errorf("input should accept loopback and then jump to the tool chain: %+v", input.Rules)
			}
			for _, r := range output.Rules {
				if r.Tag == "implicit:tool" {
					t.Errorf("output has no business with the tool chain: %+v", r)
				}
			}
		})
	}
}
