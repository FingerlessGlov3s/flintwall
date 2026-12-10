// Command mcpclient is the lab's MCP client: the official SDK's client, driven by the lab test
// (test/net, TestMCPOnTheRealStack) from a host namespace against the real flintwall-web. Each run
// does one thing and prints one JSON document on stdout, so the test reads facts and decides itself.
//
//	mcpclient -url https://[2001:db8::1]:8444/mcp -token T info
//	mcpclient -url ... -token T call fw_status '{}'
//	mcpclient -url ... -token T -answer accept flow '{"rows":[{"path":"/ip/address","fields":{...}}]}'
//	mcpclient -url ... -token T -answer accept -candidate ID flow '{}'   (commit an existing candidate)
//
// flow's JSON may also carry "acknowledge": ["W-..."], the warning codes the user accepts, passed to the dry run and the commit.
//
// -answer is what the client's user says to a confirmation: accept, decline, unticked (accepts
// without ticking confirm), or none (the client declares no elicitation).
//
// It is a separate module from the product (test/mcpconform) so the SDK never enters the main module.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if b.token != "" {
		r.Header.Set("Authorization", "Bearer "+b.token)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
	return tr.RoundTrip(r)
}

func die(err error) {
	out, _ := json.Marshal(map[string]any{"error": err.Error()})
	fmt.Println(string(out))
	os.Exit(1)
}

func text(r *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func main() {
	url := flag.String("url", "", "the /mcp URL")
	token := flag.String("token", "", "bearer token")
	answer := flag.String("answer", "none", "accept, decline, unticked or none")
	candidate := flag.String("candidate", "", "commit this candidate instead of staging rows")
	flag.Parse()
	args := flag.Args()
	if *url == "" || len(args) == 0 {
		die(fmt.Errorf("usage: mcpclient -url U -token T [-answer A] info|call|flow [json]"))
	}
	var asked atomic.Int32
	var shown atomic.Value
	opts := &mcp.ClientOptions{}
	if *answer != "none" {
		opts.ElicitationHandler = func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			asked.Add(1)
			shown.Store(r.Params.Message)
			switch *answer {
			case "decline":
				return &mcp.ElicitResult{Action: "decline"}, nil
			case "unticked":
				return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": false}}, nil
			}
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}, nil
		}
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "flintwall-lab", Version: "0"}, opts)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: *url, HTTPClient: &http.Client{Transport: bearer{*token}}}, nil)
	if err != nil {
		die(err)
	}
	defer cs.Close()

	call := func(name string, a map[string]any) map[string]any {
		r, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: a})
		if err != nil {
			return map[string]any{"rpc-error": err.Error()}
		}
		return map[string]any{"is-error": r.IsError, "structured": r.StructuredContent, "text": text(r)}
	}
	out := map[string]any{}
	switch args[0] {
	case "info":
		ir := cs.InitializeResult()
		tools, err := cs.ListTools(ctx, nil)
		if err != nil {
			die(err)
		}
		var names []string
		for _, t := range tools.Tools {
			names = append(names, t.Name)
		}
		out["protocol"] = ir.ProtocolVersion
		if ir.ServerInfo != nil {
			out["server"] = ir.ServerInfo.Name
		}
		out["tools"] = names
	case "call":
		if len(args) < 2 {
			die(fmt.Errorf("call needs a tool name"))
		}
		a := map[string]any{}
		if len(args) > 2 {
			if err := json.Unmarshal([]byte(args[2]), &a); err != nil {
				die(err)
			}
		}
		out = call(args[1], a)
	case "flow":
		var p struct {
			Rows []struct {
				Path   string         `json:"path"`
				Fields map[string]any `json:"fields"`
			} `json:"rows"`
			Message     string   `json:"message"`
			Acknowledge []string `json:"acknowledge"`
		}
		if len(args) > 1 {
			if err := json.Unmarshal([]byte(args[1]), &p); err != nil {
				die(err)
			}
		}
		id := *candidate
		if id == "" {
			cr := call("fw_candidate_create", map[string]any{})
			if m, ok := cr["structured"].(map[string]any); ok {
				id, _ = m["id"].(string)
			}
			if id == "" {
				die(fmt.Errorf("no candidate: %v", cr))
			}
			for i, row := range p.Rows {
				ar := call("fw_add", map[string]any{"candidate": id, "path": row.Path, "fields": row.Fields})
				out[fmt.Sprintf("add-%d", i)] = ar
			}
		}
		out["candidate"] = id
		out["diff"] = call("fw_diff", map[string]any{"candidate": id})
		dry := map[string]any{"candidate": id, "dry-run": true}
		com := map[string]any{"candidate": id, "message": p.Message}
		if len(p.Acknowledge) > 0 {
			dry["acknowledge"], com["acknowledge"] = p.Acknowledge, p.Acknowledge
		}
		out["dry-run"] = call("fw_commit", dry)
		out["asked-after-dry-run"] = asked.Load()
		out["commit"] = call("fw_commit", com)
		out["asked"] = asked.Load()
		out["shown"], _ = shown.Load().(string)
	default:
		die(fmt.Errorf("unknown command %q", args[0]))
	}
	data, _ := json.Marshal(out)
	fmt.Println(string(data))
}
