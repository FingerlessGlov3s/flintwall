# MCP conformance oracle

A dev-only check of Flintwall's MCP endpoint against the official Go SDK's client. It is a separate
Go module (own `go.mod`), so the SDK never enters the main module, `vendor/` or the image.

It cannot import the main module's `internal/` packages, so the real stack is started by a test in
the main module, which then runs this module's tests against it:

    go test -tags mcpconform -run TestConformanceOracle ./internal/mcp/ -count=1 -v

That test (`internal/mcp/conform_test.go`, built only with the `mcpconform` tag) builds the same
in-process engine, API server and tokens the `internal/mcp` tests use, puts a small front handler in
front of it that does flintwall-web's job (Authorization header to the internal bearer header, fixed
documentation source address `192.0.2.10`), serves it on a loopback port, and runs
`go -C test/mcpconform test ./...` with `MCPCONFORM_URL`, `MCPCONFORM_TOKEN` (commit rights) and
`MCPCONFORM_TOKEN_RO` (read only). Run on its own, `go -C test/mcpconform test ./...` skips.

What it checks, through the SDK client (streamable HTTP, `Authorization: Bearer`): the connect path
(the SDK tries `server/discover` first and falls back to `initialize`; the test fails on a fallback),
`tools/list` (28 tools, annotations, schemas), read tools, a staged change with an explicit
candidate, dry-run, the multi round-trip confirmation (accept lands it; decline, or accept without
the box ticked, leaves it staged; a client without elicitation stages only), resources, prompts.
Plain HTTP checks cover 401 with no token, 405 on GET, `-32020` on a wrong `Mcp-Method`, and the
Content-Type and Accept checks.

The Go tests for the rest of the feature are listed in docs/spec/12-testing.md as T-MCP-1, T-MCP-2, T-MCP-3, T-MCP-4, T-MCP-5, T-MCP-6, T-MCP-7, T-MCP-8 and T-MCP-9 (the
mount, authentication, Host and Origin, the setting, permissions, confirmation, protocol shape, error
mapping and drift), this oracle is T-MCP-10, and the lab pass is T-MCP-11 (`TestMCPOnTheRealStack` in `test/net`, driving the same SDK client built as `cmd/mcpclient`; on an image it is still owed).
