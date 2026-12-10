// Package proto is a small, dependency-free, stateless MCP server core for
// protocol revision 2026-07-28. It knows JSON-RPC framing, the request
// metadata rules, the HTTP header mirroring checks, result typing, caching
// hints and the multi round-trip (input_required) confirmation pattern. It
// knows nothing about Flintwall: the embedder supplies a Backend.
//
// The server is stateless. There are no sessions, no streams and no
// server-initiated requests. Every reply is application/json.
package proto

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
)

// Version is the one protocol revision this package implements.
const Version = "2026-07-28"

// Reserved _meta keys.
const (
	MetaProtocolVersion   = "io.modelcontextprotocol/protocolVersion"
	MetaClientCapacities  = "io.modelcontextprotocol/clientCapabilities"
	MetaServerInfo        = "io.modelcontextprotocol/serverInfo"
	resultComplete        = "complete"
	resultInputRequired   = "input_required"
	cacheScopePrivate     = "private"
	inputKeyConfirm       = "confirm"
	elicitationMethod     = "elicitation/create"
	capabilityElicitation = "elicitation"
)

// JSON-RPC and MCP error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	// CodeHeaderMismatch: the HTTP headers disagree with the body, or a
	// required header is missing or malformed.
	CodeHeaderMismatch = -32020
	// CodeMissingCapability: the request needs a client capability the
	// client did not declare. Its data carries requiredCapabilities.
	CodeMissingCapability = -32021
	// CodeUnsupportedVersion: the requested protocol version is not
	// supported. Its data carries supported and requested.
	CodeUnsupportedVersion = -32022
)

// Implementation names a server (or client) and its version.
type Implementation struct {
	Name    string `json:"name"`
	Title   string `json:"title,omitempty"`
	Version string `json:"version"`
}

// Caller is whatever the embedder's Identify returns for an authenticated
// request. The proto layer never looks inside it; it only passes it back to
// the Backend and asks the Backend for its principal id.
type Caller any

// Content is a content block. Only text blocks are produced.
type Content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Text returns a text content block.
func Text(s string) Content { return Content{Type: "text", Text: s} }

// Annotations are the optional behaviour hints on a tool.
type Annotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// Bool returns a pointer to b, for filling Annotations.
func Bool(b bool) *bool { return &b }

// Tool is a tool definition. InputSchema must be a JSON object schema.
type Tool struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  *Annotations    `json:"annotations,omitempty"`
}

var toolNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// ValidateTool checks the name and that the input (and output) schema is a
// JSON object schema.
func ValidateTool(t Tool) error {
	if !toolNameRE.MatchString(t.Name) {
		return fmt.Errorf("tool name %q must match [A-Za-z0-9_.-]{1,128}", t.Name)
	}
	if err := objectSchema(t.InputSchema); err != nil {
		return fmt.Errorf("tool %s inputSchema: %w", t.Name, err)
	}
	if len(t.OutputSchema) > 0 {
		if err := objectSchema(t.OutputSchema); err != nil {
			return fmt.Errorf("tool %s outputSchema: %w", t.Name, err)
		}
	}
	return nil
}

func objectSchema(raw json.RawMessage) error {
	if len(raw) == 0 {
		return errors.New("missing")
	}
	var s struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("not a JSON object: %w", err)
	}
	if s.Type != "object" {
		return fmt.Errorf(`type must be "object", got %q`, s.Type)
	}
	return nil
}

// ToolResult is the outcome of a tool call. A failure is a normal result
// with IsError set, never a JSON-RPC error.
type ToolResult struct {
	Content []Content
	// Structured is serialised as structuredContent. When Content is empty
	// it is also serialised as a text block, for clients that ignore
	// structuredContent.
	Structured any
	IsError    bool

	input *inputRequest // set by NeedInput
}

// TextResult is a successful plain-text result.
func TextResult(s string) ToolResult { return ToolResult{Content: []Content{Text(s)}} }

// ErrorResult is a failed tool call (isError true).
func ErrorResult(s string) ToolResult {
	return ToolResult{Content: []Content{Text(s)}, IsError: true}
}

// StructuredResult is a successful result carrying structuredContent.
func StructuredResult(v any) ToolResult { return ToolResult{Structured: v} }

type inputRequest struct {
	message string
	schema  json.RawMessage
	state   State
}

// NeedInput asks the client to elicit a confirmation. The proto layer fills
// in the principal, tool and argument digest, then seals the state into
// requestState. Only use it when InputState.HasElicitation is true; the
// proto layer turns it into an error result otherwise (a server must not
// ask for input the client did not declare support for).
//
// schema is the elicitation requestedSchema; nil means a single required
// boolean "confirm".
func NeedInput(message string, schema json.RawMessage, state State) ToolResult {
	return ToolResult{input: &inputRequest{message: message, schema: schema, state: state}}
}

// InputState is the verified view of a retry, passed to CallTool on every
// call. State and the responses are only populated when the requestState
// opened and matched the principal, tool and arguments, and was unused.
type InputState struct {
	// HasElicitation reports whether the client declared the elicitation
	// capability in this request.
	HasElicitation bool
	// State is the verified, now-consumed state; nil on a first call.
	State *State
	// Action is the elicitation action ("accept", "decline", "cancel"), or
	// empty when there is no verified response.
	Action string
	// Accepted is true only for a verified action "accept".
	Accepted bool
	// Content is the submitted form content (may be nil).
	Content map[string]any
}

// Resource is a listed resource.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ResourceTemplate is a URI template for resources.
type ResourceTemplate struct {
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ResourceContents is one text body returned by resources/read.
type ResourceContents struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text"`
}

// PromptArgument describes one prompt argument.
type PromptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Prompt is a listed prompt.
type Prompt struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
}

// PromptMessage is one message of a prompt.
type PromptMessage struct {
	Role    string  `json:"role"`
	Content Content `json:"content"`
}

// PromptResult is the result of prompts/get.
type PromptResult struct {
	Description string          `json:"description,omitempty"`
	Messages    []PromptMessage `json:"messages"`
}

// Errors a Backend or Identify returns to steer the protocol reply.
var (
	// ErrForbidden from Identify gives HTTP 403. Any other Identify error
	// gives 401 with WWW-Authenticate: Bearer.
	ErrForbidden = errors.New("forbidden")
	// ErrNotFound from ReadResource or GetPrompt gives -32602.
	ErrNotFound = errors.New("not found")
	// ErrInvalidParams from GetPrompt/ReadResource gives -32602.
	ErrInvalidParams = errors.New("invalid params")
)

// Backend is what the embedder provides. All methods must be safe for
// concurrent use. Lists are per caller: hide what the caller can never use.
type Backend interface {
	// ServerInfo names this server.
	ServerInfo() Implementation
	// Instructions is the guidance returned by server/discover.
	Instructions(ctx context.Context) string
	// Identify authenticates the request (headers, source address). The
	// returned Caller is stored in the request context. Return ErrForbidden
	// for an authenticated but refused caller.
	Identify(r *http.Request) (Caller, error)
	// PrincipalID is a stable string id for the caller, bound into
	// requestState so state cannot move between principals.
	PrincipalID(c Caller) string

	Tools(ctx context.Context, c Caller) []Tool
	// CallTool runs a tool the caller's Tools list contains. Failures are
	// ErrorResult values. in is already verified by the proto layer.
	CallTool(ctx context.Context, c Caller, name string, args json.RawMessage, in *InputState) ToolResult

	Resources(ctx context.Context, c Caller) []Resource
	ResourceTemplates(ctx context.Context, c Caller) []ResourceTemplate
	// ReadResource returns ErrNotFound for an unknown URI.
	ReadResource(ctx context.Context, c Caller, uri string) ([]ResourceContents, error)

	Prompts(ctx context.Context, c Caller) []Prompt
	// GetPrompt returns ErrNotFound for an unknown prompt.
	GetPrompt(ctx context.Context, c Caller, name string, args map[string]string) (PromptResult, error)
}
