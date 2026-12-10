// Package mcp is Flintwall's MCP endpoint: the tools, resources and prompts an AI client uses to manage
// the box, over the stateless protocol core in internal/mcp/proto. It holds no copy of the API. The tool
// set is internal/mcp/catalog, built from the live schema registry, and every tool runs the REST route it
// names in the process, as the caller's own actor, through api.Server.ServeAs (A-5603). Permissions,
// audit, error codes and behaviour are the REST API's.
//
// Changes go through a candidate the caller names on every call (there are no sessions), and anything
// that applies a change asks the user to confirm, through the client, first (A-5605).
package mcp

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/mcp/catalog"
	"flintwall.org/flintwall/internal/mcp/proto"
	"flintwall.org/flintwall/internal/schema"
)

// Options configures a Backend.
type Options struct {
	// Build is the image's version, named in serverInfo.
	Build string
	// Key is the 32-byte key confirmations are sealed under. Nil makes a random one, which is what the
	// core does: it is held in memory only, never written or logged, and a restart voids every
	// confirmation in flight (A-5606).
	Key []byte
	// Now is the clock confirmations expire by (tests).
	Now func() time.Time
	// Logf receives programming errors, such as a tool definition the protocol layer refuses.
	Logf func(format string, args ...any)
}

// Backend implements proto.Backend over an api.Server.
type Backend struct {
	srv   *api.Server
	reg   *schema.Registry
	build string
	h     *proto.Handler

	specs []catalog.Spec
	tools map[string]toolFunc
	// actions are the registry's actions, by object path and name.
	actions map[string]schema.ActionMeta
}

type toolFunc func(ctx context.Context, a commit.Actor, args json.RawMessage, in *proto.InputState) proto.ToolResult

type actorKey struct{}

// New builds the endpoint over srv.
func New(srv *api.Server, o Options) (*Backend, error) {
	key := o.Key
	if key == nil {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		// The signer keeps its own copy; this one is not kept.
		defer clear(key)
	}
	signer, err := proto.NewSigner(key, proto.SignerOptions{Now: o.Now})
	if err != nil {
		return nil, err
	}
	b := &Backend{srv: srv, reg: srv.Registry(), build: o.Build}
	if b.build == "" {
		b.build = "dev"
	}
	b.specs = catalog.Tools(b.reg)
	b.actions = indexActions(b.reg)
	b.tools = b.toolFuncs()
	for _, s := range b.specs {
		if b.tools[s.Tool.Name] == nil {
			return nil, errors.New("mcp: tool " + s.Tool.Name + " has no handler")
		}
	}
	if len(b.tools) != len(b.specs) {
		return nil, errors.New("mcp: a handler has no tool definition")
	}
	b.h = proto.NewHandler(b, proto.Options{
		Signer: signer,
		Logf:   o.Logf,
		// flintwall-web has already held the request to the page's own origin (SameOrigin) before it
		// proxied it, and the core sees the proxy's Host, not the client's.
		AllowOrigin: func(string) bool { return true },
	})
	return b, nil
}

// Serve is the core's /mcp hook (api.WebOptions.MCP): the request's actor is the one its bearer token
// stands for, already checked, and the shared protocol handler answers it.
func (b *Backend) Serve(w http.ResponseWriter, r *http.Request, a commit.Actor) {
	b.h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, a)))
}

// ServerInfo names this server.
func (b *Backend) ServerInfo() proto.Implementation {
	return proto.Implementation{Name: "flintwall", Title: "Flintwall", Version: b.build}
}

// Identify is the actor Serve put in the request: there is no other way in.
func (b *Backend) Identify(r *http.Request) (proto.Caller, error) {
	a, ok := r.Context().Value(actorKey{}).(commit.Actor)
	if !ok || a.User == "" {
		return nil, errors.New("no actor")
	}
	return a, nil
}

// PrincipalID is the token, or for any other actor the user, channel and session: a confirmation is
// bound to it and cannot move to another caller.
func (b *Backend) PrincipalID(c proto.Caller) string {
	a := actorOf(c)
	if a.Token != "" {
		return "token:" + a.Token
	}
	return "user:" + a.User + "|" + a.Via + "|" + a.Session
}

func actorOf(c proto.Caller) commit.Actor {
	a, _ := c.(commit.Actor)
	return a
}

// can is whether the actor holds a permission, by the core's own words.
func can(a commit.Actor) func(string) bool {
	return func(p string) bool { return a.Can(commit.Perm(p)) }
}

// Tools is the tools this caller can ever use, in name order: one whose permission it lacks is left out.
func (b *Backend) Tools(_ context.Context, c proto.Caller) []proto.Tool {
	vis := catalog.Visible(b.specs, can(actorOf(c)))
	out := make([]proto.Tool, 0, len(vis))
	for _, s := range vis {
		out = append(out, s.Tool)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// CallTool runs one tool. The protocol layer has already checked the name against Tools.
func (b *Backend) CallTool(ctx context.Context, c proto.Caller, name string, args json.RawMessage, in *proto.InputState) proto.ToolResult {
	a := actorOf(c)
	f := b.tools[name]
	if f == nil {
		return proto.ErrorResult("no such tool")
	}
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	return f(ctx, a, args, in)
}

// Specs is the tool catalogue this backend serves.
func (b *Backend) Specs() []catalog.Spec { return b.specs }

// indexActions is the registry's actions, by object path and name.
func indexActions(reg *schema.Registry) map[string]schema.ActionMeta {
	out := map[string]schema.ActionMeta{}
	for _, m := range reg.Meta() {
		for _, am := range m.Actions {
			out[m.Path+" "+am.Name] = am
		}
	}
	return out
}
