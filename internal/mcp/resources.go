package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/mcp/catalog"
	"flintwall.org/flintwall/internal/mcp/proto"
)

// Resources are read through the REST API as the caller, as tools are: the schema documents, the
// configuration (which the API holds to what the token may read), and the docs (A-5607).

const (
	schemeSchema = "flintwall://schema"
	schemeConfig = "flintwall://config"
	schemeDocs   = "flintwall://docs"
)

// Instructions is server/discover's guidance.
func (b *Backend) Instructions(context.Context) string { return catalog.Instructions }

// Resources lists the fixed resources: the schema's index and the docs topics.
func (b *Backend) Resources(context.Context, proto.Caller) []proto.Resource {
	out := []proto.Resource{{URI: schemeSchema, Name: "schema", Title: "Schema index", Description: "Every object path, with its title, kind and one line of help.", MimeType: "application/json"}}
	topics := make([]string, 0, len(catalog.DocTopics))
	for t := range catalog.DocTopics {
		topics = append(topics, t)
	}
	sort.Strings(topics)
	for _, t := range topics {
		mime := "text/markdown"
		if t == "codes" {
			mime = "application/json"
		}
		out = append(out, proto.Resource{URI: schemeDocs + "/" + t, Name: "docs-" + t, Title: catalog.DocTopics[t], MimeType: mime})
	}
	return out
}

// ResourceTemplates are the schema of an object, the configuration under a path, and a docs topic.
func (b *Backend) ResourceTemplates(context.Context, proto.Caller) []proto.ResourceTemplate {
	return []proto.ResourceTemplate{
		{URITemplate: schemeSchema + "/{path}", Name: "schema-object", Title: "One object's schema", Description: "Fields, types, ranges, defaults, impact classes, status fields and actions of an object path, such as flintwall://schema/firewall/filter.", MimeType: "application/json"},
		{URITemplate: schemeConfig + "/{path}", Name: "config", Title: "Running configuration", Description: "The running configuration of an object path, or one row of it (flintwall://config/firewall/filter/allow-ssh), as far as this token may read.", MimeType: "application/json"},
		{URITemplate: schemeDocs + "/{topic}", Name: "docs", Title: "Docs", Description: "workflow, impact, codes or tools.", MimeType: "text/markdown"},
	}
}

func notFound(what string) error { return fmt.Errorf("%w: %s", proto.ErrNotFound, what) }

// ReadResource reads one resource.
func (b *Backend) ReadResource(ctx context.Context, c proto.Caller, uri string) ([]proto.ResourceContents, error) {
	a := actorOf(c)
	asJSON := func(r reply) ([]proto.ResourceContents, error) {
		if !r.ok() {
			res := failure(r)
			return nil, fmt.Errorf("%w: %s", proto.ErrInvalidParams, res.Content[0].Text)
		}
		return []proto.ResourceContents{{URI: uri, MimeType: "application/json", Text: string(r.body)}}, nil
	}
	switch {
	case uri == schemeSchema:
		r := b.do(ctx, a, req{method: "GET", path: "/schema"})
		if !r.ok() {
			return asJSON(r)
		}
		var full servedSchema
		if err := json.Unmarshal(r.body, &full); err != nil {
			return nil, err
		}
		data, err := json.Marshal(schemaIndex(full.Version, full.Objects, ""))
		if err != nil {
			return nil, err
		}
		return []proto.ResourceContents{{URI: uri, MimeType: "application/json", Text: string(data)}}, nil
	case strings.HasPrefix(uri, schemeSchema+"/"):
		path := "/" + strings.TrimPrefix(uri, schemeSchema+"/")
		if !pathRE.MatchString(path) || b.reg.Object(path) == nil {
			return nil, notFound("no object " + path)
		}
		return asJSON(b.do(ctx, a, req{method: "GET", path: "/schema" + path}))
	case strings.HasPrefix(uri, schemeConfig+"/"):
		// The path as REST takes it: the object's path, then a row's selector, percent-encoded as in the URI.
		raw := strings.TrimPrefix(uri, schemeConfig+"/")
		var segs []string
		for _, s := range strings.Split(raw, "/") {
			u, err := url.PathUnescape(s)
			if err != nil || u == "" {
				return nil, notFound("not a configuration path")
			}
			segs = append(segs, u)
		}
		o, rest := b.reg.Match(segs)
		if o == nil || len(rest) > 1 {
			return nil, notFound("no object at " + uri)
		}
		path := escapePath(o.Path, rest...)
		return asJSON(b.do(ctx, a, req{method: "GET", path: path}))
	case strings.HasPrefix(uri, schemeDocs+"/"):
		topic := strings.TrimPrefix(uri, schemeDocs+"/")
		if topic == "codes" {
			return asJSON(b.do(ctx, a, req{method: "GET", path: "/codes"}))
		}
		text, ok := catalog.Doc(b.reg, topic)
		if !ok {
			return nil, notFound("no docs topic " + topic)
		}
		return []proto.ResourceContents{{URI: uri, MimeType: "text/markdown", Text: text}}, nil
	}
	return nil, notFound("no resource " + uri)
}

// Prompts are the task starters.
func (b *Backend) Prompts(context.Context, proto.Caller) []proto.Prompt { return catalog.Prompts }

// GetPrompt fills a prompt in.
func (b *Backend) GetPrompt(_ context.Context, _ proto.Caller, name string, args map[string]string) (proto.PromptResult, error) {
	known := false
	for _, p := range catalog.Prompts {
		known = known || p.Name == name
	}
	if !known {
		return proto.PromptResult{}, notFound("no prompt " + name)
	}
	text, ok := catalog.PromptText(name, args)
	if !ok {
		return proto.PromptResult{}, fmt.Errorf("%w: a required argument is missing", proto.ErrInvalidParams)
	}
	return proto.PromptResult{Messages: []proto.PromptMessage{{Role: "user", Content: proto.Text(text)}}}, nil
}
