package recon

import (
	"context"

	"flintwall.org/flintwall/internal/paging"
)

// PageRequest is a caller's ask for one page of a view. A view that can keep only a page while it reads its
// rows (the route view, whose table may hold hundreds of thousands) looks for it with PageRequestFrom,
// fills Result and sets Done; a view that does not leaves it alone and answers its rows as it always did,
// which the caller then pages (A-3477).
type PageRequest struct {
	Query  paging.Query
	Key    string
	Result paging.Result
	Done   bool
}

type pageKey struct{}

// WithPageRequest puts the ask on a context.
func WithPageRequest(ctx context.Context, q paging.Query, key string) (context.Context, *PageRequest) {
	r := &PageRequest{Query: q, Key: key}
	return context.WithValue(ctx, pageKey{}, r), r
}

// PageRequestFrom is the ask a view was given, if any.
func PageRequestFrom(ctx context.Context) *PageRequest {
	if ctx == nil {
		return nil // a caller with no context, as the CLI's print has none
	}
	r, _ := ctx.Value(pageKey{}).(*PageRequest)
	return r
}

// WithoutPageRequest is a context with no page asked for: what a view reads of another view for itself, such as the
// History reading the connection log and the log, is not the page its caller asked for.
func WithoutPageRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, pageKey{}, (*PageRequest)(nil))
}
