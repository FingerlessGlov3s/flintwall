package api

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"flintwall.org/flintwall/internal/commit"
)

// Bearer is the API handler for a network listener, which area 4 of the build mounts: who a request is
// comes from an API token in the Authorization header, and nothing else (A-1492). It is the same
// handler as the local socket's with a different way to tell who is asking.
//
// A token in a query string or a cookie is refused and counted as a refused use, as URLs end up in logs
// (RFC 6750 allows the header form for exactly that reason). The client's own session and via headers
// are dropped: a token's requests are the token's.
func Bearer(e *commit.Engine, log *slog.Logger) (http.Handler, error) {
	s, err := New(e, bearerIdentify(e), log)
	if err != nil {
		return nil, err
	}
	h := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(HeaderSession)
		r.Header.Del(HeaderVia)
		h.ServeHTTP(w, r)
	}), nil
}

// peerAddr is the address the connection came from, an IPv4-mapped one as its IPv4 address, a zone kept.
func peerAddr(r *http.Request) (netip.Addr, error) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		a, err2 := netip.ParseAddr(r.RemoteAddr)
		if err2 != nil {
			return netip.Addr{}, err
		}
		return a.Unmap(), nil
	}
	return ap.Addr().Unmap(), nil
}

func bearerIdentify(e *commit.Engine) func(*http.Request) (commit.Actor, error) {
	return func(r *http.Request) (commit.Actor, error) {
		src, err := peerAddr(r)
		if err != nil {
			return commit.Actor{}, errors.New("no source address")
		}
		q := r.URL.Query()
		if q.Has("access_token") || q.Has("token") || q.Has("api_key") {
			return commit.Actor{}, e.TokenMisuse(src.String(), "a token in the query string")
		}
		if _, err := r.Cookie("token"); err == nil {
			return commit.Actor{}, e.TokenMisuse(src.String(), "a token in a cookie")
		}
		h := r.Header.Get("Authorization")
		scheme, tok, ok := strings.Cut(h, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return commit.Actor{}, e.TokenMisuse(src.String(), "no bearer token")
		}
		local := ""
		if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			local = la.String()
		}
		a, err := e.TokenActor(strings.TrimSpace(tok), src.String(), local)
		if err != nil {
			return commit.Actor{}, err
		}
		return a, nil
	}
}
