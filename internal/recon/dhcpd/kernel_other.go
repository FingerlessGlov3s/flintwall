//go:build !linux

package dhcpd

import (
	"context"
	"log/slog"

	"flintwall.org/flintwall/internal/compile/kea"
)

func readAddrs() map[string][]kea.Addr { return nil }

type pdRoutes struct{}

func newPDRoutes(*slog.Logger) *pdRoutes                                       { return &pdRoutes{} }
func (p *pdRoutes) follow([]Lease)                                             {}
func (p *pdRoutes) sweepOnce(map[string]bool, []Lease)                           {}
func (p *pdRoutes) stateOf(string) string                                      { return "" }
func (p *pdRoutes) note(map[string]string)                                     {}
func newSnooper(*slog.Logger) *snooper                                         { return &snooper{} }
func (n *snooper) run(context.Context, *Subsystem)                             {}
func (n *snooper) probe(context.Context, string, *Subsystem) ([]string, error) { return nil, nil }

type snooper struct{ snoopCommon }
