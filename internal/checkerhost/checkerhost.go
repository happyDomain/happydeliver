// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025-2026 happyDomain
// Authors: Pierre-Olivier Mercier, et al.
//
// This program is offered under a commercial and under the AGPL license.
// For commercial licensing, contact us at <contact@happydomain.org>.
//
// For AGPL licensing:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

// Package checkerhost sets up the context happyDeliver runs the checkers of
// happyDomain in, as happyDomain does for its own: the outbound policy they
// connect under, and the recursive resolvers they ask.
package checkerhost

import (
	"context"

	sdk "git.happydns.org/checker-sdk-go/checker"
	sdkresolver "git.happydns.org/checker-sdk-go/checker/resolver"
	"git.happydns.org/netguard"

	"git.happydns.org/happyDeliver/internal/config"
)

// Host is what a checker receives from happyDeliver. Its zero value applies
// the defaults: public addresses only, and the resolvers of /etc/resolv.conf.
type Host struct {
	// Guard is the outbound policy. Nil is the default one: public
	// addresses only, which is what a sender on the Internet can reach.
	Guard *netguard.Guard
	// Resolvers are the recursive resolvers the checkers ask. The
	// administrator chose them, so a checker reaches them without the
	// guard. Empty leaves each checker to /etc/resolv.conf.
	Resolvers []string
}

// FromConfig is the host the configuration describes: the guard of
// -outbound-allowed-target, and the resolver of -dns-resolver, when it is set.
func FromConfig(cfg *config.Config) Host {
	// Validate has already parsed it: an error cannot happen here.
	servers, _ := sdkresolver.Parse(cfg.Analysis.DNSResolver)
	return Host{Guard: cfg.OutboundGuard, Resolvers: servers}
}

// Context returns ctx carrying the guard and the resolvers of h, for a call
// to a checker.
func (h Host) Context(ctx context.Context) context.Context {
	ctx = sdk.WithGuard(ctx, h.Guard)
	return sdkresolver.WithContext(ctx, h.Resolvers)
}
