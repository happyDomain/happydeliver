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

package checkerhost_test

import (
	"context"
	"slices"
	"testing"

	sdk "git.happydns.org/checker-sdk-go/checker"
	sdkresolver "git.happydns.org/checker-sdk-go/checker/resolver"
	"git.happydns.org/netguard"

	"git.happydns.org/happyDeliver/internal/checkerhost"
	"git.happydns.org/happyDeliver/internal/config"
)

func TestContextCarriesGuardAndResolvers(t *testing.T) {
	guard, err := netguard.New("test", "-test", []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("netguard.New() => %v", err)
	}
	ctx := checkerhost.Host{Guard: guard, Resolvers: []string{"192.0.2.53:53"}}.Context(context.Background())

	if got := sdk.GuardFromContext(ctx); got != guard {
		t.Errorf("GuardFromContext = %p, want the host's %p", got, guard)
	}
	// The administrator chose -dns-resolver: checkers reach it unguarded.
	r := sdkresolver.FromContext(ctx)
	if got := r.Servers(); !slices.Equal(got, []string{"192.0.2.53:53"}) || !r.Trusted() {
		t.Errorf("FromContext = %q (trusted %v), want 192.0.2.53:53, trusted", got, r.Trusted())
	}
}

func TestFromConfig(t *testing.T) {
	cfg := &config.Config{}
	if h := checkerhost.FromConfig(cfg); h.Guard != nil || len(h.Resolvers) != 0 {
		t.Errorf("FromConfig(unset) = %+v, want the defaults", h)
	}

	guard, err := netguard.New("outbound", "-outbound-allowed-target", []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("netguard.New() => %v", err)
	}
	cfg.OutboundGuard = guard
	cfg.Analysis.DNSResolver = "192.0.2.53:53"
	h := checkerhost.FromConfig(cfg)
	if h.Guard != guard {
		t.Errorf("FromConfig.Guard = %p, want the one Validate built, %p", h.Guard, guard)
	}
	if !slices.Equal(h.Resolvers, []string{"192.0.2.53:53"}) {
		t.Errorf("FromConfig.Resolvers = %q, want 192.0.2.53:53", h.Resolvers)
	}
}
