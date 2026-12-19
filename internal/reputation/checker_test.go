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

package reputation

import (
	"context"
	"slices"
	"testing"

	blacklist "git.happydns.org/checker-blacklist/checker"
	sdk "git.happydns.org/checker-sdk-go/checker"
	sdkresolver "git.happydns.org/checker-sdk-go/checker/resolver"
	"git.happydns.org/netguard"

	"git.happydns.org/happyDeliver/internal/checkerhost"
	"git.happydns.org/happyDeliver/internal/config"
)

// hostCapturingProvider records the context of the collection it receives.
type hostCapturingProvider struct {
	guard     *netguard.Guard
	resolvers []string
}

func (p *hostCapturingProvider) Key() sdk.ObservationKey { return "blacklist" }

func (p *hostCapturingProvider) Collect(ctx context.Context, _ sdk.CheckerOptions) (any, error) {
	p.guard, p.resolvers = sdk.GuardFromContext(ctx), sdkresolver.FromContext(ctx).Servers()
	return &blacklist.BlacklistData{}, nil
}

// TestCollectRunsUnderHost checks that the provider receives the guard and
// the resolvers of the host, as happyDomain hands them its own.
func TestCollectRunsUnderHost(t *testing.T) {
	guard, err := netguard.New("test", "-test", []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("netguard.New() => %v", err)
	}
	provider := &hostCapturingProvider{}
	c := NewChecker(provider, config.BlacklistConfig{}).
		WithHost(checkerhost.Host{Guard: guard, Resolvers: []string{"192.0.2.53:53"}})
	if _, err := c.Collect(context.Background(), "example.com"); err != nil {
		t.Fatalf("Collect() => %v", err)
	}
	if provider.guard != guard {
		t.Errorf("provider ran under guard %p, want the host's %p", provider.guard, guard)
	}
	if !slices.Equal(provider.resolvers, []string{"192.0.2.53:53"}) {
		t.Errorf("provider asked resolvers %q, want the host's 192.0.2.53:53", provider.resolvers)
	}
}
