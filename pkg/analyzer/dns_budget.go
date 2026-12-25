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

package analyzer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

// What one analysis may ask of the DNS, all checks together. The records of a
// domain name other hosts to look up, as many as it likes and each leading to
// more: bounding the resolver rather than each check covers them all, those to
// come included.
const (
	// maxDNSLookups is how many lookups one analysis makes, several times
	// what an ordinary domain takes.
	maxDNSLookups = 100
	// maxDNSDuration is how long after its start an analysis still makes
	// lookups: made one after the other, those that time out would otherwise
	// hold it for hours.
	maxDNSDuration = 60 * time.Second
)

// errDNSBudget is the error of the lookups refused once the budget is spent.
// It tells nothing of the name asked, not even that it does not exist.
var errDNSBudget = errors.New("this analysis already made all the DNS lookups it is allowed")

// dnsBudget is what remains to one analysis of its DNS lookups.
type dnsBudget struct {
	ctx     context.Context
	spent   atomic.Int64
	refused atomic.Bool
}

// newDNSBudget starts the budget of an analysis, which ends with ctx at the
// latest. The caller must call cancel once the analysis is over.
func newDNSBudget(ctx context.Context) (budget *dnsBudget, cancel context.CancelFunc) {
	ctx, cancel = context.WithTimeout(ctx, maxDNSDuration)
	return &dnsBudget{ctx: ctx}, cancel
}

// exhausted tells whether a lookup was refused, or cut short. A nil budget
// never is.
func (b *dnsBudget) exhausted() bool {
	return b != nil && b.refused.Load()
}

// report has results tell, once, that the analysis is incomplete.
func (b *dnsBudget) report(results *model.DNSResults) {
	if b.exhausted() {
		addLookupFailure(results, fmt.Sprintf("The records of this domain call for more DNS lookups than one analysis makes (%d, within %d seconds): this report is incomplete.", maxDNSLookups, int(maxDNSDuration.Seconds())))
	}
}

// lookupFailure tells that what could not be looked up, for addLookupFailure.
// It is empty for a lookup the budget refused: report tells it once for all.
func lookupFailure(what string, err error) string {
	if errors.Is(err, errDNSBudget) {
		return ""
	}
	return fmt.Sprintf("Failed to lookup %s: %s", what, formatDNSError(err))
}

// budgeted makes one lookup on the budget b, which also ends it when its time
// runs out.
func budgeted[T any](ctx context.Context, b *dnsBudget, lookup func(context.Context) (T, error)) (T, error) {
	var zero T
	if b.ctx.Err() != nil || b.spent.Add(1) > maxDNSLookups {
		b.refused.Store(true)
		return zero, errDNSBudget
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(b.ctx, cancel)()

	answer, err := lookup(ctx)
	if err != nil && b.ctx.Err() != nil && !utils.IsDNSNotFound(err) {
		b.refused.Store(true)
		return zero, errDNSBudget
	}
	return answer, err
}

// budgetResolver is a DNSResolver whose lookups are made on a budget.
type budgetResolver struct {
	resolver DNSResolver
	budget   *dnsBudget
}

func (r *budgetResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return budgeted(ctx, r.budget, func(ctx context.Context) ([]*net.MX, error) { return r.resolver.LookupMX(ctx, name) })
}

func (r *budgetResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return budgeted(ctx, r.budget, func(ctx context.Context) ([]string, error) { return r.resolver.LookupTXT(ctx, name) })
}

func (r *budgetResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return budgeted(ctx, r.budget, func(ctx context.Context) ([]string, error) { return r.resolver.LookupAddr(ctx, addr) })
}

func (r *budgetResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return budgeted(ctx, r.budget, func(ctx context.Context) ([]string, error) { return r.resolver.LookupHost(ctx, host) })
}

// LookupCNAME implements cnameResolver, failing when the resolver underneath
// does not.
func (r *budgetResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	cr, ok := r.resolver.(cnameResolver)
	if !ok {
		return "", errors.ErrUnsupported
	}
	return budgeted(ctx, r.budget, func(ctx context.Context) (string, error) { return cr.LookupCNAME(ctx, host) })
}

// budgetSecureResolver is a SecureResolver whose queries are made on a budget.
type budgetSecureResolver struct {
	SecureResolver
	budget *dnsBudget
}

func (r *budgetSecureResolver) Query(ctx context.Context, name string, qtype uint16, cd bool) (*dns.Msg, error) {
	return budgeted(ctx, r.budget, func(ctx context.Context) (*dns.Msg, error) { return r.SecureResolver.Query(ctx, name, qtype, cd) })
}

// within returns a copy of d for one analysis, making its lookups on budget:
// d itself serves several analyses at once.
func (d *DNSAnalyzer) within(budget *dnsBudget) *DNSAnalyzer {
	bounded := *d
	bounded.resolver = &budgetResolver{resolver: d.resolver, budget: budget}
	bounded.budget = budget
	return &bounded
}

// within returns a copy of m for one analysis, making its lookups on budget.
func (m *MailPolicyChecker) within(budget *dnsBudget) *MailPolicyChecker {
	bounded := *m
	bounded.resolver = &budgetResolver{resolver: m.resolver, budget: budget}
	if m.secure != nil {
		bounded.secure = &budgetSecureResolver{SecureResolver: m.secure, budget: budget}
	}
	return &bounded
}
