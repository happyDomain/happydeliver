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

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

// ReturnOKDomain.Status values, matching the schema enum. Kept as a plain string
// in the generated model (x-go-type) to avoid colliding with other "pass"/"fail"
// enums in the global enum namespace.
const (
	returnOKStatusPass = "pass"
	returnOKStatusWarn = "warn"
	returnOKStatusFail = "fail"
)

// domainCanReceive reports whether a domain can accept mail, looking up records
// in the same order as Fastmail's ReturnOK milter: MX first, then A/AAAA. An
// RFC 7505 null MX says the domain accepts none, whatever its A/AAAA records:
// nullMX is then true, and neither of the others.
func (d *DNSAnalyzer) domainCanReceive(domain string) (hasMX, hasAddress, nullMX bool) {
	ctx, cancel := context.WithTimeout(context.Background(), d.Timeout)
	defer cancel()

	if mxRecords, err := d.resolver.LookupMX(ctx, domain); err == nil && len(mxRecords) > 0 {
		// A null MX also rules out the fallback on the address (RFC 7505
		// section 3)
		if IsNullMX(mxRecords) {
			return false, false, true
		}
		return true, false, false
	}

	if addrs, err := d.resolver.LookupHost(ctx, domain); err == nil && len(addrs) > 0 {
		return false, true, false
	}

	return false, false, false
}

// checkReturnOKDomain verifies that a domain can receive replies/bounces.
// It checks the domain itself, then falls back to its organizational domain
// (when different) the same way the ReturnOK milter retries the org domain.
func (d *DNSAnalyzer) checkReturnOKDomain(domain, orgDomain string) *model.ReturnOKDomain {
	if domain == "" {
		return nil
	}

	result := &model.ReturnOKDomain{Domain: domain}

	hasMX, hasAddress, nullMX := d.domainCanReceive(domain)

	// Fall back to the organizational domain when the domain itself has
	// nothing; a null MX is no absence but a refusal, and has the last word.
	if !hasMX && !hasAddress && !nullMX && orgDomain != "" && orgDomain != domain {
		if orgMX, orgAddr, _ := d.domainCanReceive(orgDomain); orgMX || orgAddr {
			hasMX, hasAddress = orgMX, orgAddr
			result.OrgDomain = utils.PtrTo(orgDomain)
		}
	}

	if !hasMX && !hasAddress && !nullMX && d.budget.exhausted() {
		// Not looked up, rather than found to have nothing
		return nil
	}

	result.HasMx = utils.PtrTo(hasMX)
	result.HasAddress = utils.PtrTo(hasAddress)

	switch {
	case hasMX:
		result.Status = returnOKStatusPass
	case hasAddress:
		result.Status = returnOKStatusWarn
	default:
		result.Status = returnOKStatusFail
	}

	return result
}

// returnOKPenalty is what a sender domain that can receive neither replies
// nor bounces (status=fail) costs the section, since those messages would be
// silently lost.
const returnOKPenalty = 10

// calculateReturnOKPenalty returns a non-positive value: what the sender
// domains that cannot receive mail cost.
func calculateReturnOKPenalty(results *model.DNSResults) (penalty int) {
	if results.ReturnOk == nil {
		return 0
	}
	for _, dom := range []*model.ReturnOKDomain{results.ReturnOk.From, results.ReturnOk.ReturnPath} {
		if dom != nil && dom.Status == returnOKStatusFail {
			penalty -= returnOKPenalty
		}
	}
	return
}

// chargeUnreachable adds what calculateReturnOKPenalty charges for the domains
// of reach that cannot receive mail to the issue the MX check raised about
// it, which tells the same story.
func chargeUnreachable(issues *[]model.Issue, reach ...*model.ReturnOKDomain) {
	points := 0
	for _, dom := range reach {
		if dom != nil && dom.Status == returnOKStatusFail {
			points += returnOKPenalty
		}
	}
	for i := range *issues {
		if (*issues)[i].Type == model.IssueTypeDomainUnreachable || (*issues)[i].Type == model.IssueTypeMxNull {
			penalty := *(*issues)[i].Penalty + points
			(*issues)[i].Penalty = &penalty
			return
		}
	}
}
