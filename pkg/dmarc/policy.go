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

package dmarc

import "errors"

// Existence is what is known of the existence of an Author Domain, which
// decides whether a subdomain falls under sp or np (RFC 9989 section 4.10.1).
type Existence int

// What can be known of the existence of a domain.
const (
	// ExistenceUnknown: nothing says whether the domain exists.
	ExistenceUnknown Existence = iota
	// DomainExists: the domain answered with records of its own.
	DomainExists
	// DomainDoesNotExist: the domain answered NXDOMAIN (section 3.2.13,
	// RFC 8020).
	DomainDoesNotExist
)

// Assessment is the Domain Owner Assessment Policy that applies to mail from
// an Author Domain failing DMARC (RFC 9989 sections 4.7 and 4.10.1).
type Assessment struct {
	// Applies is false when receivers apply no DMARC processing: no record,
	// or one without a valid policy nor a valid rua URI to save it.
	Applies bool
	// Policy is the policy as published, before t=y lowers it.
	Policy Policy
	// Tag is the tag Policy comes from: p, sp or np. It is p as well for a
	// record treated as p=none, which Fallback tells.
	Tag string
	// Fallback reports whether the record has no valid policy, or an
	// invalid sp or np, and is treated as a p=none one for holding a valid
	// rua URI.
	Fallback bool
	TestMode bool
	// Effective is the policy receivers are asked to apply: one level below
	// Policy under t=y, none staying none (section 4.7).
	Effective Policy

	// Determined is false when the existence of the Author Domain is not
	// known and sp and np disagree: Policy and Tag are then those of an
	// existing domain, and IfNonexistent the alternative.
	Determined    bool
	IfNonexistent *Assessment
}

// Assess returns the policy that applies to mail from the Author Domain. A
// record found at the Author Domain applies its p tag, whatever sp says: sp
// and np only govern the subdomains of the domain publishing them.
func (d Discovery) Assess(existence Existence) Assessment {
	r := d.Record
	if r == nil {
		return Assessment{Determined: errors.Is(d.Err, ErrNoRecord)}
	}

	if !r.HasValidPolicy() {
		if !r.HasValidAggregateReportURI() {
			return Assessment{Determined: true}
		}
		return assessment(r, PolicyNone, "p", true)
	}

	if d.PolicyDomain == d.AuthorDomain {
		return assessment(r, *r.Policy, "p", false)
	}

	existing := subdomainAssessment(r, false)
	nonexistent := subdomainAssessment(r, true)
	switch {
	case existence == DomainExists:
		return existing
	case existence == DomainDoesNotExist:
		return nonexistent
	case existing.Policy == nonexistent.Policy:
		return existing
	}
	existing.Determined = false
	existing.IfNonexistent = &nonexistent
	return existing
}

// subdomainAssessment returns the policy of a subdomain of the domain
// publishing r: sp for an existing one, np for one that does not exist,
// falling back on sp, then on p (section 4.7).
func subdomainAssessment(r *Record, nonexistent bool) Assessment {
	if nonexistent && r.NonexistentSubdomainPolicy != nil {
		return assessment(r, *r.NonexistentSubdomainPolicy, "np", false)
	}
	if r.SubdomainPolicy != nil {
		return assessment(r, *r.SubdomainPolicy, "sp", false)
	}
	return assessment(r, *r.Policy, "p", false)
}

func assessment(r *Record, policy Policy, tag string, fallback bool) Assessment {
	return Assessment{
		Applies:    true,
		Policy:     policy,
		Tag:        tag,
		Fallback:   fallback,
		TestMode:   r.TestMode,
		Effective:  policy.lowered(r.TestMode),
		Determined: true,
	}
}

// lowered returns the policy t=y asks receivers to apply instead: quarantine
// for reject, none for quarantine; t=y has no effect on none (section 4.7).
func (p Policy) lowered(testMode bool) Policy {
	if !testMode {
		return p
	}
	switch p {
	case PolicyReject:
		return PolicyQuarantine
	case PolicyQuarantine:
		return PolicyNone
	}
	return p
}
