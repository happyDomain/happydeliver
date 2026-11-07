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

import (
	"context"
	"errors"

	"git.happydns.org/happyDeliver/pkg/domainname"
)

// Verdict is the outcome of DMARC validation for a message.
type Verdict string

// The verdicts, named as in Authentication-Results (RFC 8601).
const (
	// VerdictPass: an Authenticated Identifier aligns with the Author
	// Domain (RFC 9989 section 5.3.5).
	VerdictPass Verdict = "pass"
	// VerdictFail: none does.
	VerdictFail Verdict = "fail"
	// VerdictNone: DMARC does not apply, for want of a single Author Domain
	// (section 5.3.1) or of an applicable record (section 5.3.2).
	VerdictNone Verdict = "none"
	// VerdictTempError: a DNS query did not complete, so the message can
	// neither pass nor fail (section 5.3.6).
	VerdictTempError Verdict = "temperror"
)

// ErrAuthorDomains means a message has no Author Domain, or more than one, so
// DMARC validation is not possible (RFC 9989 section 5.3.1).
var ErrAuthorDomains = errors.New("DMARC needs exactly one author domain")

// SPFResult is the outcome of SPF for a message, as section 5.3.3 has it
// preserved: whether it passed, and the domain it checked.
type SPFResult struct {
	Domain string
	Pass   bool
}

// DKIMResult is the outcome of one DKIM signature: whether it verified, and
// its d and s tags.
type DKIMResult struct {
	Domain   string
	Selector string
	Pass     bool
}

// Message is what DMARC validation reads of a message.
type Message struct {
	// AuthorDomains are the domains of the RFC5322.From header field.
	AuthorDomains []string
	// SPF is the SPF result, nil when SPF was not checked.
	SPF *SPFResult
	// DKIM are the results of the DKIM signatures checked.
	DKIM []DKIMResult
	// Existence is what is known of the existence of the Author Domain.
	Existence Existence
}

// Evaluation is the DMARC validation of a message.
type Evaluation struct {
	Verdict Verdict
	// AuthorDomain is the single Author Domain, in A-labels.
	AuthorDomain string
	Discovery    Discovery
	// Assessment is the policy applying to it should the message fail.
	Assessment Assessment
	// SPFAligned reports whether a passing SPF result aligns.
	SPFAligned bool
	// DKIMAligned are the passing DKIM results that align.
	DKIMAligned []DKIMResult
	// Err is why DMARC does not apply, or why it is undecided.
	Err error
}

// Evaluate makes the DMARC validation of RFC 9989 sections 5.3.1 to 5.3.6:
// the single Author Domain, its policy discovery, then the alignment of each
// passing Authenticated Identifier, any of which makes the message pass. It
// reads results already obtained, and verifies nothing itself.
func (w *Walker) Evaluate(ctx context.Context, msg Message) Evaluation {
	var e Evaluation

	// 5.3.1: the domains of the From header field, of which one is needed
	domains := map[string]bool{}
	for _, domain := range msg.AuthorDomains {
		if domain = domainname.ASCII(domain); domain != "" {
			domains[domain] = true
		}
	}
	if len(domains) != 1 {
		e.Verdict, e.Err = VerdictNone, ErrAuthorDomains
		return e
	}
	for domain := range domains {
		e.AuthorDomain = domain
	}

	// 5.3.2: no applicable record, no DMARC
	e.Discovery = w.Discover(ctx, e.AuthorDomain)
	e.Assessment = e.Discovery.Assess(msg.Existence)
	switch {
	case errors.Is(e.Discovery.Err, ErrNoRecord):
		e.Verdict, e.Err = VerdictNone, e.Discovery.Err
		return e
	case e.Discovery.Err != nil:
		e.Verdict, e.Err = VerdictTempError, e.Discovery.Err
		return e
	case !e.Assessment.Applies:
		e.Verdict, e.Err = VerdictNone, ErrNoRecord
		return e
	}

	// 5.3.4 and 5.3.5: any aligned passing identifier makes it pass
	record := e.Discovery.Record
	var undecided error
	if msg.SPF != nil && msg.SPF.Pass {
		aligned, err := w.Aligned(ctx, e.AuthorDomain, msg.SPF.Domain, record.SPFAlignment)
		e.SPFAligned = aligned
		undecided = errors.Join(undecided, err)
	}
	for _, dkim := range msg.DKIM {
		if !dkim.Pass {
			continue
		}
		aligned, err := w.Aligned(ctx, e.AuthorDomain, dkim.Domain, record.DKIMAlignment)
		if aligned {
			e.DKIMAligned = append(e.DKIMAligned, dkim)
		}
		undecided = errors.Join(undecided, err)
	}

	switch {
	case e.SPFAligned || len(e.DKIMAligned) > 0:
		e.Verdict = VerdictPass
	case undecided != nil:
		// 5.3.6: an identifier whose alignment is unknown may have passed
		e.Verdict, e.Err = VerdictTempError, undecided
	default:
		e.Verdict = VerdictFail
	}
	return e
}
