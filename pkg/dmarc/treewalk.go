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
	"strings"
	"sync"

	"git.happydns.org/happyDeliver/pkg/domainname"
)

// maxTreeWalkQueries is the most queries one DNS Tree Walk makes, which the
// shortcut of step 4 keeps it to whatever the number of labels (RFC 9989
// section 4.10).
const maxTreeWalkQueries = 8

// Outcome is what a query for a DMARC Policy Record at one name gave.
type Outcome string

// The outcomes of a query (RFC 9989 section 4.10, steps 1, 2, 5 and 6).
const (
	// OutcomeNone: no TXT record starts with the version of DMARC.
	OutcomeNone Outcome = "none"
	// OutcomeRecord: a single one does, and is a valid record.
	OutcomeRecord Outcome = "record"
	// OutcomeInvalid: a single one does, but its tag list is invalid, so
	// it is no valid DMARC Policy Record.
	OutcomeInvalid Outcome = "invalid"
	// OutcomeDiscarded: several do, and are all discarded.
	OutcomeDiscarded Outcome = "discarded"
	// OutcomeError: the query got no answer, which leaves DMARC undecided.
	OutcomeError Outcome = "error"
)

// Lookup is the query for a DMARC Policy Record at one name.
type Lookup struct {
	// Domain is the domain queried, in A-labels, "_dmarc" left out.
	Domain  string
	Outcome Outcome
	// Record is only set for OutcomeRecord.
	Record *Record
	// Candidates are the TXT records starting with the version of DMARC,
	// for OutcomeInvalid and OutcomeDiscarded.
	Candidates []string
	// Err is why the record is invalid, or why the query failed.
	Err error
}

// Walk is a DNS Tree Walk: the queries made, in order, from the starting
// domain up (RFC 9989 section 4.10).
type Walk struct {
	// Start is the domain the walk started from, in A-labels.
	Start string
	// Lookups are the queries made, at most eight.
	Lookups []Lookup
}

// Records returns the lookups that found a valid record, from the longest
// name to the shortest.
func (w Walk) Records() []Lookup {
	var found []Lookup
	for _, l := range w.Lookups {
		if l.Outcome == OutcomeRecord {
			found = append(found, l)
		}
	}
	return found
}

// Err returns the error of the query the walk could not complete, which ends
// it before its time: what it found says nothing of the names left.
func (w Walk) Err() error {
	for _, l := range w.Lookups {
		if l.Outcome == OutcomeError {
			return l.Err
		}
	}
	return nil
}

// Walker makes DNS Tree Walks, and remembers what each name gave, a failed
// query included: a message calls for several walks (RFC 9989 section
// 4.10.2), which share most of their names. A Walker is meant for one
// message, or one analysis, so that a record changed or a server recovered
// meanwhile is seen at the next one.
type Walker struct {
	resolver Resolver

	mu      sync.Mutex
	lookups map[string]Lookup
}

// NewWalker returns a Walker querying resolver.
func NewWalker(resolver Resolver) *Walker {
	return &Walker{resolver: resolver, lookups: make(map[string]Lookup)}
}

// Walk makes the DNS Tree Walk of RFC 9989 section 4.10 from domain, taken in
// A-labels (section 5.3.1). A query that fails ends the walk, as Walk.Err
// tells: the names above it are left unknown.
func (w *Walker) Walk(ctx context.Context, domain string) Walk {
	walk := Walk{Start: domainname.ASCII(domain)}
	if walk.Start == "" {
		return walk
	}

	labels := strings.Split(walk.Start, ".")
	for target := labels; len(target) > 0; {
		lookup := w.lookup(ctx, strings.Join(target, "."))
		walk.Lookups = append(walk.Lookups, lookup)

		if lookup.Outcome == OutcomeError {
			break
		}
		if lookup.Outcome == OutcomeRecord && lookup.Record.PSD != PSDUnknown {
			break
		}

		// Step 4: a long starting point jumps straight to 7 labels
		if len(walk.Lookups) == 1 && len(target) >= maxTreeWalkQueries {
			target = target[len(target)-(maxTreeWalkQueries-1):]
		} else {
			target = target[1:]
		}
	}
	return walk
}

// lookup queries the DMARC Policy Record at domain, once per Walker.
func (w *Walker) lookup(ctx context.Context, domain string) Lookup {
	w.mu.Lock()
	cached, found := w.lookups[domain]
	w.mu.Unlock()
	if found {
		return cached
	}

	lookup := Lookup{Domain: domain}
	txts, err := w.resolver.LookupTXT(ctx, "_dmarc."+domain)
	if err != nil {
		lookup.Outcome, lookup.Err = OutcomeError, err
		// A failure is remembered as an answer is: asking again within the
		// same message would only wait on the same timeout once per walk,
		// and a receiver would not ask again either. One the caller caused,
		// by ending its context, says nothing of the name.
		if ctx.Err() == nil {
			w.remember(lookup)
		}
		return lookup
	}

	for _, txt := range txts {
		if matchDMARCVersion(splitDMARCRecord(txt)[0]) {
			lookup.Candidates = append(lookup.Candidates, txt)
		}
	}
	switch len(lookup.Candidates) {
	case 0:
		lookup.Outcome = OutcomeNone
	case 1:
		lookup.Record, lookup.Err = Parse(lookup.Candidates[0])
		lookup.Outcome = OutcomeRecord
		if lookup.Err != nil {
			lookup.Outcome = OutcomeInvalid
		} else {
			lookup.Candidates = nil
		}
	default:
		lookup.Outcome = OutcomeDiscarded
	}

	w.remember(lookup)
	return lookup
}

func (w *Walker) remember(lookup Lookup) {
	w.mu.Lock()
	w.lookups[lookup.Domain] = lookup
	w.mu.Unlock()
}
