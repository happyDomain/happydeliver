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
)

// Source is where the DMARC Policy Record applied to a message was found
// (RFC 9989 section 4.10.1), from the highest preference to the lowest.
type Source string

// The sources of a DMARC Policy Record.
const (
	SourceAuthor         Source = "author"
	SourceOrganizational Source = "organizational"
	SourcePSD            Source = "psd"
)

// ErrNoRecord means no DMARC Policy Record applies to the Author Domain:
// Mail Receivers must not apply DMARC to its mail (RFC 9989 section 4.10.1).
var ErrNoRecord = errors.New("no DMARC policy record applies to the domain")

// Discovery is the policy discovery for an Author Domain (RFC 9989 section
// 4.10.1).
type Discovery struct {
	// AuthorDomain is the domain discovery was made for, in A-labels.
	AuthorDomain string
	Walk         Walk
	// OrganizationalDomain is the Organizational Domain of the Author
	// Domain (section 4.10.2).
	OrganizationalDomain string

	// Source, PolicyDomain and Record are the record to be applied, where
	// it was found and at which name, when one was.
	Source       Source
	PolicyDomain string
	Record       *Record

	// Err is ErrNoRecord when no record applies, or the error of a query
	// that left discovery undecided (section 5.3.6).
	Err error
}

// Discover makes the policy discovery of RFC 9989 section 4.10.1 for an
// Author Domain. The record to apply is the one at the Author Domain, else
// the one at its Organizational Domain, else the one of its Public Suffix
// Domain, the name holding psd=y above the Organizational Domain.
//
// The walk goes on past a record at the Author Domain all the same: the
// Organizational Domain it finds is what alignment is judged by.
func (w *Walker) Discover(ctx context.Context, authorDomain string) Discovery {
	d := Discovery{}
	d.OrganizationalDomain, d.Walk = w.OrganizationalDomain(ctx, authorDomain)
	d.AuthorDomain = d.Walk.Start

	if len(d.Walk.Lookups) > 0 && d.Walk.Lookups[0].Outcome == OutcomeRecord {
		d.use(SourceAuthor, d.Walk.Lookups[0])
		return d
	}

	// Anything else depends on names the walk may not have reached
	if err := d.Walk.Err(); err != nil {
		d.Err = err
		return d
	}

	for _, found := range d.Walk.Records() {
		if found.Domain == d.OrganizationalDomain {
			d.use(SourceOrganizational, found)
			return d
		}
	}
	for _, found := range d.Walk.Records() {
		if found.Record.PSD == PSDYes {
			d.use(SourcePSD, found)
			return d
		}
	}

	d.Err = ErrNoRecord
	return d
}

func (d *Discovery) use(source Source, found Lookup) {
	d.Source, d.PolicyDomain, d.Record = source, found.Domain, found.Record
}
