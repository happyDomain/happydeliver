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
)

// OrganizationalDomain returns the Organizational Domain of domain, as the
// DNS Tree Walk from it determines it (RFC 9989 section 4.10.2), and the walk.
// Among the names that hold a valid record, from the longest to the shortest:
//
//  1. one whose record holds psd=n is the Organizational Domain;
//  2. one whose record holds psd=y, other than the starting domain, makes the
//     domain one label below it the Organizational Domain;
//  3. otherwise, the one with the fewest labels is.
//
// Without any, the starting domain is its own Organizational Domain. The walk
// stops on a record holding a psd tag, so only the last record it found can
// hold one. When the walk could not complete, as walk.Err tells, the domain
// returned is only what the names queried so far make of it.
func (w *Walker) OrganizationalDomain(ctx context.Context, domain string) (string, Walk) {
	walk := w.Walk(ctx, domain)
	return organizationalDomain(walk), walk
}

func organizationalDomain(walk Walk) string {
	records := walk.Records()
	if len(records) == 0 {
		return walk.Start
	}

	for _, found := range records {
		switch {
		case found.Record.PSD == PSDNo:
			return found.Domain
		case found.Record.PSD == PSDYes && found.Domain != walk.Start:
			return labelBelow(walk.Start, found.Domain)
		}
	}
	return records[len(records)-1].Domain
}

// labelBelow returns the domain one label below ancestor on the way to
// domain: for "a.mail.example.com" and "example.com", "mail.example.com".
func labelBelow(domain, ancestor string) string {
	labels := strings.Split(domain, ".")
	keep := strings.Count(ancestor, ".") + 2
	if keep > len(labels) {
		return domain
	}
	return strings.Join(labels[len(labels)-keep:], ".")
}
