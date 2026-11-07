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

	"git.happydns.org/happyDeliver/pkg/domainname"
)

// Aligned reports whether an Authenticated Identifier is aligned with an
// Author Domain (RFC 9989 sections 4.4 and 4.10.2): the same domain in strict
// mode, the same Organizational Domain in relaxed mode, each found by its own
// DNS Tree Walk. The two compare in A-labels.
//
// An error means a walk could not complete, which leaves alignment
// undecided (section 5.3.6).
func (w *Walker) Aligned(ctx context.Context, authorDomain, identifier string, mode Alignment) (bool, error) {
	author, id := domainname.ASCII(authorDomain), domainname.ASCII(identifier)
	if author == "" || id == "" {
		return false, nil
	}
	if author == id {
		return true, nil
	}
	if mode == AlignmentStrict {
		return false, nil
	}

	authorOrg, authorWalk := w.OrganizationalDomain(ctx, author)
	if err := authorWalk.Err(); err != nil {
		return false, err
	}
	idOrg, idWalk := w.OrganizationalDomain(ctx, id)
	if err := idWalk.Err(); err != nil {
		return false, err
	}
	return authorOrg == idOrg, nil
}
