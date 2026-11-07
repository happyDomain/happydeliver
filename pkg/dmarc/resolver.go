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
	"net"
)

// Resolver answers the TXT queries DMARC makes. A name that does not exist,
// or holds no TXT record, is no error: LookupTXT then returns no record. Any
// error it does return is one the answer could not be had for, which leaves
// DMARC undecided (RFC 9989 section 5.3.6).
type Resolver interface {
	// LookupTXT returns the TXT records at name, the strings of each joined.
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// NetResolver is a Resolver over a net.Resolver, the default one when nil.
type NetResolver struct {
	Resolver *net.Resolver
}

// LookupTXT implements Resolver, turning the absence of a record into none.
func (r NetResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	resolver := r.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	records, err := resolver.LookupTXT(ctx, name)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, nil
	}
	return records, err
}
