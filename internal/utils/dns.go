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

package utils

import (
	"context"
	"errors"
	"net"
	"time"
)

// IsDNSNotFound tells whether a lookup failed because the name or the record
// does not exist (NXDOMAIN, or NODATA, which Go reports as not found too),
// rather than for want of an answer: a timeout, SERVFAIL or REFUSED says
// nothing of what the domain publishes.
func IsDNSNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// HostResolver resolves a hostname to its addresses.
type HostResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// ResolveHost looks up the addresses of host under a deadline of its own.
// A host found to have none gives no address and no error; an error means
// the resolver gave no answer, and nothing is known of the host.
func ResolveHost(ctx context.Context, r HostResolver, host string, timeout time.Duration) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addrs, err := r.LookupHost(ctx, host)
	if err != nil && !IsDNSNotFound(err) {
		return nil, err
	}
	return addrs, nil
}
