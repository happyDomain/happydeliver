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
	"fmt"
	"strings"

	"git.happydns.org/happyDeliver/pkg/domainname"
)

// ExternalStatus is the outcome of the verification of a report destination.
type ExternalStatus string

// The outcomes of the verification (RFC 9990 section 4).
const (
	// ExternalNotNeeded: the destination is within the Organizational
	// Domain of the record, which needs no verification.
	ExternalNotNeeded ExternalStatus = "internal"
	// ExternalAuthorized: the destination publishes a record accepting
	// reports for the domain.
	ExternalAuthorized ExternalStatus = "authorized"
	// ExternalUnauthorized: it does not, or its record overrides the
	// destination with another host, and receivers send it no report.
	ExternalUnauthorized ExternalStatus = "unauthorized"
	// ExternalUndetermined: a query did not complete, or the name to query
	// would exceed the limits of DNS.
	ExternalUndetermined ExternalStatus = "undetermined"
)

// ExternalDestination is the verification of one reporting URI.
type ExternalDestination struct {
	// Tag is the tag the URI comes from: rua or ruf.
	Tag    string
	URI    ReportURI
	Status ExternalStatus
	// Name is the name queried, for a destination outside the
	// Organizational Domain.
	Name string
	// Override are the URIs the destination asks reports to go to instead,
	// from the rua or ruf tag of its record.
	Override []ReportURI
	// Err says why the destination is unauthorized or undetermined.
	Err error
}

// ErrNoReportHost means a reporting URI names no host to send reports to, so
// the destination cannot be verified.
var ErrNoReportHost = errors.New("the reporting URI names no host")

// VerifyExternalDestinations verifies every valid URI of the rua and ruf tags
// of the record discovered, as RFC 9990 section 4 has it done for rua, and
// RFC 9991 section 5 for ruf.
func (w *Walker) VerifyExternalDestinations(ctx context.Context, d Discovery) []ExternalDestination {
	if d.Record == nil {
		return nil
	}

	var destinations []ExternalDestination
	for _, list := range []struct {
		tag  string
		uris []ReportURI
	}{{"rua", d.Record.AggregateReportURIs}, {"ruf", d.Record.FailureReportURIs}} {
		for _, uri := range list.uris {
			if uri.Valid {
				destinations = append(destinations, w.VerifyExternalDestination(ctx, d.PolicyDomain, list.tag, uri))
			}
		}
	}
	return destinations
}

// VerifyExternalDestination verifies one reporting URI of the record found at
// policyDomain, from its rua or ruf tag, by the steps of RFC 9990 section 4:
// when the Organizational Domain of its host differs from the one of
// policyDomain, the destination must publish a DMARC record at
// <policyDomain>._report._dmarc.<host> to accept the reports. A rua or ruf tag
// in that record overrides the destination, provided it keeps to the same
// host; one leading elsewhere has receivers send reports to neither.
//
// The host of a mailto URI, which has no authority, is the domain of its
// address.
func (w *Walker) VerifyExternalDestination(ctx context.Context, policyDomain, tag string, uri ReportURI) ExternalDestination {
	dest := ExternalDestination{Tag: tag, URI: uri}

	host := domainname.ASCII(uri.Host)
	if host == "" {
		dest.Status, dest.Err = ExternalUndetermined, ErrNoReportHost
		return dest
	}
	policyDomain = domainname.ASCII(policyDomain)

	policyOrg, policyWalk := w.OrganizationalDomain(ctx, policyDomain)
	hostOrg, hostWalk := w.OrganizationalDomain(ctx, host)
	if err := errors.Join(policyWalk.Err(), hostWalk.Err()); err != nil {
		dest.Status, dest.Err = ExternalUndetermined, err
		return dest
	}
	if policyOrg == hostOrg {
		dest.Status = ExternalNotNeeded
		return dest
	}

	// Steps 1 to 4: the name, within the limits of DNS
	dest.Name = policyDomain + "._report._dmarc." + host
	if !withinDNSLimits(dest.Name) {
		dest.Status, dest.Err = ExternalUndetermined, fmt.Errorf("%s exceeds the limits of DNS names", dest.Name)
		return dest
	}

	// Step 5
	txts, err := w.resolver.LookupTXT(ctx, dest.Name)
	if err != nil {
		dest.Status, dest.Err = ExternalUndetermined, err
		return dest
	}

	// Steps 6 to 8: any record parsing as a DMARC one authorizes
	var records []*Record
	for _, txt := range txts {
		if r, err := Parse(txt); err == nil {
			records = append(records, r)
		}
	}
	if len(records) == 0 {
		dest.Status, dest.Err = ExternalUnauthorized, fmt.Errorf("%s publishes no DMARC record accepting the reports", dest.Name)
		return dest
	}

	// Step 9: an override, to the same host only
	for _, r := range records {
		override := r.AggregateReportURIs
		if tag == "ruf" {
			override = r.FailureReportURIs
		}
		for _, o := range override {
			if !o.Valid {
				continue
			}
			if domainname.ASCII(o.Host) != host {
				dest.Status = ExternalUnauthorized
				dest.Err = fmt.Errorf("%s overrides the destination with %s, on another host", dest.Name, o.Raw)
				dest.Override = nil
				return dest
			}
			dest.Override = append(dest.Override, o)
		}
		if dest.Override != nil {
			break
		}
	}

	dest.Status = ExternalAuthorized
	return dest
}

// withinDNSLimits reports whether name fits a DNS name: at most 253
// characters, in labels of 1 to 63 (RFC 1035 section 2.3.4).
func withinDNSLimits(name string) bool {
	if len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	return true
}
