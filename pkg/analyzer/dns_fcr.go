// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025 happyDomain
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
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/pkg/domainname"
)

// maxPTRForward is how many of the PTR names of an address are resolved back,
// the limit RFC 7208 section 4.6.4 gives receivers. More would spend on the
// sending address, often shared, the lookups the records of the sender need.
const maxPTRForward = 10

// checkPTRAndForward performs reverse DNS lookup (PTR) and forward confirmation (A/AAAA)
// Returns PTR hostnames and the forward-resolved IPs of the first maxPTRForward
func (d *DNSAnalyzer) checkPTRAndForward(ip string) ([]string, []string) {
	ctx, cancel := context.WithTimeout(context.Background(), d.Timeout)
	defer cancel()

	// Perform reverse DNS lookup (PTR)
	ptrNames, err := d.resolver.LookupAddr(ctx, ip)
	if err != nil || len(ptrNames) == 0 {
		return nil, nil
	}

	var forwardIPs []string
	seenIPs := make(map[string]bool)

	// For each of the first PTR records, perform forward DNS lookup (A/AAAA)
	for _, ptrName := range ptrNames[:min(len(ptrNames), maxPTRForward)] {
		// Look up A records
		ctx, cancel := context.WithTimeout(context.Background(), d.Timeout)
		aRecords, err := d.resolver.LookupHost(ctx, ptrName)
		cancel()

		if err == nil {
			for _, forwardIP := range aRecords {
				if !seenIPs[forwardIP] {
					forwardIPs = append(forwardIPs, forwardIP)
					seenIPs[forwardIP] = true
				}
			}
		}
	}

	return ptrNames, forwardIPs
}

// heloLiteralIP returns, in canonical form, the address an address-literal
// HELO gives ("[192.0.2.1]", "[IPv6:2001:db8::1]"), or "" for any other HELO.
func heloLiteralIP(helo string) string {
	if len(helo) < 3 || helo[0] != '[' || helo[len(helo)-1] != ']' {
		return ""
	}
	return parseReceivedAddr(helo[1 : len(helo)-1])
}

// checkHeloPtrMatch reports whether the announced HELO hostname matches one of
// the sender's PTR records (case-insensitive, trailing dot ignored, in
// A-labels: a HELO may be in U-labels, a PTR never is).
func checkHeloPtrMatch(helo string, ptrRecords []string) bool {
	helo = domainname.ASCII(helo)
	if helo == "" {
		return false
	}
	for _, ptr := range ptrRecords {
		if domainname.ASCII(ptr) == helo {
			return true
		}
	}
	return false
}

// checkHeloForward resolves the announced HELO hostname. resolved is nil on a
// temporary failure, which says nothing about the sender's configuration.
func (d *DNSAnalyzer) checkHeloForward(helo string) (addrs []string, resolved *bool) {
	ctx, cancel := context.WithTimeout(context.Background(), d.Timeout)
	defer cancel()

	addrs, err := d.resolver.LookupHost(ctx, helo)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			no := false
			return nil, &no
		}
		return nil, nil
	}

	// In canonical form, as the sender IP is, so they compare as strings
	for i, a := range addrs {
		if ip := net.ParseIP(a); ip != nil {
			addrs[i] = ip.String()
		}
	}
	ok := len(addrs) > 0
	return addrs, &ok
}

// Proper reverse DNS (PTR) and forward-confirmed reverse DNS (FCrDNS) is important for deliverability
func (d *DNSAnalyzer) calculatePTRScore(results *model.DNSResults, senderIP string) (int, []model.Issue) {
	c := checkScore{score: 100}

	// A HELO that is no host name is flagged whatever the PTR says. The value
	// may come from another receiver's odd Received format on an uploaded
	// EML, hence the wording, which shows it rather than blaming the sender.
	if results.HeloHostname != nil && !isReceivedHost(*results.HeloHostname) {
		helo := *results.HeloHostname
		c.deduct(15, newIssue(model.IssueTypeHeloInvalid, model.IssueSeverityLow, helo,
			fmt.Sprintf("The name the server announced at HELO/EHLO, %q, is not a valid host name. Receivers may reject or penalise the message for it.", helo),
			"Configure your mail server to announce its fully qualified host name, the one its PTR record names, with no port or other characters."))
	}

	// An address literal names an address rather than a host: RFC 5321
	// section 4.1.4 wants it to be the client's own, whatever the PTR says.
	if results.HeloHostname != nil && senderIP != "" {
		if ip := heloLiteralIP(*results.HeloHostname); ip != "" && ip != senderIP {
			helo := *results.HeloHostname
			c.deduct(15, newIssue(model.IssueTypeHeloLiteralMismatch, model.IssueSeverityLow, helo,
				fmt.Sprintf("The server announced itself by the address %s, but it connected from %s. RFC 5321 expects an address announced at HELO/EHLO to be the client's own.", helo, senderIP),
				"Configure your mail server to announce its fully qualified host name, the one its PTR record names."))
		}
	}

	if results.PtrRecords == nil || len(*results.PtrRecords) == 0 {
		c.cap(0, newIssue(model.IssueTypePtrMissing, model.IssueSeverityHigh, senderIP,
			fmt.Sprintf("%s has no PTR record pointing to a hostname that resolves back to it. Many receivers reject such mail outright.", senderIP),
			"Ask whoever owns the IP address (your hosting provider or ISP) to set its PTR record to your mail server's hostname, and make sure that hostname resolves back to the same IP."))
		return c.score, c.issues
	}
	// PTR names come back fully qualified; drop the root dot for display.
	ptrNames := make([]string, len(*results.PtrRecords))
	for i, name := range *results.PtrRecords {
		ptrNames[i] = strings.TrimSuffix(name, ".")
	}
	ptr := ptrNames[0]

	// Half the points for forward-confirmed reverse DNS (FCrDNS): the PTR
	// hostname resolves back to IPs that include the original sender IP
	fcrDnsValid := false
	if results.PtrForwardRecords != nil && senderIP != "" {
		fcrDnsValid = slices.Contains(*results.PtrForwardRecords, senderIP)
	}
	if !fcrDnsValid {
		c.deduct(50, newIssue(model.IssueTypeFcrdnsMismatch, model.IssueSeverityMedium, ptr,
			fmt.Sprintf("%s does not resolve back to %s.", ptr, senderIP),
			fmt.Sprintf("Add an A or AAAA record for %s pointing to %s, or change the PTR record to a hostname that does.", ptr, senderIP)))
	}

	// Several PTR records leave receivers to pick any of them
	if len(*results.PtrRecords) > 1 {
		c.deduct(15, newIssue(model.IssueTypePtrMultiple, model.IssueSeverityLow, senderIP,
			fmt.Sprintf("%s maps to %d hostnames; receivers may pick any of them.", senderIP, len(*results.PtrRecords)),
			"Keep exactly one PTR record, naming your mail server."))
	}

	// Penalty when the announced HELO name doesn't match the PTR hostname
	if results.HeloPtrMatch != nil && !*results.HeloPtrMatch {
		helo := ""
		if results.HeloHostname != nil {
			helo = *results.HeloHostname
		}
		c.deduct(15, newIssue(model.IssueTypeHeloPtrMismatch, model.IssueSeverityLow, helo,
			fmt.Sprintf("The server announced itself as %s, but %s resolves to %s.", helo, senderIP, strings.Join(ptrNames, ", ")),
			"Configure your mail server to announce the hostname its PTR record names."))
	}

	// Receivers reject a HELO that does not resolve, or not to the sending IP
	if results.HeloResolved != nil {
		helo := ""
		if results.HeloHostname != nil {
			helo = *results.HeloHostname
		}
		// Suggest the PTR hostname only when it does resolve back
		announcePtr := ""
		if fcrDnsValid {
			announcePtr = fmt.Sprintf(", or configure your mail server to announce %s, which its PTR record names", ptr)
		}
		if !*results.HeloResolved {
			c.deduct(25, newIssue(model.IssueTypeHeloUnresolvable, model.IssueSeverityMedium, helo,
				fmt.Sprintf("The server announced itself as %s, but that name has no A or AAAA record. RFC 5321 requires the HELO name to resolve, and many receivers reject mail when it does not.", helo),
				fmt.Sprintf("Publish an A or AAAA record for %s pointing to %s%s.", helo, senderIP, announcePtr)))
		} else if results.HeloForwardRecords != nil && !slices.Contains(*results.HeloForwardRecords, senderIP) {
			c.deduct(10, newIssue(model.IssueTypeHeloForwardMismatch, model.IssueSeverityLow, helo,
				fmt.Sprintf("The server announced itself as %s, which resolves to %s but not to the sending IP %s.", helo, strings.Join(*results.HeloForwardRecords, ", "), senderIP),
				fmt.Sprintf("Add %s to the A or AAAA records of %s%s.", senderIP, helo, announcePtr)))
		}
	}

	return c.score, c.issues
}
