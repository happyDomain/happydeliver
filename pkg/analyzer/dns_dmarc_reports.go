// This file is part of the happyDeliver (R) project.
// Copyright (c) 2026 happyDomain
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
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/domainname"
)

// dmarcSizeLimit is the optional "!size" suffix a report URI may carry
// (RFC 7489 section 6.2): digits, then a unit.
var dmarcSizeLimit = regexp.MustCompile(`![0-9]+[kKmMgGtT]?$`)

// parseDMARCReportURI tells the domain a mailto: report URI sends reports
// to, for DMARC and TLS-RPT alike. Other schemes lead to no domain
// whose consent can be checked.
func parseDMARCReportURI(uri string) (domain string, err error) {
	raw := dmarcSizeLimit.ReplaceAllString(uri, "")
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok || !strings.EqualFold(scheme, "mailto") {
		return "", fmt.Errorf("only mailto: URIs are accepted for DMARC reports")
	}
	addr, err := url.PathUnescape(rest)
	if err != nil {
		return "", fmt.Errorf("malformed percent-encoding")
	}
	if i := strings.IndexByte(addr, '?'); i >= 0 {
		addr = addr[:i]
	}
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", fmt.Errorf("%q is not an email address", addr)
	}
	if strings.ContainsAny(addr[:at], " <>,;\"") {
		return "", fmt.Errorf("%q is not an email address", addr)
	}
	domain = domainname.Normalize(addr[at+1:])
	if !domainname.IsHostname(domain) || !strings.Contains(domain, ".") {
		return "", fmt.Errorf("%q is not a valid domain", addr[at+1:])
	}
	return domain, nil
}

// dmarcReportIssues notes a record asking for no aggregate report, and charges
// each destination outside the Organizational Domain of the record that does
// not accept its reports (RFC 9990 section 4, RFC 9991 section 5).
func dmarcReportIssues(c *checkScore, dmarc *model.DMARCRecord, domain string) {
	// Records built before rua= was read carry no list: only a record read
	// here says whether the tag is missing.
	if dmarc.Record != nil && len(utils.Deref(dmarc.Rua)) == 0 {
		c.note(newIssue(model.IssueTypeDmarcNoRua, model.IssueSeverityLow, domain,
			"The DMARC record asks for no aggregate report (no rua= tag): you cannot see who sends mail in your name, nor whether your legitimate mail passes, which is what moving to quarantine or reject safely takes.",
			fmt.Sprintf("Add rua=mailto:<address> to the record at _dmarc.%s, pointing to a mailbox or a DMARC report analysis service.", domain)))
	}

	// A destination whose consent is not known (undetermined: the lookup
	// failed) is not charged, nor one not every receiver can use, which is
	// noted as such
	seen := map[string]bool{}
	for _, uri := range utils.Deref(dmarc.ReportUris) {
		if !uri.Usable || uri.Verification == nil || *uri.Verification != model.DMARCReportURIVerificationUnauthorized {
			continue
		}
		name := utils.Deref(uri.VerificationName)
		if seen[name] {
			continue
		}
		seen[name] = true
		target := name
		if _, host, found := strings.Cut(name, "._report._dmarc."); found {
			target = host
		}
		c.deduct(5, newIssue(model.IssueTypeDmarcReportUnauthorized, model.IssueSeverityMedium, domain,
			fmt.Sprintf("%s receives reports for %s but has not agreed to: %s, so receivers send it nothing (RFC 9990 section 4).", target, domain, utils.Deref(uri.Error)),
			fmt.Sprintf(`Ask the operator of %s to publish %s IN TXT "v=DMARC1;", or send the reports to an address in your own domain.`, target, name)))
	}
}
