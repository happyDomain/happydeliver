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

// Package dmarc implements Domain-based Message Authentication, Reporting,
// and Conformance as RFC 9989 specifies it: the policy record and its formal
// grammar, the DNS Tree Walk, policy discovery, Organizational Domains and
// Identifier Alignment, and the verification of external report destinations
// RFC 9990 section 4 adds. Reports themselves are out of its scope.
//
// The package is self-contained and has no dependency on the rest of
// happyDeliver. Each rule cites the section it comes from, and the tests are
// named after them.
//
// Where the text leaves room for more than one reading, the package takes
// the one below, and says so in the code that applies it:
//
//   - The whitespace after a tag value belongs to the separator: dmarc-value
//     admits SP, and dmarc-sep starts with *WSP, so the grammar alone would
//     let either have it. DKIM, whose tag-list syntax DMARC takes (section
//     4.7), strips it from the value.
//   - The name of the "v" tag ignores case, as the "v" literal of
//     dmarc-version does in ABNF, while every other tag name is
//     case-sensitive, as in DKIM (RFC 6376 section 3.2): P= is not p=.
//   - The version is a whole tag value: v=DMARC1x is no DMARC record.
//   - A record starting with v=DMARC1 whose tag list is invalid is no valid
//     record: the DNS Tree Walk goes on above it, as it does above none.
//   - The host of a mailto URI, which has no authority component, is the
//     domain of its address, for the verification of external destinations
//     (RFC 9990 section 4). RFC 9989 section 11.6 refers to section 3 of RFC
//     9990 for it, where it is section 4.
//
// The grammar of section 4.8, and the URI rule of RFC 3986 it imports, are
// written by hand, one function per rule. The tests check them against the
// grammars as the RFCs publish them, read by an ABNF interpreter: on strings
// derived from each rule, and on mutations of them. They only part ways where
// the readings above apply: a value of whitespace alone, which the package
// reads as no value, and whitespace ending the record.
//
// One thing the package leaves to its caller: whether the Author Domain
// exists, which decides between sp and np (section 4.10.1). RFC 8020 has it
// not exist when it answers NXDOMAIN, which the standard resolver does not
// tell apart from a name without records. Rather than a DNS client of its
// own, the package takes the existence as known, known not, or unknown, and
// with an unknown one only settles on a policy sp and np agree on.
package dmarc
