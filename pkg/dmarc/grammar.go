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

import "strings"

// The rules of the formal definition of RFC 9989 section 4.8, one function
// each, named after the rule. Literals ignore case unless the ABNF marks them
// %s (RFC 7405), which only "DMARC1" is.

// isWSP reports whether c is WSP = SP / HTAB (RFC 5234 appendix B.1).
func isWSP(c byte) bool {
	return c == ' ' || c == '\t'
}

func trimWSP(s string) string {
	return strings.Trim(s, " \t")
}

// isALPHA reports whether c is ALPHA = %x41-5A / %x61-7A (RFC 5234 appendix B.1).
func isALPHA(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// isDMARCValueChar reports whether c is a dmarc-value:
//
//	dmarc-value   = %x20-3A / %x3C-7E
//	; any printing characters but semicolon
func isDMARCValueChar(c byte) bool {
	return c >= 0x20 && c <= 0x7E && c != ';'
}

// splitDMARCRecord cuts a record at its dmarc-sep, which no dmarc-value can
// hold, leaving each part with the WSP around it:
//
//	dmarc-sep     = *WSP ";" *WSP
//	dmarc-record  = dmarc-version *(dmarc-sep dmarc-tag) [dmarc-sep]
//
// The last part is empty when the record ends with the optional dmarc-sep.
func splitDMARCRecord(record string) []string {
	return strings.Split(record, ";")
}

// matchDMARCTag reads a dmarc-tag, its name and its value, the WSP after the
// value left out (see the package documentation):
//
//	equals        = *WSP "=" *WSP
//	dmarc-tag     = 1*ALPHA equals 1*dmarc-value
//
// part is what splitDMARCRecord left between two separators; the WSP before
// the name belongs to the separator too.
func matchDMARCTag(part string) (name, value string, ok bool) {
	part = strings.TrimLeft(part, " \t")

	end := 0
	for end < len(part) && isALPHA(part[end]) {
		end++
	}
	if end == 0 {
		return "", "", false
	}
	name = part[:end]

	rest := strings.TrimLeft(part[end:], " \t")
	if !strings.HasPrefix(rest, "=") {
		return "", "", false
	}
	value = strings.TrimRight(strings.TrimLeft(rest[1:], " \t"), " \t")

	if value == "" {
		return "", "", false
	}
	for i := 0; i < len(value); i++ {
		if !isDMARCValueChar(value[i]) {
			return "", "", false
		}
	}
	return name, value, true
}

// matchDMARCVersion reports whether the first part of a record is the
// version, the only tag the record cannot do without and the one that must
// come first (section 4.7):
//
//	dmarc-version = "v" equals %s"DMARC1" ; case sensitive
//
// The "v" literal ignores case; "DMARC1" does not, and is the whole value.
func matchDMARCVersion(part string) bool {
	if part == "" || isWSP(part[0]) {
		// dmarc-record starts with dmarc-version itself
		return false
	}
	name, value, ok := matchDMARCTag(part)
	return ok && strings.EqualFold(name, "v") && value == "DMARC1"
}

// matchDMARCRequest reads a dmarc-request, the value of p, sp and np:
//
//	dmarc-request = "none" / "quarantine" / "reject"
func matchDMARCRequest(value string) (string, bool) {
	return matchKeyword(value, "none", "quarantine", "reject")
}

// matchDMARCYorn reads a dmarc-yorn, the value of t:
//
//	dmarc-yorn    = "y" / "n"
func matchDMARCYorn(value string) (string, bool) {
	return matchKeyword(value, "y", "n")
}

// matchDMARCPSD reads a dmarc-psd, the value of psd:
//
//	dmarc-psd     = "y" / "n" / "u"
func matchDMARCPSD(value string) (string, bool) {
	return matchKeyword(value, "y", "n", "u")
}

// matchDMARCRors reads a dmarc-rors, the value of adkim and aspf:
//
//	dmarc-rors    = "r" / "s"
func matchDMARCRors(value string) (string, bool) {
	return matchKeyword(value, "r", "s")
}

// matchKeyword returns the keyword value is, lowercased, if it is one.
func matchKeyword(value string, keywords ...string) (string, bool) {
	for _, keyword := range keywords {
		if strings.EqualFold(value, keyword) {
			return keyword, true
		}
	}
	return "", false
}

// matchDMARCFo reads a dmarc-fo, the value of fo, and returns its options
// lowercased in the order written:
//
//	dmarc-fo      = ("0" / "1") *(":" dmarc-afrf)
//	              / dmarc-afrf [":" ("0" / "1")] [":" dmarc-afrf]
//	              / *(dmarc-afrf ":") ("0" / "1")
//
//	dmarc-afrf    = "d" / "s"
//	                ; each may appear at most once in dmarc-fo
//
// Taken together, the three alternatives allow the options in any order,
// each at most once, with at most one of "0" and "1".
func matchDMARCFo(value string) ([]string, bool) {
	options := strings.Split(value, ":")
	seen := make(map[string]bool, len(options))
	digits := 0
	for i, option := range options {
		option, ok := matchKeyword(option, "0", "1", "d", "s")
		if !ok || seen[option] {
			return nil, false
		}
		seen[option] = true
		if option == "0" || option == "1" {
			digits++
		}
		options[i] = option
	}
	if digits > 1 {
		return nil, false
	}
	return options, true
}
