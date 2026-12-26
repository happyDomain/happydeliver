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

package analyzer

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"git.happydns.org/happyDeliver/pkg/domainname"
)

// spfSession is what the macros of an SPF record stand for, beside the domain
// whose record is evaluated. What is not known is left zero: a target asking
// for it cannot be expanded.
type spfSession struct {
	ip   netip.Addr
	helo string
	// localPart and senderDomain are the two sides of the envelope sender.
	localPart    string
	senderDomain string
}

// newSPFSession returns the session of a message sent from ip, by a client
// announcing itself as helo, on behalf of localPart@senderDomain.
func newSPFSession(ip, helo, localPart, senderDomain string) spfSession {
	// Left zero when it is no address
	addr, _ := netip.ParseAddr(ip)
	if localPart == "" {
		// As for the HELO identity (RFC 7208 section 4.3)
		localPart = "postmaster"
	}
	return spfSession{
		ip:           addr.Unmap(),
		helo:         domainname.ASCII(helo),
		localPart:    localPart,
		senderDomain: domainname.ASCII(senderDomain),
	}
}

// hasSPFMacro tells whether the target of a term holds a macro.
func hasSPFMacro(target string) bool {
	return strings.Contains(target, "%")
}

// spfMacro is a macro-expand of RFC 7208 section 7.1: a letter, how many
// labels to keep, whether to reverse them, and what separates them.
var spfMacro = regexp.MustCompile(`%\{([a-zA-Z])([0-9]*)([rR]?)([-.+,/_=]*)\}`)

// spfMacroSyntax is what may follow a "%" in the target of a term. The letters
// c, r and t are left out, as they are reserved to the text exp= leads to, and
// so is keeping no label at all (RFC 7208 sections 7.2 and 7.3).
var spfMacroSyntax = regexp.MustCompile(`%(?:[%_-]|\{[slodipvhSLODIPVH](?:0*[1-9][0-9]*)?[rR]?[-.+,/_=]*\})`)

// expand returns the name target stands for in the record of domain. It
// reports false when that cannot be told: a macro is malformed, or asks for
// something the session does not know, or the outcome is no name to look up.
func (s spfSession) expand(target, domain string) (string, bool) {
	if !hasSPFMacro(target) {
		return target, true
	}

	known := true
	name := spfMacro.ReplaceAllStringFunc(target, func(macro string) string {
		m := spfMacro.FindStringSubmatch(macro)
		value := transformSPFMacro(s.macroValue(strings.ToLower(m[1]), domain), m[2], m[3] != "", m[4])
		known = known && value != ""
		return value
	})

	// Over the limit, labels are dropped from the left (section 7.3)
	for len(name) > maxDNSNameLength {
		_, rest, found := strings.Cut(name, ".")
		if !found {
			return "", false
		}
		name = rest
	}

	// What is left of a "%" is refused here too: neither a malformed macro
	// nor the %%, %_ and %- escapes make a name
	if !known || !isLookupName(name) {
		return "", false
	}
	return name, true
}

// macroValue returns what a macro letter stands for, or "" when it is not
// known. That is always so of p, the validated name of the client, which
// RFC 7208 section 7.2 says not to use and receivers do not agree on, and of
// the letters reserved to exp=.
func (s spfSession) macroValue(letter, domain string) string {
	switch letter {
	case "s":
		if s.senderDomain != "" {
			return s.localPart + "@" + s.senderDomain
		}
	case "l":
		if s.senderDomain != "" {
			return s.localPart
		}
	case "o":
		return s.senderDomain
	case "d":
		return domainname.ASCII(domain)
	case "h":
		return s.helo
	case "i":
		switch {
		case s.ip.Is4():
			return s.ip.String()
		case s.ip.Is6():
			nibbles := strings.ReplaceAll(s.ip.WithZone("").StringExpanded(), ":", "")
			return strings.Join(strings.Split(nibbles, ""), ".")
		}
	case "v":
		switch {
		case s.ip.Is4():
			return "in-addr"
		case s.ip.Is6():
			return "ip6"
		}
	}
	return ""
}

// transformSPFMacro splits value on the delimiters, "." when there are none,
// reverses its parts if asked to, keeps the last ones, as many as digits says,
// and joins them with dots.
func transformSPFMacro(value, digits string, reverse bool, delimiters string) string {
	if delimiters == "" {
		delimiters = "."
	}

	// Not FieldsFunc, which would leave the empty parts out
	var parts []string
	for {
		i := strings.IndexAny(value, delimiters)
		if i < 0 {
			parts = append(parts, value)
			break
		}
		parts, value = append(parts, value[:i]), value[i+1:]
	}

	if reverse {
		slices.Reverse(parts)
	}
	if digits != "" {
		keep, err := strconv.Atoi(digits)
		if err != nil || keep == 0 {
			return ""
		}
		parts = parts[max(0, len(parts)-keep):]
	}
	return strings.Join(parts, ".")
}

// maxDNSNameLength is the longest a name may be, its final dot left out.
const maxDNSNameLength = 253

// isLookupName tells whether name can be asked to the DNS. The resolver
// answers that any other one does not exist, without asking: it must not be
// taken for a missing record. The rules are those of net.isDomainName, which
// also refuses the names made of digits alone.
func isLookupName(name string) bool {
	if !strings.ContainsFunc(name, func(c rune) bool { return c != '.' && (c < '0' || c > '9') }) {
		return false
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if c != '-' && c != '_' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
				return false
			}
		}
	}
	return true
}
