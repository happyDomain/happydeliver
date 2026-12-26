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
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

// spfTerm is one term of an SPF record: a mechanism (name:value, name/cidr)
// or a modifier (name=value).
type spfTerm struct {
	// token is the term as written.
	token string
	// qualifier is the one written before the term, "+" when there is none.
	qualifier string
	// name is lowercased.
	name string
	// separator is the character ending the name, 0 when nothing follows it.
	separator byte
	// value is what follows the separator, as written. The prefix length of a
	// domain is left out of it, that of an address is not.
	value string
}

// spfPolicy is the terms of an SPF record, in order, its version left out.
type spfPolicy []spfTerm

// isSPFRecord reports whether a TXT record is an SPF one: its first term is
// the version, whatever its case, and nothing longer such as v=spf10.
func isSPFRecord(txt string) bool {
	fields := strings.Fields(txt)
	return len(fields) > 0 && strings.EqualFold(fields[0], "v=spf1")
}

// parseSPF reads the terms of a record. It refuses nothing: validate tells
// what is wrong with them.
func parseSPF(record string) spfPolicy {
	fields := strings.Fields(record)
	if len(fields) == 0 {
		return nil
	}

	policy := make(spfPolicy, 0, len(fields)-1)
	for _, token := range fields[1:] {
		policy = append(policy, parseSPFTerm(token))
	}
	return policy
}

func parseSPFTerm(token string) spfTerm {
	body := strings.TrimLeft(token, "+-~?")
	term := spfTerm{token: token, qualifier: "+"}
	if len(body) < len(token) {
		term.qualifier = token[:1]
	}

	end := strings.IndexAny(body, ":=/")
	if end == -1 {
		term.name = strings.ToLower(body)
		return term
	}
	// Lowercased once cut: some characters change length with their case
	term.name, term.separator, term.value = strings.ToLower(body[:end]), body[end], body[end+1:]

	// ip6:2001:db8::/32 holds colons and slashes of its own
	if term.separator == ':' && !strings.HasPrefix(term.name, "ip") {
		// ... and a macro may hold a slash too
		macros := strings.LastIndexByte(term.value, '}') + 1
		if slash := strings.IndexByte(term.value[macros:], '/'); slash >= 0 {
			term.value = term.value[:macros+slash]
		}
	}
	return term
}

func (t spfTerm) isModifier() bool {
	return t.separator == '='
}

func (t spfTerm) isAll() bool {
	return t.name == "all" && t.separator == 0
}

// allQualifier returns the qualifier of the "all" mechanism, or nil when the
// record has no such mechanism. It may stand anywhere: exp= and other
// modifiers often follow it.
func (p spfPolicy) allQualifier() *model.SPFRecordAllQualifier {
	if i := slices.IndexFunc(p, spfTerm.isAll); i >= 0 {
		return utils.PtrTo(model.SPFRecordAllQualifier(p[i].qualifier))
	}
	return nil
}

// evaluated returns the mechanisms evaluation can reach: it never gets past
// the all one.
func (p spfPolicy) evaluated() []spfTerm {
	var mechanisms []spfTerm
	for _, term := range p {
		if term.isAll() {
			break
		}
		if !term.isModifier() {
			mechanisms = append(mechanisms, term)
		}
	}
	return mechanisms
}

// hasMechanism tells whether the record holds the named mechanism, with any
// qualifier and value.
func (p spfPolicy) hasMechanism(name string) bool {
	return slices.ContainsFunc(p, func(t spfTerm) bool { return !t.isModifier() && t.name == name })
}

// writtenRedirect returns the domain of the redirect= modifier, followed or
// not, or "" when there is none.
func (p spfPolicy) writtenRedirect() string {
	for _, term := range p {
		if term.isModifier() && term.name == "redirect" && term.value != "" {
			return term.value
		}
	}
	return ""
}

// redirect returns the domain whose policy decides once every mechanism
// failed to match, or "" when there is none: an all mechanism anywhere in the
// record has redirect= ignored (RFC 7208 section 6.1).
func (p spfPolicy) redirect() string {
	if p.allQualifier() != nil {
		return ""
	}
	return p.writtenRedirect()
}

// validate performs basic SPF record validation.
// isMainRecord indicates if this is the primary domain's record (not an included one)
func (p spfPolicy) validate(isMainRecord bool) error {
	seenModifiers := make(map[string]bool)
	for _, term := range p {
		if err := term.validate(); err != nil {
			return err
		}

		// redirect= and exp= take a domain, and may only appear once
		// (RFC 7208 section 6)
		if term.isModifier() && (term.name == "redirect" || term.name == "exp") {
			if term.value == "" {
				return fmt.Errorf("the %s= modifier has no domain", term.name)
			}
			if seenModifiers[term.name] {
				return fmt.Errorf("the %s= modifier appears more than once", term.name)
			}
			seenModifiers[term.name] = true
		}
	}

	// Only the main record has to tell what becomes of the servers it does
	// not list, by itself or through the record it redirects to
	if isMainRecord && !seenModifiers["redirect"] && p.allQualifier() == nil {
		return fmt.Errorf("SPF record should end with an 'all' mechanism (e.g., '-all', '~all') or have a 'redirect=' modifier")
	}
	return nil
}

// spfModifierName is the shape of a modifier's name (RFC 7208 section 12).
var spfModifierName = regexp.MustCompile(`^[a-z][a-z0-9_.-]*$`)

// validate checks that the term is a valid SPF mechanism or modifier.
func (t spfTerm) validate() error {
	if t.isModifier() {
		switch t.name {
		case "include", "a", "mx", "ptr", "exists":
			// A common mistake
			return fmt.Errorf("invalid syntax '%s': mechanism '%s' should use ':' not '='", t.token, t.name)
		}

		// Receivers ignore the modifiers they do not know (RFC 7208 section
		// 6): only a name no modifier can have is an error.
		if !spfModifierName.MatchString(t.name) {
			return fmt.Errorf("invalid modifier name '%s'", t.token)
		}
		if t.name == "redirect" || t.name == "exp" {
			return t.validateMacros()
		}
		return nil
	}

	known := false
	switch t.name {
	case "all":
		known = t.separator == 0
	case "a", "mx":
		known = true
	case "ptr":
		known = t.separator != '/'
	case "include", "exists":
		known = t.separator == ':'
	case "ip4", "ip6":
		if t.separator == ':' {
			// An address that does not parse is a permanent error for receivers
			return validateSPFNetwork(t.token, t.name, t.value)
		}
	}
	if !known {
		return fmt.Errorf("unknown mechanism '%s'", t.token)
	}
	return t.validateMacros()
}

// validateMacros checks that every "%" of the target belongs to a macro or to
// an escape. Any other is a syntax error, which fails the whole evaluation
// with a permerror (RFC 7208 section 7.1).
func (t spfTerm) validateMacros() error {
	if hasSPFMacro(spfMacroSyntax.ReplaceAllString(t.value, "")) {
		return fmt.Errorf("invalid macro in '%s'", t.token)
	}
	return nil
}

// validateSPFNetwork checks the address of an ip4: or ip6: mechanism and its
// optional prefix length.
func validateSPFNetwork(token, family, network string) error {
	address, length, hasLength := strings.Cut(network, "/")

	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || (family == "ip4") != ip.Is4() {
		return fmt.Errorf("invalid address in '%s'", token)
	}

	if hasLength {
		bits, err := strconv.ParseUint(length, 10, 8)
		if err != nil || int(bits) > ip.BitLen() {
			return fmt.Errorf("invalid prefix length in '%s'", token)
		}
	}
	return nil
}
