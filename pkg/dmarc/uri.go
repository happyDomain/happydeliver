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
	"net/netip"
	"net/url"
	"strings"
)

// ReportURI is one entry of a rua= or ruf= tag (RFC 9989 section 4.7).
type ReportURI struct {
	// Raw is the entry as written, size limit included.
	Raw string
	// URI is the entry without its size limit.
	URI string
	// Size is the obsolete size limit written after a "!", without it: RFC
	// 9989 keeps the syntax only for reporters to ignore it (section 4.8).
	Size string
	// Valid reports whether the entry is a dmarc-uri or an obs-dmarc-uri,
	// which is what policy discovery asks of a "syntactically valid
	// reporting URI" (section 4.10.1).
	Valid bool
	// Mailto reports whether the URI has the mailto scheme, the one every
	// Mail Receiver sending reports must support (section 4.7).
	Mailto bool
	// Address is the address of a mailto URI, percent-decoded, or "" when
	// it names none.
	Address string
	// Host is the host reports go to: the host of the authority of the URI,
	// or the domain of the address of a mailto URI, which has no authority.
	// Lowercased, it is what external destinations are verified for (RFC
	// 9990 section 4).
	Host string
}

// Usable reports whether a Mail Receiver can send reports to the URI: a
// valid mailto URI naming an address. Receivers ignore the schemes they do
// not support, and mailto is the only one they all must (section 4.7).
func (u ReportURI) Usable() bool {
	return u.Valid && u.Mailto && u.Address != ""
}

// parseDMARCURIList reads a dmarc-urilist, entry by entry:
//
//	dmarc-urilist = (dmarc-uri / obs-dmarc-uri)
//	                *(*WSP "," *WSP (dmarc-uri / obs-dmarc-uri))
//
// An invalid entry is kept, marked so, and the others still count: section
// 4.10.1 asks whether the list holds "at least one" valid URI.
func parseDMARCURIList(value string) []ReportURI {
	var uris []ReportURI
	for _, entry := range strings.Split(value, ",") {
		uris = append(uris, parseReportURI(trimWSP(entry)))
	}
	return uris
}

// parseReportURI reads one entry of a dmarc-urilist:
//
//	dmarc-uri     = URI
//	                ; "URI" is imported from [RFC3986];
//	                ; commas (ASCII 0x2C) and exclamation
//	                ; points (ASCII 0x21) MUST be
//	                ; encoded
//	obs-dmarc-uri = dmarc-uri obs-dmarc-report-size
//	obs-dmarc-report-size = "!" 1*DIGIT [ "k" / "m" / "g" / "t" ]
func parseReportURI(entry string) ReportURI {
	u := ReportURI{Raw: entry, URI: entry}

	// A dmarc-uri holds no "!": the first one starts the size
	if i := strings.IndexByte(entry, '!'); i >= 0 {
		u.URI, u.Size = entry[:i], entry[i+1:]
		if !matchObsReportSize(u.Size) {
			return u
		}
	}

	if strings.ContainsAny(u.URI, ",!") || !matchURI(u.URI) {
		return u
	}
	u.Valid = true

	scheme, rest, _ := strings.Cut(u.URI, ":")
	if strings.EqualFold(scheme, "mailto") {
		u.Mailto = true
		u.Address = mailtoAddress(rest)
		if _, domain, found := strings.Cut(u.Address, "@"); found {
			u.Host = strings.ToLower(domain)
		}
	} else if authority, found := strings.CutPrefix(rest, "//"); found {
		u.Host = strings.ToLower(uriHost(authority))
	}
	return u
}

// matchObsReportSize reads what follows the "!" of an obs-dmarc-report-size:
// 1*DIGIT [ "k" / "m" / "g" / "t" ].
func matchObsReportSize(size string) bool {
	digits := strings.TrimRight(size, "kmgtKMGT")
	if len(size)-len(digits) > 1 || digits == "" {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if !isDIGIT(digits[i]) {
			return false
		}
	}
	return true
}

// mailtoAddress returns the single address of a mailto URI (RFC 6068
// section 2), percent-decoded, or "" when it holds no address with both a
// local part and a domain. A dmarc-uri cannot list several: its commas are
// encoded, which makes them part of the address.
func mailtoAddress(rest string) string {
	to, _, _ := strings.Cut(rest, "?")
	address, err := url.PathUnescape(to)
	if err != nil {
		return ""
	}
	local, domain, found := strings.Cut(address, "@")
	if !found || local == "" || domain == "" || strings.Contains(domain, "@") {
		return ""
	}
	return address
}

// uriHost returns the host of an authority, without its userinfo and port.
func uriHost(authority string) string {
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	if strings.HasPrefix(authority, "[") {
		if end := strings.IndexByte(authority, ']'); end >= 0 {
			return authority[1:end]
		}
	}
	host, _, _ := strings.Cut(authority, ":")
	return host
}

// The URI rule of RFC 3986 appendix A, one function per rule.

// isDIGIT reports whether c is DIGIT = %x30-39 (RFC 5234 appendix B.1).
func isDIGIT(c byte) bool {
	return c >= '0' && c <= '9'
}

// isHEXDIG reports whether c is HEXDIG, case ignored as for every ABNF literal.
func isHEXDIG(c byte) bool {
	return isDIGIT(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// isUnreserved reports whether c is unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~".
func isUnreserved(c byte) bool {
	return isALPHA(c) || isDIGIT(c) || c == '-' || c == '.' || c == '_' || c == '~'
}

// isSubDelim reports whether c is
// sub-delims = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "=".
func isSubDelim(c byte) bool {
	return strings.IndexByte("!$&'()*+,;=", c) >= 0
}

// matchChars reports whether s is made of pct-encoded = "%" HEXDIG HEXDIG and
// of the characters allowed tells apart.
func matchChars(s string, allowed func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '%':
			if i+2 >= len(s) || !isHEXDIG(s[i+1]) || !isHEXDIG(s[i+2]) {
				return false
			}
			i += 2
		case !allowed(s[i]):
			return false
		}
	}
	return true
}

// isPchar reports whether c is a pchar other than pct-encoded:
// pchar = unreserved / pct-encoded / sub-delims / ":" / "@".
func isPchar(c byte) bool {
	return isUnreserved(c) || isSubDelim(c) || c == ':' || c == '@'
}

// matchURI reads a URI:
//
//	URI         = scheme ":" hier-part [ "?" query ] [ "#" fragment ]
func matchURI(s string) bool {
	scheme, rest, found := strings.Cut(s, ":")
	if !found || !matchScheme(scheme) {
		return false
	}

	rest, fragment, hasFragment := strings.Cut(rest, "#")
	if hasFragment && !matchQueryOrFragment(fragment) {
		return false
	}
	rest, query, hasQuery := strings.Cut(rest, "?")
	if hasQuery && !matchQueryOrFragment(query) {
		return false
	}
	return matchHierPart(rest)
}

// matchScheme reads a scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
func matchScheme(s string) bool {
	if s == "" || !isALPHA(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; !isALPHA(c) && !isDIGIT(c) && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// matchQueryOrFragment reads a query or a fragment, which share their rule:
// query = *( pchar / "/" / "?" ), fragment = *( pchar / "/" / "?" ).
func matchQueryOrFragment(s string) bool {
	return matchChars(s, func(c byte) bool { return isPchar(c) || c == '/' || c == '?' })
}

// matchHierPart reads a hier-part:
//
//	hier-part   = "//" authority path-abempty
//	            / path-absolute
//	            / path-rootless
//	            / path-empty
//
// Without an authority, every path alternative is a run of segments made of
// pchar separated by "/" that does not start with "//", which the first
// alternative takes.
func matchHierPart(s string) bool {
	if rest, found := strings.CutPrefix(s, "//"); found {
		authority, path := rest, ""
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			authority, path = rest[:i], rest[i:]
		}
		return matchAuthority(authority) && matchPath(path)
	}
	return matchPath(s)
}

// matchPath reads segments separated by "/": segment = *pchar.
func matchPath(s string) bool {
	return matchChars(s, func(c byte) bool { return isPchar(c) || c == '/' })
}

// matchAuthority reads an authority = [ userinfo "@" ] host [ ":" port ].
func matchAuthority(s string) bool {
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		// userinfo = *( unreserved / pct-encoded / sub-delims / ":" )
		if !matchChars(s[:at], func(c byte) bool { return isUnreserved(c) || isSubDelim(c) || c == ':' }) {
			return false
		}
		s = s[at+1:]
	}

	host, port := s, ""
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 || !matchIPLiteral(s[1:end]) {
			return false
		}
		host, port = "", s[end+1:]
		if port != "" {
			if port[0] != ':' {
				return false
			}
			port = port[1:]
		}
	} else if i := strings.LastIndexByte(s, ':'); i >= 0 {
		host, port = s[:i], s[i+1:]
	}

	// port = *DIGIT
	for i := 0; i < len(port); i++ {
		if !isDIGIT(port[i]) {
			return false
		}
	}

	// host = IP-literal / IPv4address / reg-name: an IPv4address is a
	// reg-name as well, so only the reg-name characters are to be checked.
	// reg-name = *( unreserved / pct-encoded / sub-delims )
	return matchChars(host, func(c byte) bool { return isUnreserved(c) || isSubDelim(c) })
}

// matchIPLiteral reads what IP-literal = "[" ( IPv6address / IPvFuture ) "]"
// holds between its brackets. RFC 3986 knows no zone identifier.
func matchIPLiteral(s string) bool {
	// IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		version, address, found := strings.Cut(s[1:], ".")
		if !found || version == "" || address == "" {
			return false
		}
		for i := 0; i < len(version); i++ {
			if !isHEXDIG(version[i]) {
				return false
			}
		}
		for i := 0; i < len(address); i++ {
			if c := address[i]; !isUnreserved(c) && !isSubDelim(c) && c != ':' {
				return false
			}
		}
		return true
	}

	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is6() && addr.Zone() == ""
}
