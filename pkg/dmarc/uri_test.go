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

import "testing"

// TestRFC3986_URI holds the examples of RFC 3986 section 1.1.2, which are all
// URIs, and what the rule turns away.
func TestRFC3986_URI(t *testing.T) {
	tests := []struct {
		uri  string
		want bool
	}{
		{"ftp://ftp.is.co.za/rfc/rfc1808.txt", true},
		{"http://www.ietf.org/rfc/rfc2396.txt", true},
		{"ldap://[2001:db8::7]/c=GB?objectClass?one", true},
		{"mailto:John.Doe@example.com", true},
		{"news:comp.infosystems.www.servers.unix", true},
		{"tel:+1-816-555-1212", true},
		{"telnet://192.0.2.16:80/", true},
		{"urn:oasis:names:specification:docbook:dtd:xml:4.1.2", true},
		{"https://user:pass@reports.example.com:8443/dmarc?x=1#top", true},
		{"http://[v1.fe]/", true},
		{"mailto:", true},
		{"mailto:dmarc%40example.com", true},
		{"", false},
		{"dmarc@example.com", false},
		{":example.com", false},
		{"1http://example.com", false},
		{"http://exa mple.com/", false},
		{"mailto:a%2", false},
		{"mailto:a%zz@example.com", false},
		{"http://[2001:db8::1/", false},
		{"http://[fe80::1%25eth0]/", false},
		{"http://[192.0.2.1]/", false},
		{"http://example.com:80a/", false},
		{"http://example.com/a b", false},
		{"mailto:dmarc@example.com#a#b", false},
	}

	for _, tt := range tests {
		t.Run(tt.uri, func(t *testing.T) {
			if got := matchURI(tt.uri); got != tt.want {
				t.Errorf("matchURI(%q) = %v, want %v", tt.uri, got, tt.want)
			}
		})
	}
}

func TestRFC9989_4_8_DMARCURI(t *testing.T) {
	tests := []struct {
		entry   string
		valid   bool
		usable  bool
		size    string
		address string
		host    string
	}{
		{"mailto:dmarc@example.com", true, true, "", "dmarc@example.com", "example.com"},
		{"MAILTO:dmarc@Example.COM", true, true, "", "dmarc@Example.COM", "example.com"},
		{"mailto:dmarc@example.com?subject=dmarc", true, true, "", "dmarc@example.com", "example.com"},
		{"mailto:dmarc%40example.com", true, true, "", "dmarc@example.com", "example.com"},
		{"mailto:dmarc@example.com!10m", true, true, "10m", "dmarc@example.com", "example.com"},
		{"mailto:dmarc@example.com!10M", true, true, "10M", "dmarc@example.com", "example.com"},
		{"mailto:dmarc@example.com!100", true, true, "100", "dmarc@example.com", "example.com"},
		{"https://reports.example.net/dmarc", true, false, "", "", "reports.example.net"},
		{"mailto:", true, false, "", "", ""},
		{"mailto:example.com", true, false, "", "", ""},
		{"mailto:a@b@example.com", true, false, "", "", ""},
		{"mailto:dmarc@example.com!", false, false, "", "", ""},
		{"mailto:dmarc@example.com!m", false, false, "m", "", ""},
		{"mailto:dmarc@example.com!10x", false, false, "10x", "", ""},
		{"mailto:dmarc@example.com!10mm", false, false, "10mm", "", ""},
		{"mailto:dm!rc@example.com", false, false, "rc@example.com", "", ""},
		{"dmarc@example.com", false, false, "", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			u := parseReportURI(tt.entry)
			if u.Valid != tt.valid || u.Usable() != tt.usable || u.Size != tt.size || u.Address != tt.address || u.Host != tt.host {
				t.Errorf("parseReportURI(%q) = %+v (usable %v), want valid %v, usable %v, size %q, address %q, host %q",
					tt.entry, u, u.Usable(), tt.valid, tt.usable, tt.size, tt.address, tt.host)
			}
		})
	}
}

func TestRFC9989_4_8_DMARCURIList(t *testing.T) {
	uris := parseDMARCURIList("mailto:a@example.com ,\tmailto:b@example.com!5k, dmarc@example.com,")
	if len(uris) != 4 {
		t.Fatalf("entries = %+v, want 4", uris)
	}
	for i, want := range []bool{true, true, false, false} {
		if uris[i].Valid != want {
			t.Errorf("entry %d %q: Valid = %v, want %v", i, uris[i].Raw, uris[i].Valid, want)
		}
	}
	if uris[0].Raw != "mailto:a@example.com" || uris[1].Raw != "mailto:b@example.com!5k" {
		t.Errorf("the WSP around the commas belongs to the list: %q, %q", uris[0].Raw, uris[1].Raw)
	}

	// A comma in an address is to be encoded: written plainly, it splits it
	split := parseDMARCURIList("mailto:a,b@example.com")
	if len(split) != 2 || split[0].Usable() {
		t.Errorf("entries = %+v, want two, the first naming no address", split)
	}
}
