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
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Policy is a Domain Owner Assessment Policy, the value of p, sp and np.
type Policy string

// The policies, from the weakest to the strongest (RFC 9989 section 4.7).
const (
	PolicyNone       Policy = "none"
	PolicyQuarantine Policy = "quarantine"
	PolicyReject     Policy = "reject"
)

// Strength ranks the policy, so that a weaker one can be told by comparison.
func (p Policy) Strength() int {
	switch p {
	case PolicyQuarantine:
		return 1
	case PolicyReject:
		return 2
	}
	return 0
}

// Alignment is an Identifier Alignment mode, the value of adkim and aspf.
type Alignment string

// The alignment modes (RFC 9989 section 4.4).
const (
	AlignmentRelaxed Alignment = "r"
	AlignmentStrict  Alignment = "s"
)

// PSD is the value of the psd tag.
type PSD string

// The psd values (RFC 9989 section 4.7).
const (
	PSDYes     PSD = "y"
	PSDNo      PSD = "n"
	PSDUnknown PSD = "u"
)

// Tag is a tag of a record, as written.
type Tag struct {
	Name  string
	Value string
}

// historicTags are the tags of RFC 7489 that RFC 9989 removes, which the DMARC
// Tags registry lists as historic (section 9.3). Receivers conforming to RFC
// 9989 ignore them like any tag they do not know.
var historicTags = []string{"pct", "rf", "ri"}

// knownTags are the tags the DMARC Tags registry lists as active (RFC 9989
// section 9.3).
var knownTags = []string{"adkim", "aspf", "fo", "np", "p", "psd", "rua", "ruf", "sp", "t", "v"}

// Resembles returns the known tag whose name differs from the name of t only
// by case, or "": tag names are case-sensitive, so such a tag is unknown, and
// most likely a mistake.
func (t Tag) Resembles() string {
	for _, known := range slices.Concat(knownTags, historicTags) {
		if t.Name != known && strings.EqualFold(t.Name, known) {
			return known
		}
	}
	return ""
}

// Diagnostic is a syntax error in the remainder of a record, which receivers
// discard in favor of the default value of the tag, if any, or ignore
// outright (RFC 9989 section 4.8).
type Diagnostic struct {
	// Tag is the name of the tag whose value is invalid, or "" for a part
	// of the record that is no tag at all.
	Tag string
	// Value is what was written: the value of the tag, or the whole part.
	Value   string
	Problem string
}

// ErrNotDMARC means a TXT record is no DMARC Policy Record: it does not start
// with the v tag set to DMARC1, and the entire record is to be ignored (RFC
// 9989 section 4.7).
var ErrNotDMARC = errors.New("not a DMARC policy record: it must start with v=DMARC1")

// DuplicateTagError means a record holds a tag twice, which makes its tag list
// invalid as a whole (RFC 6376 section 3.2, whose syntax RFC 9989 section 4.7
// takes). Section 4.8 would discard a syntax error in favor of a default, but
// the DKIM rule is the more specific one, and there is no telling which of
// the two values the Domain Owner meant.
type DuplicateTagError struct {
	Name string
}

func (e *DuplicateTagError) Error() string {
	return fmt.Sprintf("the %s= tag appears more than once, which invalidates the record", e.Name)
}

// Record is a DMARC Policy Record (RFC 9989 sections 4.7 and 4.8). The tags
// whose value is invalid hold their default, and say why in Diagnostics.
type Record struct {
	Raw string
	// Tags are the tags of the record that are tag=value pairs, in order,
	// as written, the version included.
	Tags []Tag

	// Policy, SubdomainPolicy and NonexistentSubdomainPolicy are the p, sp
	// and np tags, nil when absent or invalid: InvalidPolicyTags tells
	// which.
	Policy                     *Policy
	SubdomainPolicy            *Policy
	NonexistentSubdomainPolicy *Policy

	// TestMode is the t tag: true for t=y.
	TestMode bool
	// PSD is the psd tag, PSDUnknown by default.
	PSD PSD
	// DKIMAlignment and SPFAlignment are the adkim and aspf tags, relaxed
	// by default.
	DKIMAlignment Alignment
	SPFAlignment  Alignment
	// FailureOptions is the fo tag, lowercased, ["0"] by default. It only
	// matters with a ruf tag: see EffectiveFailureOptions.
	FailureOptions []string

	// AggregateReportURIs and FailureReportURIs are the rua and ruf tags,
	// every entry of them, valid or not; nil when the tag is absent.
	AggregateReportURIs []ReportURI
	FailureReportURIs   []ReportURI

	// Historic holds the tags RFC 9989 removes: pct, rf and ri.
	Historic []Tag
	// Unknown holds the tags no registry lists, which receivers ignore.
	Unknown []Tag
	// Diagnostics lists the syntax errors receivers discard.
	Diagnostics []Diagnostic

	invalidPolicyTags []string
}

// Parse reads a DMARC Policy Record. It fails with ErrNotDMARC when the TXT
// record is no DMARC record at all, and with a *DuplicateTagError when its tag
// list is invalid; any other syntax error leaves the tag at its default, and
// is reported in Diagnostics.
func Parse(txt string) (*Record, error) {
	parts := splitDMARCRecord(txt)
	if !matchDMARCVersion(parts[0]) {
		return nil, ErrNotDMARC
	}

	r := &Record{
		Raw:            txt,
		PSD:            PSDUnknown,
		DKIMAlignment:  AlignmentRelaxed,
		SPFAlignment:   AlignmentRelaxed,
		FailureOptions: []string{"0"},
	}

	name, value, _ := matchDMARCTag(parts[0])
	r.Tags = append(r.Tags, Tag{Name: name, Value: value})

	// The optional dmarc-sep at the end leaves an empty last part
	parts = parts[1:]
	if n := len(parts); n > 0 && trimWSP(parts[n-1]) == "" {
		parts = parts[:n-1]
	}

	// The version is a tag too, and the one that ignores case
	seen := map[string]bool{"v": true}
	for _, part := range parts {
		name, value, ok := matchDMARCTag(part)
		if !ok {
			r.Diagnostics = append(r.Diagnostics, Diagnostic{Value: trimWSP(part), Problem: "not a tag=value pair"})
			continue
		}
		key := name
		if strings.EqualFold(name, "v") {
			key = "v"
		}
		if seen[key] {
			return nil, &DuplicateTagError{Name: name}
		}
		seen[key] = true
		r.Tags = append(r.Tags, Tag{Name: name, Value: value})
		r.setTag(name, value)
	}

	return r, nil
}

// setTag records the value of a tag, by the rule section 4.8 gives it.
func (r *Record) setTag(name, value string) {
	invalid := func(rule string) {
		r.Diagnostics = append(r.Diagnostics, Diagnostic{Tag: name, Value: value, Problem: "not a " + rule})
	}

	switch name {
	case "p", "sp", "np":
		request, ok := matchDMARCRequest(value)
		if !ok {
			r.invalidPolicyTags = append(r.invalidPolicyTags, name)
			invalid("policy: none, quarantine or reject")
			return
		}
		policy := Policy(request)
		switch name {
		case "p":
			r.Policy = &policy
		case "sp":
			r.SubdomainPolicy = &policy
		case "np":
			r.NonexistentSubdomainPolicy = &policy
		}
	case "t":
		if yorn, ok := matchDMARCYorn(value); ok {
			r.TestMode = yorn == "y"
		} else {
			invalid("test mode: y or n")
		}
	case "psd":
		if psd, ok := matchDMARCPSD(value); ok {
			r.PSD = PSD(psd)
		} else {
			invalid("psd flag: y, n or u")
		}
	case "adkim", "aspf":
		rors, ok := matchDMARCRors(value)
		if !ok {
			invalid("alignment mode: r or s")
			return
		}
		if name == "adkim" {
			r.DKIMAlignment = Alignment(rors)
		} else {
			r.SPFAlignment = Alignment(rors)
		}
	case "fo":
		if options, ok := matchDMARCFo(value); ok {
			r.FailureOptions = options
		} else {
			invalid("list of failure reporting options: 0 or 1, d and s, separated by colons")
		}
	case "rua", "ruf":
		uris := parseDMARCURIList(value)
		for _, uri := range uris {
			if !uri.Valid {
				r.Diagnostics = append(r.Diagnostics, Diagnostic{Tag: name, Value: uri.Raw, Problem: "not a valid reporting URI"})
			}
		}
		if name == "rua" {
			r.AggregateReportURIs = uris
		} else {
			r.FailureReportURIs = uris
		}
	case "pct", "rf", "ri":
		r.Historic = append(r.Historic, Tag{Name: name, Value: value})
	default:
		r.Unknown = append(r.Unknown, Tag{Name: name, Value: value})
	}
}

// Has reports whether the record writes the tag name, valid or not.
func (r *Record) Has(name string) bool {
	return slices.ContainsFunc(r.Tags, func(t Tag) bool { return t.Name == name })
}

// InvalidPolicyTags returns the policy tags, among p, sp and np, that are
// present with an invalid value: with any of them, the record only applies
// as a p=none one, and only when rua holds a valid URI (RFC 9989 section
// 4.10.1). A missing p is not listed: see HasValidPolicy.
func (r *Record) InvalidPolicyTags() []string {
	return r.invalidPolicyTags
}

// HasValidPolicy reports whether the record holds a valid p tag and no
// invalid sp or np one, which section 4.10.1 asks of a record before using
// its policies.
func (r *Record) HasValidPolicy() bool {
	return r.Policy != nil && len(r.invalidPolicyTags) == 0
}

// HasValidAggregateReportURI reports whether rua holds at least one
// syntactically valid reporting URI, which saves a record without a valid
// policy (section 4.10.1).
func (r *Record) HasValidAggregateReportURI() bool {
	for _, uri := range r.AggregateReportURIs {
		if uri.Valid {
			return true
		}
	}
	return false
}

// EffectiveFailureOptions returns the fo tag as receivers read it: its
// content is to be ignored without a ruf tag (section 4.7), which nil says.
func (r *Record) EffectiveFailureOptions() []string {
	if r.FailureReportURIs == nil {
		return nil
	}
	return r.FailureOptions
}
