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

package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

type StringArray struct {
	Array *[]string
}

func (i *StringArray) String() string {
	if i.Array == nil {
		return ""
	}

	return fmt.Sprintf("%v", *i.Array)
}

func (i *StringArray) Set(value string) error {
	*i.Array = append(*i.Array, strings.Split(value, ",")...)

	return nil
}

type URL struct {
	URL *url.URL
}

func (i *URL) String() string {
	if i.URL != nil {
		return i.URL.String()
	} else {
		return ""
	}
}

func (i *URL) Set(value string) error {
	u, err := url.Parse(value)
	if err != nil {
		return err
	}

	*i.URL = *u
	return nil
}

// ProxyList is a flag.Value accumulating IP addresses and CIDR blocks, repeated
// or comma separated since an environment variable can only be given once.
// Entries are validated at startup, so that a typo fails instead of trusting
// something else than what was written.
//
// The config file, the environment and the command line all feed the same
// flag.Value, so a list could otherwise only be widened: `none` empties it.
type ProxyList struct {
	Values *[]string
}

func (p *ProxyList) String() string {
	if p.Values == nil {
		return ""
	}

	return strings.Join(*p.Values, ",")
}

func (p *ProxyList) Set(value string) error {
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}

		if strings.EqualFold(item, "none") {
			*p.Values = nil
			continue
		}

		// happyDomain used to accept `local` (every private range): say what
		// to write instead, for a config carried over from there.
		if strings.EqualFold(item, "local") {
			return fmt.Errorf("%q is not accepted: it would trust every private range, so any host on the same network could forge the client address. Give the exact address instead (eg. the container IP, or 127.0.0.1 for one on the same host)", item)
		}

		entry, err := canonicalIPEntry(item, "trust")
		if err != nil {
			return err
		}

		*p.Values = append(*p.Values, entry)
	}

	return nil
}

// canonicalIPEntry validates one entry and returns it in the form gin
// matches against, so that the startup log says what is really trusted. verb
// says what the list does with it, for the error messages.
//
// Two inputs mean something else to gin than they look like, and are refused
// rather than reinterpreted: a prefix with host bits set (`192.0.2.5/24`, a
// whole subnet), and an IPv4-mapped IPv6 literal (`::ffff:192.0.2.1`, which
// gin turns into `::/32`).
func canonicalIPEntry(item, verb string) (string, error) {
	if strings.Contains(item, "/") {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return "", fmt.Errorf("%q is not a valid CIDR block: %w", item, err)
		}

		if masked := prefix.Masked(); masked != prefix {
			return "", fmt.Errorf("%q has bits set outside its /%d prefix: write %q to %s the whole block, or %q to %s that single address", item, prefix.Bits(), masked, verb, prefix.Addr(), verb)
		}

		if prefix.Addr().Is4In6() {
			return "", fmt.Errorf("%q is an IPv4-mapped IPv6 block: write it as an IPv4 block instead", item)
		}

		return prefix.String(), nil
	}

	addr, err := netip.ParseAddr(item)
	if err != nil {
		return "", fmt.Errorf("%q is neither a valid IP address nor a CIDR block", item)
	}

	if addr.Is4In6() {
		return "", fmt.Errorf("%q is an IPv4-mapped IPv6 address: write it as %q instead", item, addr.Unmap())
	}

	return addr.String(), nil
}

// TargetList is a flag.Value accumulating the IP addresses and CIDR blocks
// that requests may reach although they are not publicly routable. As with
// ProxyList, entries may be repeated or comma separated, are validated at
// startup, and `none` empties the list.
type TargetList struct {
	Values *[]string
}

func (t *TargetList) String() string {
	if t.Values == nil {
		return ""
	}

	return strings.Join(*t.Values, ",")
}

func (t *TargetList) Set(value string) error {
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}

		if strings.EqualFold(item, "none") {
			*t.Values = nil
			continue
		}

		entry, err := canonicalIPEntry(item, "allow")
		if err != nil {
			return err
		}

		*t.Values = append(*t.Values, entry)
	}

	return nil
}

// ParsePrefixes turns entries validated by ProxyList into prefixes.
func ParsePrefixes(entries []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(entries))

	for _, entry := range entries {
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix)
		} else if addr, err := netip.ParseAddr(entry); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}

	return prefixes
}
