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

package msgsign

import (
	"bytes"
	"errors"
)

// The content types of CMS (RFC 5652, RFC 5083), as their DER encoding.
var (
	oidData           = []byte{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01}
	oidSignedData     = []byte{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02}
	oidEnvelopedData  = []byte{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03}
	oidAuthEnveloped  = []byte{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x17}
	errBER            = errors.New("malformed CMS structure")
	errNoContent      = errors.New("the CMS structure carries no content")
	maxBERDepth       = 16
	berOctetString    = byte(0x04)
	berConstructedBit = byte(0x20)
)

// berValue is one BER element: its identifier octet and its contents, without
// the end-of-contents marker of an indefinite length.
type berValue struct {
	id       byte
	contents []byte
}

// readBER reads the element data starts with. Mail clients write CMS in BER
// with indefinite lengths, which encoding/asn1 refuses. Only the single octet
// tags are read, CMS using no other down to the content.
func readBER(data []byte, depth int) (value berValue, rest []byte, err error) {
	if len(data) < 2 || data[0]&0x1F == 0x1F || depth > maxBERDepth {
		return value, nil, errBER
	}
	value.id = data[0]
	length, body := int(data[1]), data[2:]

	switch {
	case length == 0x80:
		if value.id&berConstructedBit == 0 {
			return value, nil, errBER
		}
		rest = body
		for {
			if len(rest) >= 2 && rest[0] == 0 && rest[1] == 0 {
				value.contents = body[:len(body)-len(rest)]
				return value, rest[2:], nil
			}
			if _, rest, err = readBER(rest, depth+1); err != nil {
				return value, nil, err
			}
		}
	case length > 0x80:
		n := length & 0x7F
		if n > 4 || len(body) < n {
			return value, nil, errBER
		}
		length = 0
		for _, b := range body[:n] {
			length = length<<8 | int(b)
		}
		body = body[n:]
	}
	if length < 0 || length > len(body) {
		return value, nil, errBER
	}
	value.contents = body[:length]

	return value, body[length:], nil
}

// cmsType returns the content type a CMS structure announces and the contents
// of the element holding it, or nil when data is no CMS structure.
func cmsType(data []byte) (oid, content []byte) {
	info, _, err := readBER(data, 0)
	if err != nil || info.id != 0x30 {
		return nil, nil
	}
	oidValue, rest, err := readBER(info.contents, 0)
	if err != nil || oidValue.id != 0x06 {
		return nil, nil
	}
	wrapped, _, err := readBER(rest, 0)
	if err != nil || wrapped.id != 0xA0 {
		return oidValue.contents, nil
	}

	return oidValue.contents, wrapped.contents
}

func isSignedData(data []byte) bool {
	oid, _ := cmsType(data)
	return bytes.Equal(oid, oidSignedData)
}

func isEnvelopedData(data []byte) bool {
	oid, _ := cmsType(data)
	return bytes.Equal(oid, oidEnvelopedData) || bytes.Equal(oid, oidAuthEnveloped)
}

// signedContent returns the content a SignedData wraps, its chunks joined. It
// is read apart from the signature so that a message signed in a way we cannot
// check can still be read.
func signedContent(data []byte) ([]byte, error) {
	oid, content := cmsType(data)
	if !bytes.Equal(oid, oidSignedData) {
		return nil, errBER
	}
	signedData, _, err := readBER(content, 0)
	if err != nil {
		return nil, err
	}

	// version, digestAlgorithms, then encapContentInfo.
	rest := signedData.contents
	for range 2 {
		if _, rest, err = readBER(rest, 0); err != nil {
			return nil, err
		}
	}
	info, _, err := readBER(rest, 0)
	if err != nil {
		return nil, err
	}
	kind, rest, err := readBER(info.contents, 0)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(kind.contents, oidData) || len(rest) == 0 {
		return nil, errNoContent
	}
	wrapped, _, err := readBER(rest, 0)
	if err != nil {
		return nil, err
	}
	octets, _, err := readBER(wrapped.contents, 0)
	if err != nil {
		return nil, err
	}

	return joinOctets(nil, octets, 0)
}

// joinOctets appends the bytes of an octet string, which BER may cut into
// others.
func joinOctets(to []byte, value berValue, depth int) ([]byte, error) {
	if value.id&^berConstructedBit != berOctetString || depth > maxBERDepth {
		return nil, errBER
	}
	if value.id&berConstructedBit == 0 {
		return append(to, value.contents...), nil
	}
	for rest := value.contents; len(rest) > 0; {
		chunk, after, err := readBER(rest, 0)
		if err != nil {
			return nil, err
		}
		if to, err = joinOctets(to, chunk, depth+1); err != nil {
			return nil, err
		}
		rest = after
	}

	return to, nil
}
