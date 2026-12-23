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

package mailmsg

import (
	"bytes"

	"github.com/emersion/go-message"
)

// RawEntity is one MIME entity of a message, as the exact bytes it arrived in.
//
// Message.Parts holds what the parts say; this holds how they were written,
// which is what a content signature covers: undoing a transfer encoding or
// refolding a header field is enough to break one.
type RawEntity struct {
	// Part describes the entity from its header alone: neither its Body, its
	// Content nor its Parts are filled in.
	Part

	// Raw is the entity, header included, without the line break that belongs
	// to the delimiter following it. It aliases Message.Raw.
	Raw []byte

	// RawBody is what follows the empty line closing the header.
	RawBody []byte

	// Params are the parameters of the Content-Type header, their names in
	// lower case.
	Params map[string]string

	// Path leads to the matching Part of Message.Parts: the index to follow
	// at each level. It is empty for a multipart root, which Parts leaves out.
	Path []int

	// Children are the entities of a multipart one. Those of an attached
	// message are not listed: they belong to another message.
	Children []RawEntity
}

// maxRawDepth bounds how deep multipart entities are split: each level scans
// its whole body again.
const maxRawDepth = 10

// RawTree splits the message into its MIME entities without decoding any.
func (e *Message) RawTree() RawEntity {
	return rawEntity(e.Raw, nil, 0)
}

func rawEntity(raw []byte, path []int, depth int) RawEntity {
	header, body := splitHeader(raw)
	entity := RawEntity{Raw: raw, RawBody: body, Path: path}

	// The errors are the ones parse goes through as well: what can be read of
	// a header is kept.
	parsed, _ := message.Read(bytes.NewReader(append(bytes.Clone(header), "\r\n"...)))
	if parsed == nil {
		entity.Part = Part{ContentType: "text/plain", MediaType: "text/plain", IsText: true}
	} else {
		entity.Part = describePart(parsed)
		_, entity.Params, _ = parsed.Header.ContentType()
	}

	boundary := entity.Params["boundary"]
	if !entity.IsMultipart() || boundary == "" || depth >= maxRawDepth {
		// The root of a message that is not multipart is its only part.
		if depth == 0 {
			entity.Path = []int{0}
		}
		return entity
	}

	for i, child := range splitMultipart(body, boundary) {
		childPath := append(append([]int(nil), path...), i)
		entity.Children = append(entity.Children, rawEntity(child, childPath, depth+1))
	}

	return entity
}

// IsMultipart reports whether the part declares itself made of others.
func (p *Part) IsMultipart() bool {
	return len(p.MediaType) > len("multipart/") && p.MediaType[:len("multipart/")] == "multipart/"
}

// Payload returns the body of a leaf entity with its transfer encoding undone
// and its charset untouched.
func (r *RawEntity) Payload() []byte {
	parsed, err := Parse(r.Raw)
	if err != nil || len(parsed.Parts) == 0 {
		return nil
	}

	return parsed.Parts[0].DecodedBytes()
}

// nextLine cuts data after its first line break, which it leaves on the line.
func nextLine(data []byte) (line, rest []byte) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return data[:i+1], data[i+1:]
	}

	return data, nil
}

// splitHeader cuts an entity at the empty line closing its header, which
// belongs to neither side. An entity may open with it, having no header.
func splitHeader(raw []byte) (header, body []byte) {
	for rest := raw; len(rest) > 0; {
		line, after := nextLine(rest)
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return raw[:len(raw)-len(rest)], after
		}
		rest = after
	}

	return raw, nil
}

// splitMultipart cuts a multipart body at its delimiter lines (RFC 2046
// section 5.1.1). A body cut short before its closing delimiter yields the
// part it stops in as its last one.
func splitMultipart(body []byte, boundary string) (parts [][]byte) {
	delimiter := []byte("--" + boundary)
	start := -1

	for offset := 0; offset < len(body); {
		line, _ := nextLine(body[offset:])
		next := offset + len(line)

		if after, ok := bytes.CutPrefix(line, delimiter); ok {
			after = bytes.TrimRight(after, " \t\r\n")
			closing := bytes.Equal(after, []byte("--"))
			if closing || len(after) == 0 {
				if start >= 0 {
					// The line break before a delimiter is part of it, and is
					// the delimiter line before when the part is empty.
					parts = append(parts, trimLineBreak(body[start:max(start, offset)]))
				}
				if closing {
					return parts
				}
				start = next
			}
		}
		offset = next
	}

	if start >= 0 && start < len(body) {
		parts = append(parts, body[start:])
	}

	return parts
}

// trimLineBreak removes one trailing line break.
func trimLineBreak(data []byte) []byte {
	if trimmed, ok := bytes.CutSuffix(data, []byte("\r\n")); ok {
		return trimmed
	}

	return bytes.TrimSuffix(data, []byte("\n"))
}

// ReplacePart returns a copy of parts where the one path leads to is replaced
// by others, or removed when there are none. The parts given are left as they
// are. A path leading nowhere changes nothing.
func ReplacePart(parts []Part, path []int, others []Part) []Part {
	if len(path) == 0 || path[0] >= len(parts) {
		return parts
	}

	i := path[0]
	replaced := append([]Part(nil), parts[:i]...)
	if len(path) == 1 {
		replaced = append(replaced, others...)
	} else {
		part := parts[i]
		part.Parts = ReplacePart(part.Parts, path[1:], others)
		replaced = append(replaced, part)
	}

	return append(replaced, parts[i+1:]...)
}
