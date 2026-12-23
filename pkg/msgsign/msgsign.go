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

// Package msgsign reads the OpenPGP and S/MIME signatures a message carries
// on its content, and tells what each is worth to someone who receives it.
//
// It answers facts and knows nothing of the report: what they call for is
// the caller's to say.
package msgsign

import (
	"time"

	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// Format is the standard a signature or an encryption follows.
type Format string

const (
	PGP   Format = "pgp"
	SMIME Format = "smime"
)

// Structure is how a signature is attached to what it signs.
type Structure string

const (
	// StructureMultipart is multipart/signed: readable by any client.
	StructureMultipart Structure = "multipart_signed"
	// StructureOpaque is an S/MIME signature wrapping the content.
	StructureOpaque Structure = "opaque"
	// StructureInline is an OpenPGP cleartext signature inside a text part.
	StructureInline Structure = "inline"
	// StructureFile is an OpenPGP signature of one attached file.
	StructureFile Structure = "attached_file"
)

// Status is what became of the signature itself. Who made it is another
// question, which the signer and the problems answer.
type Status string

const (
	// StatusNotChecked: nobody looked.
	StatusNotChecked Status = "not_checked"
)

// Code names something wrong with a signature, for the caller to explain.
type Code string

const (
	// CodeMalformed: the structure is not the one the standard describes.
	CodeMalformed Code = "malformed"
	// CodeNot7Bit: the signed part holds bytes a relay may re-encode.
	CodeNot7Bit Code = "not_7bit"
	// CodePartial: something the reader sees is outside the signature.
	CodePartial Code = "partial"
	// CodeInline: cleartext signatures cover neither the headers of the part
	// nor the attachments, and many clients show them as text.
	CodeInline Code = "inline"
)

// Problem is one thing wrong with a signature. Detail completes the sentence
// the caller makes of Code.
type Problem struct {
	Code   Code
	Detail string
}

// Signature is one signature found on the content of a message.
type Signature struct {
	Format    Format
	Structure Structure
	Status    Status

	// File is the attached file a StructureFile signature is about, empty
	// when no attachment bears the matching name.
	File string

	// SignedAt is when the signer claims to have signed.
	SignedAt time.Time

	Problems []Problem

	// signed is what the signature covers as it arrived, data the signature
	// itself with its transfer encoding undone.
	signed, data []byte
}

func (s *Signature) problem(code Code, detail string) {
	s.Problems = append(s.Problems, Problem{Code: code, Detail: detail})
}

// Result is everything found about the content of one message.
type Result struct {
	Signatures []*Signature

	// Encrypted is the format of the encryption, empty when there is none.
	Encrypted Format

	// Unreadable is set when nothing of the body can be read without a key we
	// do not have: there is no content to judge.
	Unreadable bool

	// View is the message as its recipient reads it once the signatures are
	// opened: wrapped content in place of its envelope, signature files left
	// out. Its headers and Raw remain those of the message. It is the message
	// itself when there was nothing to open.
	View *mailmsg.Message
}
