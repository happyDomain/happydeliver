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
	"slices"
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
	// StatusValid: the content is what the signer signed.
	StatusValid Status = "valid"
	// StatusInvalid: the content, or the signature, was altered. Nothing else
	// gets this status: a sender must not be told their message is broken for
	// something we could not find or do not support.
	StatusInvalid Status = "invalid"
	// StatusUnverifiable: something is missing to tell, usually the key.
	StatusUnverifiable Status = "unverifiable"
	// StatusUnsupported: the signature is made in a way we cannot check.
	StatusUnsupported Status = "unsupported"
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

	// CodeUnsupported: Detail says what we do not support.
	CodeUnsupported Code = "unsupported"
	// CodeNoKey: the key of the signer was not found.
	CodeNoKey Code = "no_key"
	// CodeTruncated: the message arrived incomplete.
	CodeTruncated Code = "truncated"
	// CodeFile: the file the signature is about is missing, or not as signed.
	CodeFile Code = "file"
	// CodeKeyRejected: the key verifies the signature but may not sign.
	CodeKeyRejected Code = "key_rejected"

	// CodeSignatureExpired: the signer limited its signature in time.
	CodeSignatureExpired Code = "signature_expired"
	// CodeKeyExpired: the key or the certificate is past its validity.
	CodeKeyExpired Code = "key_expired"
	// CodeKeyRevoked: the signer withdrew the key.
	CodeKeyRevoked Code = "key_revoked"
	// CodeWeak: Detail names the weak algorithm or key size.
	CodeWeak Code = "weak"
	// CodeUntrusted: no recognised authority stands behind the certificate.
	CodeUntrusted Code = "untrusted"
	// CodeUsage: the certificate is not meant for email.
	CodeUsage Code = "usage"
	// CodeIdentity: the signer is not the address of the From header.
	CodeIdentity Code = "identity"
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

	// Signer is who made the signature, nil until its key is found.
	Signer *Signer

	// KeyID identifies the OpenPGP key that signed, known without the key: its
	// fingerprint, or its 64-bit ID for older signatures.
	KeyID string

	// Hash is the digest algorithm, as "SHA-256".
	Hash string

	// micalg is the digest algorithm the Content-Type header announces.
	micalg string

	// signed is what the signature covers as it arrived, data the signature
	// itself with its transfer encoding undone.
	signed, data []byte
}

// KeySource is where the key of the signer was found.
type KeySource string

const (
	// SourceCertificate: the S/MIME signature carries it.
	SourceCertificate KeySource = "certificate"
	// SourceAttached: a part of the message.
	SourceAttached KeySource = "attached"
	// SourceAutocrypt: the Autocrypt header of the message.
	SourceAutocrypt KeySource = "autocrypt"
)

// Signer is who a key or a certificate says it belongs to.
type Signer struct {
	Name string
	// Addresses are the email addresses the key names.
	Addresses []string
	// Fingerprint is that of the primary OpenPGP key, or the SHA-256 of the
	// certificate, in upper case hexadecimal.
	Fingerprint string
	// Algorithm is the kind and size of the key, as "RSA 2048".
	Algorithm string
	Source    KeySource

	// Issuer, NotBefore and NotAfter are those of a certificate.
	Issuer              string
	NotBefore, NotAfter time.Time

	// Trusted tells whether a recognised authority issued the certificate. Nil
	// means nobody looked, or that it is an OpenPGP key.
	Trusted *bool
}

func (s *Signature) problem(code Code, detail string) {
	s.Problems = append(s.Problems, Problem{Code: code, Detail: detail})
}

// Result is everything found about the content of one message.
type Result struct {
	Signatures []*Signature

	// Publication is where the OpenPGP key of the author was looked for, nil
	// when it was not.
	Publication *Publication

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

// Broken tells whether a signature of the message does not match its content.
func (r *Result) Broken() bool {
	return slices.ContainsFunc(r.Signatures, func(s *Signature) bool { return s.Status == StatusInvalid })
}
