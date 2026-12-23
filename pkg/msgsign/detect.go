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
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"

	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// maxSignatures bounds how many signatures of one message are looked at. A
// message has one, or two when a list or a gateway signs again.
const maxSignatures = 8

const (
	armorSigned    = "-----BEGIN PGP SIGNED MESSAGE-----"
	armorMessage   = "-----BEGIN PGP MESSAGE-----"
	armorSignature = "-----BEGIN PGP SIGNATURE-----"
)

// edit is one change to make to the parts of a message to get its View.
type edit struct {
	path []int
	with []mailmsg.Part
}

type detector struct {
	result     *Result
	edits      []edit
	incomplete bool
	unopened   bool
	leaves     []*mailmsg.RawEntity
}

// Detect finds the signatures and the encryption of a message, without
// checking any signature.
func Detect(email *mailmsg.Message) *Result {
	d := &detector{result: &Result{View: email}}
	root := email.RawTree()
	d.walk(&root, false)
	d.detachedFiles()

	if len(d.edits) > 0 || d.incomplete {
		view := *email
		view.BodyIncomplete = email.BodyIncomplete || d.incomplete
		// Last ones first: removing a part moves those that follow it.
		slices.SortFunc(d.edits, func(a, b edit) int { return slices.Compare(b.path, a.path) })
		for _, e := range d.edits {
			view.Parts = mailmsg.ReplacePart(view.Parts, e.path, e.with)
		}
		d.result.View = &view
	}

	if d.result.Encrypted != "" || d.unopened {
		view := d.result.View
		d.result.Unreadable = len(view.GetTextParts()) == 0 && len(view.GetHTMLParts()) == 0
	}

	return d.result
}

func (d *detector) add(s *Signature) *Signature {
	s.Status = StatusNotChecked
	if len(d.result.Signatures) < maxSignatures {
		d.result.Signatures = append(d.result.Signatures, s)
	}

	return s
}

// walk reads one entity. outside says that something the reader sees sits
// beside it, out of reach of a signature it would carry.
func (d *detector) walk(e *mailmsg.RawEntity, outside bool) {
	switch e.MediaType {
	case "multipart/signed":
		d.multipartSigned(e, outside)
		return
	case "multipart/encrypted":
		if d.multipartEncrypted(e) {
			return
		}
	case "application/pkcs7-mime", "application/x-pkcs7-mime":
		if d.cmsEnvelope(e, outside) {
			return
		}
	case "application/octet-stream":
		// Gateways that do not know S/MIME rename the type; the file name is
		// what is left to go by (RFC 8551 section 3.2.1).
		if strings.EqualFold(path.Ext(e.Filename), ".p7m") && d.cmsEnvelope(e, outside) {
			return
		}
	}

	if len(e.Children) > 0 {
		for i := range e.Children {
			d.walk(&e.Children[i], outside || hasVisibleSibling(e.Children, i))
		}
		return
	}

	if e.IsText && e.Disposition != "attachment" && d.inline(e) {
		return
	}
	d.leaves = append(d.leaves, e)
}

// hasVisibleSibling tells whether a part other than the i-th one shows
// something.
func hasVisibleSibling(children []mailmsg.RawEntity, i int) bool {
	for j := range children {
		if j != i && (len(children[j].Children) > 0 || len(bytes.TrimSpace(children[j].RawBody)) > 0) {
			return true
		}
	}

	return false
}

const outsideDetail = "other parts of the message are not covered by the signature"

func signatureFormat(mediaType string) Format {
	switch strings.ToLower(mediaType) {
	case "application/pgp-signature":
		return PGP
	case "application/pkcs7-signature", "application/x-pkcs7-signature":
		return SMIME
	}

	return ""
}

func (d *detector) multipartSigned(e *mailmsg.RawEntity, outside bool) {
	protocol := e.Params["protocol"]
	format := signatureFormat(protocol)
	if format == "" && len(e.Children) > 1 {
		format = signatureFormat(e.Children[1].MediaType)
	}
	if format == "" {
		// Signed with something else altogether: nothing to say about it.
		for i := range e.Children {
			d.walk(&e.Children[i], outside)
		}
		return
	}

	s := d.add(&Signature{Format: format, Structure: StructureMultipart})
	if outside {
		s.problem(CodePartial, outsideDetail)
	}

	switch {
	case protocol == "":
		s.problem(CodeMalformed, "the Content-Type of the message has no protocol parameter")
	case signatureFormat(protocol) == "":
		s.problem(CodeMalformed, fmt.Sprintf("the protocol parameter is %q", protocol))
	}

	if len(e.Children) != 2 {
		s.problem(CodeMalformed, fmt.Sprintf("a signed message is made of two parts, its content and the signature, but this one has %d", len(e.Children)))
	}
	if len(e.Children) == 0 {
		return
	}

	s.signed = e.Children[0].Raw
	s.micalg = e.Params["micalg"]
	if slices.ContainsFunc(s.signed, func(b byte) bool { return b >= 0x80 }) {
		s.problem(CodeNot7Bit, "")
	}

	if len(e.Children) > 1 {
		sig := &e.Children[1]
		if signatureFormat(sig.MediaType) != format {
			s.problem(CodeMalformed, fmt.Sprintf("the signature is declared as %s", sig.MediaType))
		}
		s.data = sig.Payload()
		if isSignature(format, s.data) {
			d.edits = append(d.edits, edit{path: sig.Path})
		} else {
			s.problem(CodeMalformed, "the signature part holds no signature")
			s.data = nil
			d.leaves = append(d.leaves, sig)
		}
	}

	d.walk(&e.Children[0], outside)
	for i := 2; i < len(e.Children); i++ {
		d.walk(&e.Children[i], outside)
	}
}

// isSignature tells whether data is what a signature part should hold, so that
// a file merely declared as one is still looked at as an attachment.
func isSignature(format Format, data []byte) bool {
	if format == SMIME {
		return isSignedData(data)
	}

	return pgpPacketTag(dearmor(data)) == 2
}

// dearmor undoes the ASCII armor of data, or returns it as it is.
func dearmor(data []byte) []byte {
	if block, err := armor.Decode(bytes.NewReader(data)); err == nil {
		if binary, err := io.ReadAll(block.Body); err == nil {
			return binary
		}
	}

	return data
}

// pgpPacketTag returns the type of the packet data starts with, 0 when it is
// no OpenPGP packet (RFC 9580 section 4.2).
func pgpPacketTag(data []byte) byte {
	switch {
	case len(data) < 2 || data[0]&0x80 == 0:
		return 0
	case data[0]&0x40 != 0:
		return data[0] & 0x3F
	default:
		return data[0] >> 2 & 0x0F
	}
}

// isPGPEncrypted tells whether data opens with a session key or an encrypted
// data packet.
func isPGPEncrypted(data []byte) bool {
	switch pgpPacketTag(dearmor(data)) {
	case 1, 3, 9, 18, 20:
		return true
	}

	return false
}

func (d *detector) multipartEncrypted(e *mailmsg.RawEntity) bool {
	if len(e.Children) < 2 || !isPGPEncrypted(e.Children[1].Payload()) {
		return false
	}
	d.result.Encrypted = PGP
	d.edits = append(d.edits, edit{path: e.Children[0].Path}, edit{path: e.Children[1].Path})

	return true
}

func (d *detector) cmsEnvelope(e *mailmsg.RawEntity, outside bool) bool {
	data := e.Payload()
	if isEnvelopedData(data) {
		d.result.Encrypted = SMIME
		d.edits = append(d.edits, edit{path: e.Path})
		return true
	}
	if !isSignedData(data) || strings.EqualFold(e.Params["smime-type"], "certs-only") {
		return false
	}

	s := d.add(&Signature{Format: SMIME, Structure: StructureOpaque, data: data})
	if outside {
		s.problem(CodePartial, outsideDetail)
	}

	content, err := signedContent(data)
	if err != nil {
		s.problem(CodeMalformed, err.Error())
		d.unopened = true
		return true
	}
	s.signed = content

	inner, err := mailmsg.Parse(content)
	if err != nil {
		s.problem(CodeMalformed, "the signed content is not a message part")
		d.unopened = true
		return true
	}
	d.incomplete = d.incomplete || inner.BodyIncomplete
	d.edits = append(d.edits, edit{path: e.Path, with: inner.Parts})

	return true
}

// inline looks for OpenPGP armor in a text part.
func (d *detector) inline(e *mailmsg.RawEntity) bool {
	if !bytes.Contains(e.RawBody, []byte("BEGIN PGP ")) {
		return false
	}
	text := e.Payload()

	if trimmed := bytes.TrimSpace(text); bytes.HasPrefix(trimmed, []byte(armorMessage)) && isPGPEncrypted(trimmed) {
		d.result.Encrypted = PGP
		d.edits = append(d.edits, edit{path: e.Path})
		return true
	}

	start := bytes.Index(text, []byte(armorSigned))
	if start < 0 {
		return false
	}
	block, rest := clearsign.Decode(text[start:])
	if block == nil {
		return false
	}

	s := d.add(&Signature{Format: PGP, Structure: StructureInline, signed: text[start : len(text)-len(rest)]})
	s.problem(CodeInline, "")
	if len(bytes.TrimSpace(text[:start])) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		s.problem(CodePartial, "the text goes on outside the signed block")
	}

	return true
}

// detachedFiles pairs the OpenPGP signatures attached as files with the file
// each is named after.
func (d *detector) detachedFiles() {
	for _, leaf := range d.leaves {
		ext := strings.ToLower(path.Ext(leaf.Filename))
		if leaf.MediaType != "application/pgp-signature" && ext != ".asc" && ext != ".sig" {
			continue
		}
		data := leaf.Payload()
		if !bytes.Contains(data, []byte(armorSignature)) && ext == ".asc" || !isSignature(PGP, data) {
			continue
		}

		s := d.add(&Signature{Format: PGP, Structure: StructureFile, data: data})
		signed := strings.TrimSuffix(leaf.Filename, path.Ext(leaf.Filename))
		for _, other := range d.leaves {
			if other != leaf && signed != "" && other.Filename == signed {
				s.File, s.signed = signed, other.Payload()
				break
			}
		}
		d.edits = append(d.edits, edit{path: leaf.Path})
	}
}
