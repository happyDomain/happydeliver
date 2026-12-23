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
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// Verifier checks the signatures Detect finds.
type Verifier struct {
	// Roots are the authorities recognised for S/MIME. Nil leaves the issuers
	// unexamined.
	Roots *x509.CertPool

	// Directory finds the published OpenPGP keys. Nil keeps to those the
	// message carries.
	Directory *Directory

	// Now tells the time, time.Now when nil.
	Now func() time.Time
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}

	return time.Now()
}

// Verify detects the signatures of a message and checks each of them.
func (v *Verifier) Verify(ctx context.Context, email *mailmsg.Message) *Result {
	result := Detect(email)

	var keys *keyring
	for _, s := range result.Signatures {
		if s.data == nil && s.Structure != StructureInline {
			s.Status = StatusUnverifiable
			continue
		}
		if s.Format == PGP && keys == nil {
			keys = messageKeys(email)
			if v.Directory != nil {
				v.publishedKeys(ctx, email, result, keys)
			}
		}
		v.check(ctx, s, keys)
		if s.Status == StatusInvalid && (email.BodyIncomplete || result.View.BodyIncomplete) {
			// What is missing explains it, and says nothing of what was sent.
			s.Status = StatusUnverifiable
			s.problem(CodeTruncated, "")
		}
		s.checkMicalg()
		s.checkIdentity(email)
	}

	return result
}

// publishedKeys adds to keys, ahead of them, those published for the author of
// the message: a key somebody looked up says more than one brought along.
func (v *Verifier) publishedKeys(ctx context.Context, email *mailmsg.Message, result *Result, keys *keyring) {
	// What the message is signed with, or failing that one of its files.
	var signature *packet.Signature
	message := false
	for _, s := range result.Signatures {
		if s.Format != PGP || message {
			continue
		}
		sig := s.issuer()
		if sig == nil {
			continue
		}
		if s.Structure != StructureFile {
			signature, message = sig, true
		} else if signature == nil {
			signature = sig
		}
	}
	if signature == nil {
		return
	}

	publication := v.Directory.publication(ctx, email, signature)
	if publication == nil {
		return
	}
	var published []foundKey
	for _, l := range publication.Lookups {
		published = append(published, l.ring.keys...)
	}
	keys.keys = append(published, keys.keys...)

	// The author did not have to make the signature of a file they forward.
	if message {
		result.Publication = publication
	}
}

// issuer reads the signature for the key it names, nil when it cannot.
func (s *Signature) issuer() (sig *packet.Signature) {
	defer func() {
		if recover() != nil {
			sig = nil
		}
	}()
	_, data, err := s.pgpParts()
	if err != nil {
		return nil
	}
	sig, _ = readSignature(data, &keyring{})

	return sig
}

// check verifies one signature. The libraries parse what anybody may send
// us: one that panics has met something it does not support.
func (v *Verifier) check(ctx context.Context, s *Signature, keys *keyring) {
	defer func() {
		if r := recover(); r != nil {
			s.unsupported("it could not be read")
		}
	}()

	if s.Format == SMIME {
		v.checkSMIME(s)
	} else {
		v.checkPGP(ctx, s, keys)
	}
}

func (s *Signature) unsupported(detail string) {
	s.Status = StatusUnsupported
	s.problem(CodeUnsupported, detail)
}

// canonical returns data with its line breaks as CRLF, the form signatures
// are computed on (RFC 1847 section 2.1). A message stored or uploaded with
// bare LFs has lost it.
func canonical(data []byte) []byte {
	bare := 0
	for i, b := range data {
		if b == '\n' && (i == 0 || data[i-1] != '\r') {
			bare++
		}
	}
	if bare == 0 {
		return data
	}

	out := make([]byte, 0, len(data)+bare)
	for i, b := range data {
		if b == '\n' && (i == 0 || data[i-1] != '\r') {
			out = append(out, '\r')
		}
		out = append(out, b)
	}

	return out
}

// isWeakHash tells whether collisions are practical for h.
func isWeakHash(h crypto.Hash) bool {
	return h == crypto.MD5 || h == crypto.SHA1 || h == crypto.RIPEMD160
}

func (s *Signature) setHash(h crypto.Hash) {
	s.Hash = h.String()
	if isWeakHash(h) {
		s.problem(CodeWeak, s.Hash)
	}
}

// checkMicalg compares the digest the header announces with the one used: a
// client that reads the message as a stream relies on the first.
func (s *Signature) checkMicalg() {
	plain := func(name string) string {
		name = strings.ToLower(strings.TrimSpace(name))
		return strings.ReplaceAll(strings.TrimPrefix(name, "pgp-"), "-", "")
	}
	if s.micalg == "" || s.Hash == "" {
		return
	}
	for name := range strings.SplitSeq(s.micalg, ",") {
		if plain(name) == plain(s.Hash) {
			return
		}
	}
	s.problem(CodeMalformed, fmt.Sprintf("the micalg parameter announces %s but the signature uses %s", s.micalg, s.Hash))
}

// checkIdentity compares the addresses of the signer with the author of the
// message. A signature of a file does not claim to come from the author.
func (s *Signature) checkIdentity(email *mailmsg.Message) {
	if s.Signer == nil || s.Structure == StructureFile || email.From == nil {
		return
	}
	for _, address := range s.Signer.Addresses {
		if strings.EqualFold(address, email.From.Address) {
			return
		}
	}

	detail := "it names no address"
	if len(s.Signer.Addresses) > 0 {
		detail = "it names " + strings.Join(s.Signer.Addresses, ", ")
	}
	s.problem(CodeIdentity, detail)
}

// fileForms are the ways the content of an attached file may have been signed:
// a text file changes line endings when it is sent.
func fileForms(data []byte) [][]byte {
	return [][]byte{data, bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), canonical(data)}
}
