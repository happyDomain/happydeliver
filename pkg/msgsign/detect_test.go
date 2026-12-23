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
	"os"
	"slices"
	"strings"
	"testing"

	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

func load(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parse(t *testing.T, raw []byte) *mailmsg.Message {
	t.Helper()
	msg, err := mailmsg.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func codes(s *Signature) (list []Code) {
	for _, p := range s.Problems {
		list = append(list, p.Code)
	}
	return list
}

func TestDetect(t *testing.T) {
	for _, tc := range []struct {
		file        string
		format      Format
		structure   Structure
		problems    []Code
		attachments int
	}{
		{"pgp-autocrypt.eml", PGP, StructureMultipart, nil, 0},
		{"pgp-attached-key.eml", PGP, StructureMultipart, nil, 1},
		{"pgp-8bit.eml", PGP, StructureMultipart, []Code{CodeNot7Bit}, 0},
		{"pgp-list-footer.eml", PGP, StructureMultipart, []Code{CodePartial}, 0},
		{"pgp-inline.eml", PGP, StructureInline, []Code{CodeInline}, 0},
		{"pgp-file-asc.eml", PGP, StructureFile, nil, 1},
		{"pgp-file-sig.eml", PGP, StructureFile, nil, 1},
		{"smime-rsa.eml", SMIME, StructureMultipart, nil, 0},
		{"smime-keyid.eml", SMIME, StructureMultipart, nil, 0},
		{"smime-opaque.eml", SMIME, StructureOpaque, nil, 0},
		{"smime-opaque-ber.eml", SMIME, StructureOpaque, nil, 0},
		{"smime-opaque-keyid.eml", SMIME, StructureOpaque, nil, 0},
	} {
		t.Run(tc.file, func(t *testing.T) {
			msg := parse(t, load(t, tc.file))
			r := Detect(msg)
			if len(r.Signatures) != 1 || r.Encrypted != "" || r.Unreadable {
				t.Fatalf("got %d signatures, encrypted %q, unreadable %v", len(r.Signatures), r.Encrypted, r.Unreadable)
			}
			s := r.Signatures[0]
			if s.Format != tc.format || s.Structure != tc.structure {
				t.Errorf("got %s %s, want %s %s", s.Format, s.Structure, tc.format, tc.structure)
			}
			if !slices.Equal(codes(s), tc.problems) {
				t.Errorf("got problems %v, want %v", s.Problems, tc.problems)
			}
			if got := len(r.View.GetAttachments()); got != tc.attachments {
				t.Errorf("the view has %d attachments, want %d", got, tc.attachments)
			}
			text := r.View.GetTextParts()
			if len(text) == 0 || !strings.Contains(text[0].Content, "Hello,") {
				t.Error("the view does not show the text of the message")
			}
		})
	}
}

func TestDetectChunkedContent(t *testing.T) {
	r := Detect(parse(t, load(t, "smime-opaque-ber.eml")))
	if text := r.View.GetTextParts()[0].Content; !strings.Contains(text, "Line 399 ") {
		t.Errorf("only %d bytes of the wrapped content were read", len(text))
	}
}

func TestDetectEncrypted(t *testing.T) {
	for file, format := range map[string]Format{
		"pgp-encrypted.eml":        PGP,
		"pgp-inline-encrypted.eml": PGP,
		"smime-encrypted.eml":      SMIME,
	} {
		r := Detect(parse(t, load(t, file)))
		if r.Encrypted != format || !r.Unreadable || len(r.Signatures) != 0 {
			t.Errorf("%s: got %q, unreadable %v, %d signatures", file, r.Encrypted, r.Unreadable, len(r.Signatures))
		}
		if n := len(r.View.GetAttachments()); n != 0 {
			t.Errorf("%s: %d attachments left", file, n)
		}
	}
}

// A file that only claims to be a signature must stay in view of the
// attachment checks.
func TestDetectDisguisedSignature(t *testing.T) {
	raw := "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=b\n\n" +
		"--b\n\nhi\n--b\nContent-Type: application/pgp-signature; name=signature.asc\n\nMZ\x90\x00\x03\n--b--\n"
	r := Detect(parse(t, []byte(raw)))
	if !slices.Contains(codes(r.Signatures[0]), CodeMalformed) || len(r.View.GetAttachments()) != 1 {
		t.Errorf("got problems %v and %d attachments", r.Signatures[0].Problems, len(r.View.GetAttachments()))
	}
}

func TestDetectNothing(t *testing.T) {
	msg := parse(t, []byte("Content-Type: text/plain\n\n> -----BEGIN PGP SIGNED MESSAGE-----\n> quoted\n"))
	r := Detect(msg)
	if len(r.Signatures) != 0 || r.View != msg {
		t.Errorf("found %d signatures in a message quoting one", len(r.Signatures))
	}
}

func FuzzDetect(f *testing.F) {
	entries, err := os.ReadDir("testdata")
	if err != nil {
		f.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".eml") {
			raw, _ := os.ReadFile("testdata/" + entry.Name())
			f.Add(raw)
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if msg, err := mailmsg.Parse(bytes.Clone(raw)); err == nil {
			Detect(msg)
		}
	})
}
