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
	"crypto/x509"
	"os"
	"slices"
	"strings"
	"testing"

	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

func testVerifier(t *testing.T) *Verifier {
	t.Helper()
	roots, err := LoadRoots("testdata/root.pem")
	if err != nil {
		t.Fatal(err)
	}
	return &Verifier{Roots: roots}
}

func verifyRaw(t *testing.T, v *Verifier, raw []byte) *Signature {
	t.Helper()
	r := v.Verify(context.Background(), parse(t, raw))
	if len(r.Signatures) != 1 {
		t.Fatalf("got %d signatures", len(r.Signatures))
	}
	return r.Signatures[0]
}

// verdicts is what each fixture is worth, structural problems included.
var verdicts = []struct {
	file     string
	status   Status
	problems []Code
}{
	{"pgp-autocrypt.eml", StatusValid, nil},
	{"pgp-attached-key.eml", StatusValid, nil},
	{"pgp-nokey.eml", StatusUnverifiable, []Code{CodeNoKey}},
	{"pgp-sha1.eml", StatusValid, []Code{CodeWeak}},
	{"pgp-micalg.eml", StatusValid, []Code{CodeMalformed}},
	{"pgp-8bit.eml", StatusValid, []Code{CodeNot7Bit}},
	{"pgp-list-footer.eml", StatusValid, []Code{CodePartial}},
	{"pgp-inline.eml", StatusValid, []Code{CodeInline}},
	{"pgp-file-asc.eml", StatusValid, nil},
	{"pgp-file-sig.eml", StatusValid, nil},
	{"pgp-expired-key.eml", StatusValid, []Code{CodeKeyExpired}},
	{"pgp-revoked-key.eml", StatusValid, []Code{CodeKeyRevoked}},
	{"pgp-other-address.eml", StatusValid, []Code{CodeIdentity}},
	{"smime-rsa.eml", StatusValid, nil},
	{"smime-pss.eml", StatusValid, nil},
	{"smime-ecdsa.eml", StatusValid, nil},
	{"smime-opaque.eml", StatusValid, nil},
	{"smime-opaque-ber.eml", StatusValid, nil},
	{"smime-keyid.eml", StatusUnsupported, []Code{CodeUnsupported}},
	{"smime-opaque-keyid.eml", StatusUnsupported, []Code{CodeUnsupported}},
	{"smime-self-signed.eml", StatusValid, []Code{CodeUntrusted}},
	{"smime-no-intermediate.eml", StatusValid, []Code{CodeUntrusted}},
	{"smime-server-cert.eml", StatusValid, []Code{CodeUsage}},
	{"smime-other-address.eml", StatusValid, []Code{CodeIdentity}},
	{"smime-expired.eml", StatusValid, []Code{CodeKeyExpired}},
}

func TestVerify(t *testing.T) {
	v := testVerifier(t)
	for _, tc := range verdicts {
		raw := load(t, tc.file)
		for ending, raw := range map[string][]byte{
			"crlf": raw,
			"lf":   bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")),
		} {
			t.Run(tc.file+"/"+ending, func(t *testing.T) {
				s := verifyRaw(t, v, raw)
				if s.Status != tc.status || !slices.Equal(codes(s), tc.problems) {
					t.Errorf("got %s %v, want %s %v", s.Status, s.Problems, tc.status, tc.problems)
				}
			})
		}
	}
}

func TestVerifySigner(t *testing.T) {
	s := verifyRaw(t, testVerifier(t), load(t, "pgp-autocrypt.eml"))
	if s.Signer.Name != "Alice" || !slices.Equal(s.Signer.Addresses, []string{"alice@example.com"}) ||
		s.Signer.Algorithm != "RSA 2048" || s.Signer.Source != SourceAutocrypt || s.Hash != "SHA-512" || s.SignedAt.IsZero() {
		t.Errorf("got %+v, hash %s", s.Signer, s.Hash)
	}

	s = verifyRaw(t, testVerifier(t), load(t, "smime-rsa.eml"))
	if s.Signer.Name != "Alice Example" || !slices.Equal(s.Signer.Addresses, []string{"alice@example.com"}) ||
		s.Signer.Issuer != "Test Mail CA" || s.Signer.Trusted == nil || !*s.Signer.Trusted {
		t.Errorf("got %+v", s.Signer)
	}
}

// Altered content is the one thing called invalid, wherever the change is.
func TestVerifyAltered(t *testing.T) {
	v := testVerifier(t)
	for _, tc := range verdicts {
		if tc.status != StatusValid || strings.HasPrefix(tc.file, "pgp-file") || strings.Contains(tc.file, "opaque") {
			continue
		}
		for name, change := range map[string][2]string{
			"body":       {"Hello,", "Hallo,"},
			"whitespace": {"Hello,", "Hello, x"},
			"header":     {"charset=utf-8\r\nContent-Transfer", "charset=UTF-8\r\nContent-Transfer"},
		} {
			if name == "header" && !bytes.Contains(load(t, tc.file), []byte(change[0])) {
				continue
			}
			raw := bytes.Replace(load(t, tc.file), []byte(change[0]), []byte(change[1]), 1)
			if s := verifyRaw(t, v, raw); s.Status != StatusInvalid {
				t.Errorf("%s with its %s altered: got %s %v", tc.file, name, s.Status, s.Problems)
			}
		}
	}
}

func TestVerifyAlteredOpaque(t *testing.T) {
	r := Detect(parse(t, load(t, "smime-opaque.eml")))
	s := r.Signatures[0]
	s.signed = bytes.Replace(s.signed, []byte("Hello"), []byte("Hallo"), 1)
	testVerifier(t).checkSMIME(s)
	if s.Status != StatusInvalid {
		t.Errorf("got %s", s.Status)
	}
}

// A message cut short is not a message altered.
func TestVerifyTruncated(t *testing.T) {
	raw := bytes.Replace(load(t, "pgp-autocrypt.eml"), []byte("Alice\r\n\r\n--sig"), []byte("\r\n--sig"), 1)
	raw = bytes.TrimSuffix(raw, []byte("--sig--\r\n"))
	if s := verifyRaw(t, testVerifier(t), raw); s.Status != StatusUnverifiable {
		t.Errorf("got %s %v", s.Status, s.Problems)
	}
}

func TestVerifyAlteredFile(t *testing.T) {
	raw := bytes.Replace(load(t, "pgp-file-asc.eml"), []byte("AAECAwQF"), []byte("AAECAwQG"), 1)
	s := verifyRaw(t, testVerifier(t), raw)
	if s.Status != StatusUnverifiable || !slices.Equal(codes(s), []Code{CodeFile}) {
		t.Errorf("got %s %v", s.Status, s.Problems)
	}
}

func TestVerifyWithoutRoots(t *testing.T) {
	s := verifyRaw(t, &Verifier{}, load(t, "smime-self-signed.eml"))
	if s.Status != StatusValid || len(s.Problems) != 0 || s.Signer.Trusted != nil {
		t.Errorf("got %s %v, trusted %v", s.Status, s.Problems, s.Signer.Trusted)
	}
}

func TestLoadRoots(t *testing.T) {
	embedded, err := LoadRoots("")
	if err != nil || embedded.Equal(x509.NewCertPool()) {
		t.Fatalf("embedded roots: %v", err)
	}
	if pool, err := LoadRoots(DisableRoots); pool != nil || err != nil {
		t.Errorf("none: got %v, %v", pool, err)
	}
	if _, err := LoadRoots("testdata/generate.py"); err == nil {
		t.Error("a file without certificates was accepted")
	}
}

func FuzzVerify(f *testing.F) {
	for _, tc := range verdicts {
		raw, _ := os.ReadFile("testdata/" + tc.file)
		f.Add(raw)
	}
	v := &Verifier{Roots: x509.NewCertPool()}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if msg, err := mailmsg.Parse(raw); err == nil {
			v.Verify(context.Background(), msg)
		}
	})
}
