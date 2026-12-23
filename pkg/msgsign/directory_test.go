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
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/miekg/dns"

	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// web answers for every host, by URL without its query.
type web map[string]func() (*http.Response, error)

func (w web) RoundTrip(r *http.Request) (*http.Response, error) {
	at := *r.URL
	at.RawQuery = ""
	if answer, ok := w[at.String()]; ok {
		return answer()
	}
	if answer, ok := w[r.URL.Host]; ok {
		return answer()
	}
	return nil, &net.DNSError{Err: "no such host", Name: r.URL.Host, IsNotFound: true}
}

func page(status int, body []byte) func() (*http.Response, error) {
	return func() (*http.Response, error) {
		recorder := httptest.NewRecorder()
		recorder.WriteHeader(status)
		recorder.Write(body)
		return recorder.Result(), nil
	}
}

type zone func(name string) (*dns.Msg, error)

func (z zone) Query(_ context.Context, name string, _ uint16, _ bool) (*dns.Msg, error) {
	return z(name)
}

func record(key []byte, authenticated, signed bool) zone {
	return func(string) (*dns.Msg, error) {
		msg := &dns.Msg{}
		msg.AuthenticatedData = authenticated
		msg.Answer = []dns.RR{&dns.OPENPGPKEY{PublicKey: base64.StdEncoding.EncodeToString(key)}}
		if signed {
			msg.Answer = append(msg.Answer, &dns.RRSIG{})
		}
		return msg, nil
	}
}

func armorKey(t *testing.T, key []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := armor.Encode(&out, "PGP PUBLIC KEY BLOCK", nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(key)
	w.Close()
	return out.Bytes()
}

const (
	advanced = "https://openpgpkey.example.com/.well-known/openpgpkey/example.com/hu/kei1q4tipxxu1yj79k9kfukdhfy631xe"
	direct   = "https://example.com/.well-known/openpgpkey/hu/kei1q4tipxxu1yj79k9kfukdhfy631xe"
)

// The names of alice@example.com, the first as gpg-wks-client computes it.
func TestLocations(t *testing.T) {
	a, d := wkdURLs("Alice", "example.com")
	if a != advanced+"?l=Alice" || d != direct+"?l=Alice" {
		t.Errorf("got %s and %s", a, d)
	}
	// The example of RFC 7929 section 2.1.
	if got := dnsName("hugh", "example.com"); got != "c93f1e400f26708f98cb19d936620da35eec8f72e57f9eec01c1afd6._openpgpkey.example.com" {
		t.Errorf("got %s", got)
	}
}

func TestPublication(t *testing.T) {
	alice, mallory := load(t, "alice.pgp"), load(t, "mallory.pgp")
	armored := armorKey(t, alice)
	unreachable := func() (*http.Response, error) { return nil, errors.New("connection refused") }

	for name, tc := range map[string]struct {
		web      web
		dns      zone
		status   LookupStatus
		location string
		problems []Code
		verdict  Status
	}{
		"advanced":            {web: web{advanced: page(200, alice)}, status: LookupFound, location: advanced, verdict: StatusValid},
		"direct":              {web: web{direct: page(200, alice)}, status: LookupFound, location: direct, verdict: StatusValid},
		"armored":             {web: web{direct: page(200, armored)}, status: LookupFound, location: direct, problems: []Code{CodeUnusable}, verdict: StatusValid},
		"another key":         {web: web{direct: page(200, mallory)}, status: LookupOther, location: direct, verdict: StatusUnverifiable},
		"not a key":           {web: web{direct: page(200, []byte("\x00\x01\x02"))}, status: LookupOther, location: direct, problems: []Code{CodeUnusable}, verdict: StatusUnverifiable},
		"home page":           {web: web{direct: page(200, []byte("<!DOCTYPE html><p>Hi"))}, status: LookupAbsent, location: direct, verdict: StatusUnverifiable},
		"not found":           {web: web{direct: page(404, nil)}, status: LookupAbsent, location: direct, verdict: StatusUnverifiable},
		"no host":             {web: web{}, status: LookupAbsent, location: direct, verdict: StatusUnverifiable},
		"server error":        {web: web{direct: page(503, nil)}, status: LookupFailed, location: direct, verdict: StatusUnverifiable},
		"unreachable":         {web: web{direct: unreachable}, status: LookupFailed, location: direct, verdict: StatusUnverifiable},
		"advanced only fails": {web: web{"openpgpkey.example.com": unreachable, direct: page(200, alice)}, status: LookupFailed, location: advanced, verdict: StatusUnverifiable},
		"too large":           {web: web{direct: page(200, make([]byte, maxKeySize+1))}, status: LookupOther, location: direct, problems: []Code{CodeUnusable}, verdict: StatusUnverifiable},
		"dns":                 {dns: record(alice, true, true), status: LookupFound, verdict: StatusValid},
		"dns without dnssec":  {dns: record(alice, false, false), status: LookupOther, problems: []Code{CodeUnusable}, verdict: StatusUnverifiable},
		"dns not validated":   {dns: record(alice, false, true), status: LookupFailed, verdict: StatusUnverifiable},
		"dns servfail": {dns: func(string) (*dns.Msg, error) {
			return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeServerFailure}}, nil
		}, status: LookupFailed, verdict: StatusUnverifiable},
		"dns nxdomain": {dns: func(string) (*dns.Msg, error) {
			return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}}, nil
		}, status: LookupAbsent, verdict: StatusUnverifiable},
	} {
		t.Run(name, func(t *testing.T) {
			d := &Directory{Timeout: time.Second}
			if tc.web != nil {
				d.WKD = &http.Client{Transport: tc.web}
			}
			if tc.dns != nil {
				d.DNS = tc.dns
			}
			v := &Verifier{Directory: d}
			r := v.Verify(context.Background(), parse(t, load(t, "pgp-nokey.eml")))
			if len(r.Publication.Lookups) != 1 {
				t.Fatalf("got %d lookups", len(r.Publication.Lookups))
			}
			l := r.Publication.Lookups[0]
			var problems []Code
			for _, p := range l.Problems {
				problems = append(problems, p.Code)
			}
			if l.Status != tc.status || !slices.Equal(problems, tc.problems) || !strings.HasPrefix(l.Location, tc.location) {
				t.Errorf("got %s at %s, %v", l.Status, l.Location, l.Problems)
			}
			if s := r.Signatures[0]; s.Status != tc.verdict {
				t.Errorf("signature: got %s %v", s.Status, s.Problems)
			}
		})
	}
}

func TestKeyServer(t *testing.T) {
	armored := armorKey(t, load(t, "alice.pgp"))
	for name, tc := range map[string]struct {
		prefix      string
		status      LookupStatus
		unconfirmed bool
	}{
		"confirmed":   {"/vks/v1/by-email/alice@example.com", LookupFound, false},
		"unconfirmed": {"/vks/v1/by-fingerprint/", LookupFound, true},
		"unknown":     {"/nowhere", LookupAbsent, false},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasPrefix(r.URL.Path, tc.prefix) {
					http.NotFound(w, r)
					return
				}
				w.Write(armored)
			}))
			defer server.Close()

			v := &Verifier{Directory: &Directory{KeyServer: server.URL}}
			r := v.Verify(context.Background(), parse(t, load(t, "pgp-nokey.eml")))
			l := r.Publication.Lookups[0]
			unconfirmed := len(l.Problems) == 1 && l.Problems[0].Code == CodeUnconfirmed
			if unconfirmed != tc.unconfirmed || !tc.unconfirmed && l.Status != tc.status {
				t.Errorf("got %s %v", l.Status, l.Problems)
			}
		})
	}
}

// A key looked up says more than the one the message brings along.
func TestPublishedKeyFirst(t *testing.T) {
	v := &Verifier{Directory: &Directory{WKD: &http.Client{Transport: web{direct: page(200, load(t, "alice.pgp"))}}}}
	r := v.Verify(context.Background(), parse(t, load(t, "pgp-autocrypt.eml")))
	if got := r.Signatures[0].Signer.Source; got != SourceWKD {
		t.Errorf("got the key from %s", got)
	}
}

type counter struct{ requests atomic.Int32 }

func (c *counter) RoundTrip(*http.Request) (*http.Response, error) {
	c.requests.Add(1)
	return nil, errors.New("no network in this test")
}

func (c *counter) Query(context.Context, string, uint16, bool) (*dns.Msg, error) {
	c.requests.Add(1)
	return nil, errors.New("no network in this test")
}

func TestNoLookupWithoutNeed(t *testing.T) {
	for name, raw := range map[string]string{
		"unsigned":         "From: alice@example.com\r\n\r\nHello",
		"smime":            string(load(t, "smime-rsa.eml")),
		"encrypted":        string(load(t, "pgp-encrypted.eml")),
		"not a domain":     strings.Replace(string(load(t, "pgp-nokey.eml")), "alice@example.com", "alice@[192.0.2.1]", 1),
		"port in the name": strings.Replace(string(load(t, "pgp-nokey.eml")), "alice@example.com", "alice@localhost", 1),
	} {
		c := &counter{}
		v := &Verifier{Directory: &Directory{WKD: &http.Client{Transport: c}, DNS: c}}
		msg, err := mailmsg.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		v.Verify(context.Background(), msg)
		if n := c.requests.Load(); n != 0 {
			t.Errorf("%s: %d requests", name, n)
		}
	}
}

// Whatever the network does, a message is never said to be altered for it.
func TestLookupFailureIsNotAVerdict(t *testing.T) {
	c := &counter{}
	v := &Verifier{Directory: &Directory{WKD: &http.Client{Transport: c}, DNS: c}}
	r := v.Verify(context.Background(), parse(t, load(t, "pgp-nokey.eml")))
	if r.Broken() || r.Signatures[0].Status != StatusUnverifiable {
		t.Errorf("got %s", r.Signatures[0].Status)
	}
	for _, l := range r.Publication.Lookups {
		if l.Status != LookupFailed || len(l.Problems) != 0 {
			t.Errorf("%s: got %s %v", l.Source, l.Status, l.Problems)
		}
	}
}
