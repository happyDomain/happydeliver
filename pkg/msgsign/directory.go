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
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/miekg/dns"

	"git.happydns.org/happyDeliver/pkg/domainname"
	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

const (
	// SourceWKD: the Web Key Directory of the sender's domain.
	SourceWKD KeySource = "wkd"
	// SourceDNS: an OPENPGPKEY record of the sender's domain.
	SourceDNS KeySource = "openpgpkey"
	// SourceKeyServer: the keyserver the instance is configured with.
	SourceKeyServer KeySource = "keyserver"
)

// SecureQuerier asks a resolver that validates DNSSEC.
type SecureQuerier interface {
	Query(ctx context.Context, name string, qtype uint16, cd bool) (*dns.Msg, error)
}

// Directory looks for the OpenPGP keys published for an address. A part left
// at its zero value is not asked.
type Directory struct {
	// WKD fetches from the Web Key Directory. The host comes from the message:
	// the client must refuse the addresses that are not public.
	WKD *http.Client

	// DNS looks OPENPGPKEY records up.
	DNS SecureQuerier

	// KeyServer is the URL of a keyserver speaking the interface of
	// keys.openpgp.org (VKS). It learns the address of the sender.
	KeyServer string

	// Timeout bounds the whole search.
	Timeout time.Duration
}

// LookupStatus is what a place where keys are published answered.
type LookupStatus string

const (
	// LookupFound: it publishes the key that signed.
	LookupFound LookupStatus = "found"
	// LookupOther: it publishes something, but not that key.
	LookupOther LookupStatus = "other_key"
	// LookupAbsent: it answered that it publishes nothing.
	LookupAbsent LookupStatus = "absent"
	// LookupFailed: it did not answer, which says nothing of what it holds.
	LookupFailed LookupStatus = "failed"
)

const (
	// CodeUnusable: what is published cannot be used by those who look for
	// it. Detail says why.
	CodeUnusable Code = "unusable"
	// CodeUnconfirmed: the keyserver has the key, but its owner never
	// confirmed the address, so that searching by address does not find it.
	CodeUnconfirmed Code = "unconfirmed"
)

// Lookup is one place a key was looked for.
type Lookup struct {
	Source KeySource
	Status LookupStatus
	// Location is the URL or the DNS name asked.
	Location string
	Problems []Problem

	ring keyring
}

// Publication is what was found of the key of the author of a message.
type Publication struct {
	Address string
	Lookups []*Lookup

	// WKDLocation and DNSLocation are where the key of Address is expected.
	WKDLocation, DNSLocation string
}

// splitAddress returns the local part and the domain of the author, in the
// form they are looked up; an empty domain when it is not one to look up.
func splitAddress(email *mailmsg.Message) (local, domain string) {
	if email.From == nil {
		return "", ""
	}
	at := strings.LastIndexByte(email.From.Address, '@')
	if at < 1 {
		return "", ""
	}
	domain = domainname.ASCII(email.From.Address[at+1:])
	if !domainname.IsHostname(domain) || !strings.Contains(domain, ".") {
		return "", ""
	}

	return email.From.Address[:at], domain
}

// zBase32 is the alphabet the names of a Web Key Directory are written in.
var zBase32 = base32.NewEncoding("ybndrfg8ejkmcpqxot1uwisza345h769").WithPadding(base32.NoPadding)

// lowerASCII is the lower case of the Web Key Directory, which leaves the
// other letters alone.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// wkdURLs returns the addresses of a key, by the advanced method and by the
// direct one (draft-koch-openpgp-webkey-service section 3.1).
func wkdURLs(local, domain string) (advanced, direct string) {
	hash := sha1.Sum([]byte(lowerASCII(local)))
	name := "hu/" + zBase32.EncodeToString(hash[:]) + "?l=" + url.QueryEscape(local)

	return "https://openpgpkey." + domain + "/.well-known/openpgpkey/" + domain + "/" + name,
		"https://" + domain + "/.well-known/openpgpkey/" + name
}

// dnsName returns the name of the OPENPGPKEY record of an address (RFC 7929
// section 3).
func dnsName(local, domain string) string {
	hash := sha256.Sum256([]byte(local))

	return hex.EncodeToString(hash[:28]) + "._openpgpkey." + domain
}

// publication asks every place at once for the key of the author of email,
// sig being the signature it should have made.
func (d *Directory) publication(ctx context.Context, email *mailmsg.Message, sig *packet.Signature) *Publication {
	local, domain := splitAddress(email)
	if domain == "" {
		return nil
	}
	if d.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}

	p := &Publication{Address: local + "@" + domain, DNSLocation: dnsName(lowerASCII(local), domain)}
	_, p.WKDLocation = wkdURLs(local, domain)

	var searches []func() *Lookup
	if d.WKD != nil {
		searches = append(searches, func() *Lookup { return d.lookupWKD(ctx, local, domain) })
	}
	if d.DNS != nil {
		searches = append(searches, func() *Lookup { return d.lookupDNS(ctx, local, domain) })
	}
	if d.KeyServer != "" {
		searches = append(searches, func() *Lookup { return d.lookupKeyServer(ctx, p.Address, sig) })
	}
	p.Lookups = make([]*Lookup, len(searches))

	var wg sync.WaitGroup
	for i, search := range searches {
		wg.Go(func() { p.Lookups[i] = search() })
	}
	wg.Wait()

	for _, l := range p.Lookups {
		if l.Status == LookupFound {
			if key, _ := l.ring.find(sig); key == nil {
				l.Status = LookupOther
			}
		}
	}

	return p
}

func (l *Lookup) problem(code Code, detail string) {
	l.Problems = append(l.Problems, Problem{Code: code, Detail: detail})
}

// hold keeps the keys of what was published, and says when there is none.
func (l *Lookup) hold(data []byte) {
	l.Status = LookupFound
	l.ring.add(l.Source, data)
	if len(l.ring.keys) == 0 {
		l.Status = LookupOther
		l.problem(CodeUnusable, "what is published there is not an OpenPGP key")
	}
}

// errTooLarge: nobody publishes a key that size.
var errTooLarge = errors.New("the answer is too large")

func fetch(ctx context.Context, client *http.Client, address string) (status int, body []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, nil
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxKeySize+1))
	if err == nil && len(body) > maxKeySize {
		err = errTooLarge
	}

	return resp.StatusCode, body, err
}

func (d *Directory) lookupWKD(ctx context.Context, local, domain string) *Lookup {
	advanced, direct := wkdURLs(local, domain)
	l := &Lookup{Source: SourceWKD, Status: LookupFailed, Location: advanced}

	status, body, err := fetch(ctx, d.WKD, advanced)
	// Only a missing host leads to the direct method: a client that finds the
	// advanced one stops there, whatever it answers.
	if isNoSuchHost(err) {
		l.Location = direct
		status, body, err = fetch(ctx, d.WKD, direct)
		if isNoSuchHost(err) {
			l.Status = LookupAbsent
			return l
		}
	}

	var certificate *tls.CertificateVerificationError
	switch {
	case errors.As(err, &certificate):
		host, _ := url.Parse(l.Location)
		detail := fmt.Sprintf("the TLS certificate of %s is not valid", host.Hostname())
		if l.Location == advanced {
			detail += ", and mail clients do not look elsewhere as long as that name exists"
			l.problem(CodeUnusable, detail)
		}
		// On the domain itself, nothing says that a directory was intended.
	case errors.Is(err, errTooLarge):
		l.Status = LookupOther
		l.problem(CodeUnusable, "what is published there is too large for a key")
	case err != nil:
	case status == http.StatusNotFound || status == http.StatusGone:
		l.Status = LookupAbsent
	case status == http.StatusOK && isWebPage(body):
		// Many sites answer any path with their home page.
		l.Status = LookupAbsent
	case status == http.StatusOK:
		l.hold(body)
		if bytes.Contains(body, []byte(armorPublicKey)) {
			l.problem(CodeUnusable, "the key is ASCII armored where the binary form is expected, which some clients refuse")
		}
	}

	return l
}

func isNoSuchHost(err error) bool {
	var lookup *net.DNSError
	return errors.As(err, &lookup) && lookup.IsNotFound
}

func isWebPage(body []byte) bool {
	return strings.HasPrefix(http.DetectContentType(body), "text/html")
}

func (d *Directory) lookupDNS(ctx context.Context, local, domain string) *Lookup {
	l := &Lookup{Source: SourceDNS, Status: LookupFailed, Location: dnsName(lowerASCII(local), domain)}

	names := []string{l.Location}
	if asWritten := dnsName(local, domain); asWritten != l.Location {
		names = append(names, asWritten)
	}
	for _, name := range names {
		answer, err := d.DNS.Query(ctx, name, dns.TypeOPENPGPKEY, false)
		if err != nil || answer.Rcode != dns.RcodeSuccess && answer.Rcode != dns.RcodeNameError {
			l.Status = LookupFailed
			return l
		}

		var keys []byte
		signed := false
		for _, rr := range answer.Answer {
			switch rr := rr.(type) {
			case *dns.OPENPGPKEY:
				if key, err := base64.StdEncoding.DecodeString(rr.PublicKey); err == nil {
					keys = append(keys, key...)
				}
			case *dns.RRSIG:
				signed = true
			}
		}
		if len(keys) == 0 {
			l.Status = LookupAbsent
			continue
		}

		l.Location = name
		switch {
		case answer.AuthenticatedData:
			l.hold(keys)
		case signed:
			// The zone is signed and our resolver does not say whether it
			// validates: this is not for the sender to fix.
			l.Status = LookupFailed
		default:
			// Without DNSSEC anybody on the way may have written this key,
			// so it is not used here either.
			l.Status = LookupOther
			l.problem(CodeUnusable, "the zone is not protected by DNSSEC, without which clients ignore the record")
		}
		return l
	}

	return l
}

func (d *Directory) lookupKeyServer(ctx context.Context, address string, sig *packet.Signature) *Lookup {
	base := strings.TrimSuffix(d.KeyServer, "/") + "/vks/v1/"
	l := &Lookup{Source: SourceKeyServer, Status: LookupFailed, Location: base + "by-email/" + url.PathEscape(address)}

	status, body, err := fetch(ctx, http.DefaultClient, l.Location)
	switch {
	case err != nil:
		return l
	case status == http.StatusOK:
		l.hold(body)
		if key, _ := l.ring.find(sig); key != nil {
			return l
		}
		l.Status = LookupOther
	case status == http.StatusNotFound:
		l.Status = LookupAbsent
	default:
		return l
	}

	// The key may be there without its address having been confirmed.
	var byKey string
	switch {
	case len(sig.IssuerFingerprint) == 20:
		byKey = base + "by-fingerprint/" + strings.ToUpper(hex.EncodeToString(sig.IssuerFingerprint))
	case sig.IssuerKeyId != nil:
		byKey = base + fmt.Sprintf("by-keyid/%016X", *sig.IssuerKeyId)
	default:
		return l
	}
	if status, body, err = fetch(ctx, http.DefaultClient, byKey); err == nil && status == http.StatusOK && bytes.Contains(body, []byte(armorPublicKey)) {
		l.problem(CodeUnconfirmed, "")
		// It comes without any user ID, which the library may refuse to read.
		l.ring.add(l.Source, body)
	}

	return l
}
