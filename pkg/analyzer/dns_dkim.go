// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025 happyDomain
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

package analyzer

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// parseDKIMTags splits a DKIM DNS record into a tag→value map.
func parseDKIMTags(record string) map[string]string {
	tags := make(map[string]string)
	for _, part := range strings.Split(record, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		tags[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
	}
	return tags
}

// parseKeySize derives the public key bit length from a base64-encoded DER public key.
// For RSA keys it parses the PKIX structure; for Ed25519 it always returns 256.
func parseKeySize(keyType, p string) *int {
	switch strings.ToLower(keyType) {
	case "ed25519":
		return utils.PtrTo(256)
	case "rsa", "":
		der, err := base64.StdEncoding.DecodeString(p)
		if err != nil {
			// Try without padding
			der, err = base64.RawStdEncoding.DecodeString(p)
			if err != nil {
				return nil
			}
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil
		}
		if rsaPub, ok := pub.(interface{ Size() int }); ok {
			bits := rsaPub.Size() * 8
			return &bits
		}
		return nil
	}
	return nil
}

// checkDKIMRecord looks up and validates DKIM record for a domain and selector.
func (d *DNSAnalyzer) checkDKIMRecord(h mailmsg.DKIMSignature) *model.DKIMRecord {
	dkimDomain := fmt.Sprintf("%s._domainkey.%s", h.Selector, h.Domain)

	ctx, cancel := context.WithTimeout(context.Background(), d.Timeout)
	defer cancel()

	txtRecords, err := d.resolver.LookupTXT(ctx, dkimDomain)
	if err != nil {
		return &model.DKIMRecord{
			Selector:         h.Selector,
			Domain:           h.Domain,
			SigningAlgorithm: signingAlgorithmPtr(h.Algorithm),
			Valid:            false,
			Error:            utils.PtrTo(fmt.Sprintf("Failed to lookup DKIM record: %s", formatDNSError(err))),
		}
	}

	if len(txtRecords) == 0 {
		return &model.DKIMRecord{
			Selector:         h.Selector,
			Domain:           h.Domain,
			SigningAlgorithm: signingAlgorithmPtr(h.Algorithm),
			Valid:            false,
			Error:            utils.PtrTo("No DKIM record found"),
		}
	}

	// Concatenate all TXT record parts (DKIM can be split)
	dkimRecord := strings.Join(txtRecords, "")

	tags := parseDKIMTags(dkimRecord)

	v, hasV := tags["v"]

	// A record carrying a foreign version tag (e.g. a DMARC record served in
	// place of a missing DKIM record by a misbehaving resolver) is not a DKIM
	// record at all, and must not be surfaced as a malformed DKIM record.
	if hasV && !strings.EqualFold(v, "DKIM1") {
		return &model.DKIMRecord{
			Selector:         h.Selector,
			Domain:           h.Domain,
			Record:           utils.PtrTo(dkimRecord),
			SigningAlgorithm: signingAlgorithmPtr(h.Algorithm),
			Valid:            false,
			Error:            utils.PtrTo(notADKIMRecordError(tags)),
		}
	}

	// A DKIM record must carry a public key (p=) tag.
	if _, hasP := tags["p"]; !hasP {
		// With an explicit v=DKIM1 this is a DKIM record that is merely missing
		// its key; without any DKIM version tag (and no key) the record is not
		// a DKIM record at all — e.g. an unrelated TXT value served here.
		errMsg := notADKIMRecordError(tags)
		if hasV {
			errMsg = "DKIM record is missing the required public key (p=) tag"
		}
		return &model.DKIMRecord{
			Selector:         h.Selector,
			Domain:           h.Domain,
			Record:           utils.PtrTo(dkimRecord),
			SigningAlgorithm: signingAlgorithmPtr(h.Algorithm),
			Valid:            false,
			Error:            utils.PtrTo(errMsg),
		}
	}

	// An empty p= tag revokes the key (RFC 6376 section 3.6.1)
	if tags["p"] == "" {
		return &model.DKIMRecord{
			Selector:         h.Selector,
			Domain:           h.Domain,
			Record:           utils.PtrTo(dkimRecord),
			SigningAlgorithm: signingAlgorithmPtr(h.Algorithm),
			Valid:            false,
			Error:            utils.PtrTo("the key has been revoked (its p= tag is empty)"),
		}
	}

	keyType := tags["k"]
	if keyType == "" {
		keyType = "rsa" // RFC 6376 default
	}

	var hashAlgorithms []string
	if h, ok := tags["h"]; ok && h != "" {
		for _, alg := range strings.Split(h, ":") {
			if a := strings.TrimSpace(alg); a != "" {
				hashAlgorithms = append(hashAlgorithms, a)
			}
		}
	}
	if hashAlgorithms == nil {
		hashAlgorithms = []string{}
	}

	record := &model.DKIMRecord{
		Selector:         h.Selector,
		Domain:           h.Domain,
		Record:           &dkimRecord,
		KeyType:          utils.PtrTo(keyType),
		HashAlgorithms:   &hashAlgorithms,
		SigningAlgorithm: signingAlgorithmPtr(h.Algorithm),
		SpaceAfterB:      spaceAfterBPtr(h.SpaceAfterB),
		KeySize:          parseKeySize(keyType, tags["p"]),
		Valid:            true,
	}

	// The h= tag lists the only hash algorithms the key may be used with
	if _, hash, found := strings.Cut(strings.ToLower(h.Algorithm), "-"); found && len(hashAlgorithms) > 0 &&
		!slices.ContainsFunc(hashAlgorithms, func(allowed string) bool { return strings.EqualFold(allowed, hash) }) {
		record.Valid = false
		record.Error = utils.PtrTo(fmt.Sprintf("the key only allows h=%s, and the message is signed with %s", strings.Join(hashAlgorithms, ":"), hash))
	}

	return record
}

// spaceAfterBPtr only sets space_after_b on the signatures that have it.
func spaceAfterBPtr(spaced bool) *bool {
	if !spaced {
		return nil
	}
	return &spaced
}

func signingAlgorithmPtr(a string) *string {
	if a == "" {
		return nil
	}
	return &a
}

// notADKIMRecordError builds an explanatory error for a record found at the
// DKIM location that is not a DKIM key record, hinting at the likely
// misconfiguration (or misbehaving resolver) when a known record type is
// detected.
func notADKIMRecordError(tags map[string]string) string {
	if desc := describeMisplacedRecord(tags["v"], "DKIM"); desc != "" {
		return fmt.Sprintf("No DKIM record found (%s is published at the DKIM location; this is a misconfiguration)", desc)
	}
	return "No DKIM record found (the record at the DKIM location is not a DKIM key record)"
}

func (d *DNSAnalyzer) calculateDKIMScore(results *model.DNSResults) (int, []model.Issue) {
	c := checkScore{score: 100}

	if results.DkimRecords == nil || len(*results.DkimRecords) == 0 {
		c.cap(0, newIssue(model.IssueTypeDkimMissing, model.IssueSeverityHigh, results.FromDomain,
			"Without a DKIM signature, DMARC can only rely on SPF, which does not survive forwarding.",
			"Enable DKIM signing on your mail server or email provider, and publish the public key it gives you in DNS."))
		return c.score, c.issues
	}

	hasValid := false
	for _, dkim := range *results.DkimRecords {
		if dkim.Valid {
			hasValid = true
			break
		}
	}

	// A key that cannot be used fails its signature: each one costs a quarter
	// of the points while another key works, and no more than what is left
	// once none does.
	for _, dkim := range *results.DkimRecords {
		if dkim.Valid {
			continue
		}
		where := fmt.Sprintf("%s._domainkey.%s", dkim.Selector, dkim.Domain)
		reason := "the published key cannot be used"
		if dkim.Error != nil {
			reason = *dkim.Error
		}
		issue := newIssue(model.IssueTypeDkimInvalid, model.IssueSeverityHigh, where,
			fmt.Sprintf("The DKIM key at %s is invalid: %s.", where, reason),
			"Publish the public key your mail server or provider gives you, exactly as given, at that name.")
		if hasValid {
			issue.Severity = model.IssueSeverityMedium
			c.deduct(25, issue)
		} else {
			c.cap(25, issue)
		}
	}

	// Apply security penalties on the best valid record
	newKey := "Generate a 2048-bit key under a new selector, publish it, switch your signer to it, then remove the old one."
	for _, dkim := range *results.DkimRecords {
		if !dkim.Valid {
			continue
		}
		where := fmt.Sprintf("%s._domainkey.%s", dkim.Selector, dkim.Domain)

		// SHA-1 signing is deprecated (RFC 8301)
		if dkim.SigningAlgorithm != nil && strings.HasSuffix(*dkim.SigningAlgorithm, "-sha1") {
			c.cap(60, newIssue(model.IssueTypeDkimSha1, model.IssueSeverityMedium, where,
				fmt.Sprintf("The signature for %s uses %s, which signers must no longer use.", where, *dkim.SigningAlgorithm),
				"Switch your signer to rsa-sha256 (or ed25519-sha256)."))
		}

		// A valid signature Gmail fails, as described on 2026-11-05 in
		// https://people.kernel.org/monsieuricon/gmails-non-compliant-dkim-verifier
		// The fault is Gmail's, so it only explains, at no cost. Drop this
		// check once Gmail strips the whitespace.
		if dkim.SpaceAfterB != nil && *dkim.SpaceAfterB {
			c.note(newIssue(model.IssueTypeDkimGmailIncompatible, model.IssueSeverityInfo, where,
				fmt.Sprintf("The signature for %s is valid, but Gmail currently fails it: it opens b= with whitespace (a line fold) and has a ; after it, and Gmail does not strip that whitespace before verifying, as RFC 6376 requires (seen in November 2026). Where the fold falls depends on the length of the headers before it, so other messages may be signed fine.", where),
				"Configure your signer to leave out the ; after the signature, or to keep b= and the start of the signature on the same line. With Exim, adding the t= tag usually moves b= away from the end of the line."))
		}

		// Key size penalties apply only to RSA
		keyType := ""
		if dkim.KeyType != nil {
			keyType = strings.ToLower(*dkim.KeyType)
		}
		if (keyType == "rsa" || keyType == "") && dkim.KeySize != nil {
			switch {
			case *dkim.KeySize < 1024:
				c.cap(25, newIssue(model.IssueTypeDkimKeyShort, model.IssueSeverityHigh, where,
					fmt.Sprintf("%s publishes a %d-bit RSA key. Receivers must ignore signatures made with keys under 1024 bits.", where, *dkim.KeySize),
					newKey))
			case *dkim.KeySize < 2048:
				c.cap(75, newIssue(model.IssueTypeDkimKeyWeak, model.IssueSeverityMedium, where,
					fmt.Sprintf("%s publishes a %d-bit RSA key. Signers should use at least 2048 bits.", where, *dkim.KeySize),
					newKey))
			}
		}
		// Ed25519 keys (256-bit curve, ~3000-bit RSA equivalent) need no penalty.
	}

	return c.score, c.issues
}
