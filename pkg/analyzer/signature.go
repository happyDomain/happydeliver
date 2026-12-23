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

package analyzer

import (
	"fmt"
	"strings"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/emaildata/freemail"
	"git.happydns.org/happyDeliver/pkg/msgsign"
)

// messageSignatureReport is what the report says of the OpenPGP and S/MIME
// envelope of the content, nil when it has none: most senders sign nothing,
// and are not asked to.
func messageSignatureReport(result *msgsign.Result) *model.MessageSignatureAnalysis {
	if result == nil || len(result.Signatures) == 0 && result.Encrypted == "" {
		return nil
	}

	analysis := &model.MessageSignatureAnalysis{Signatures: []model.MessageSignature{}}
	for _, s := range result.Signatures {
		analysis.Signatures = append(analysis.Signatures, messageSignature(s))
	}
	if result.Encrypted != "" {
		analysis.Encryption = utils.PtrTo(model.MessageSignatureFormat(result.Encrypted))
		analysis.Issues = &[]model.Issue{newIssue(
			model.IssueTypeMessageEncrypted, model.IssueSeverityInfo, "",
			"The content is encrypted: only its recipients can read it, so neither this report nor a spam filter can judge it.",
			"To have the content analyzed, send the same message signed but not encrypted.",
		)}
	}
	analysis.KeyPublication = keyPublication(result.Publication)
	if result.Unreadable {
		analysis.ContentUnreadable = utils.PtrTo(true)
	}

	return analysis
}

func messageSignature(s *msgsign.Signature) model.MessageSignature {
	signature := model.MessageSignature{
		Format:    model.MessageSignatureFormat(s.Format),
		Structure: model.MessageSignatureStructure(s.Structure),
		Status:    model.MessageSignatureStatus(s.Status),
	}
	if s.File != "" {
		signature.File = &s.File
	}

	if !s.SignedAt.IsZero() {
		signature.SignedAt = &s.SignedAt
	}
	if s.Hash != "" {
		signature.Hash = &s.Hash
	}
	if s.KeyID != "" {
		signature.KeyId = &s.KeyID
	}
	signature.Signer = messageSigner(s.Signer)

	issues := make([]model.Issue, 0, len(s.Problems))
	for _, p := range s.Problems {
		issues = append(issues, signatureIssue(s, p))
	}
	if len(issues) > 0 {
		signature.Issues = &issues
	}

	return signature
}

// keySourceNames is how each place a key is published in is called.
var keySourceNames = map[msgsign.KeySource]string{
	msgsign.SourceWKD:       "Web Key Directory",
	msgsign.SourceDNS:       "OPENPGPKEY record",
	msgsign.SourceKeyServer: "keyserver",
}

func keyPublication(p *msgsign.Publication) *model.KeyPublication {
	if p == nil {
		return nil
	}

	publication := &model.KeyPublication{Address: p.Address, Lookups: []model.KeyLookup{}}
	issues := []model.Issue{}
	// Nothing is published only when everybody answered so.
	unpublished := len(p.Lookups) > 0
	for _, l := range p.Lookups {
		publication.Lookups = append(publication.Lookups, model.KeyLookup{
			Source:   model.KeyLookupSource(l.Source),
			Status:   model.KeyLookupStatus(l.Status),
			Location: l.Location,
		})
		unpublished = unpublished && l.Status == msgsign.LookupAbsent && len(l.Problems) == 0

		for _, problem := range l.Problems {
			if problem.Code == msgsign.CodeUnconfirmed {
				issues = append(issues, newIssue(model.IssueTypeSignatureKeyUnconfirmed, model.IssueSeverityLow, l.Location,
					"The keyserver has your key, but not the confirmation that the address is yours: nobody finds the key by searching for the address.",
					"Ask the keyserver to send the verification message to that address, and follow its link."))
				continue
			}
			issues = append(issues, newIssue(model.IssueTypeSignatureKeyUnusable, model.IssueSeverityLow, l.Location,
				fmt.Sprintf("%s: %s.", keySourceNames[l.Source], problem.Detail),
				keyUnusableAdvice(l.Source)))
		}
		if l.Status == msgsign.LookupOther && len(l.Problems) == 0 {
			issues = append(issues, newIssue(model.IssueTypeSignatureKeyOther, model.IssueSeverityMedium, l.Location,
				fmt.Sprintf("%s: the key published for %s is not the one that signed this message. A recipient who looks the address up gets a key that does not verify it.", keySourceNames[l.Source], p.Address),
				"Publish the key you sign with, or sign with the one you publish."))
		}
	}

	if unpublished {
		advice := fmt.Sprintf("Serve the binary form of your public key at %s, or publish it in an OPENPGPKEY record at %s if your domain has DNSSEC.", p.WKDLocation, p.DNSLocation)
		if freemail.Is(p.Address[strings.LastIndexByte(p.Address, '@')+1:]) {
			advice = "The domain is not yours to publish on: upload your key to https://keys.openpgp.org and confirm your address there."
		}
		issues = append(issues, newIssue(model.IssueTypeSignatureKeyUnpublished, model.IssueSeverityLow, "",
			fmt.Sprintf("The key of %s was not found where mail clients look for it: a recipient who writes to you or checks your signature for the first time has to be given the key.", p.Address),
			advice))
	}
	if len(issues) > 0 {
		publication.Issues = &issues
	}

	return publication
}

func keyUnusableAdvice(source msgsign.KeySource) string {
	switch source {
	case msgsign.SourceWKD:
		return "Serve the key at that URL in its binary form (gpg --export, without --armor), over HTTPS with a valid certificate. If openpgpkey is a name your domain only has because of a wildcard record, give it a TXT record of its own so that the wildcard no longer applies."
	case msgsign.SourceDNS:
		return "Sign the zone with DNSSEC, or publish the key in a Web Key Directory instead."
	default:
		return "Upload the key again."
	}
}

func messageSigner(s *msgsign.Signer) *model.MessageSigner {
	if s == nil {
		return nil
	}
	signer := &model.MessageSigner{
		Addresses:   s.Addresses,
		Fingerprint: s.Fingerprint,
		Algorithm:   s.Algorithm,
		KeySource:   model.MessageSignerKeySource(s.Source),
		Trusted:     s.Trusted,
	}
	if signer.Addresses == nil {
		signer.Addresses = []string{}
	}
	if s.Name != "" {
		signer.Name = &s.Name
	}
	if s.Issuer != "" {
		signer.Issuer = &s.Issuer
	}
	if !s.NotAfter.IsZero() {
		signer.NotBefore, signer.NotAfter = &s.NotBefore, &s.NotAfter
	}

	return signer
}

// signatureIssue words one problem of a signature. None of them costs points:
// they are about the readers who check signatures, not about deliverability.
// An altered content does, and is reported by the content checks.
func signatureIssue(s *msgsign.Signature, p msgsign.Problem) model.Issue {
	credential := "key"
	if s.Format == msgsign.SMIME {
		credential = "certificate"
	}
	// because appends what is known of the reason to a sentence.
	because := func(sentence string) string {
		if p.Detail == "" {
			return sentence + "."
		}
		return sentence + ": " + p.Detail + "."
	}

	switch p.Code {
	case msgsign.CodeNot7Bit:
		return newIssue(model.IssueTypeSignatureNot7bit, model.IssueSeverityMedium, "",
			"The signed content holds 8-bit characters. A relay that does not accept them re-encodes the message, which breaks the signature.",
			"Encode the signed parts in quoted-printable or base64 before signing them.")
	case msgsign.CodePartial:
		return newIssue(model.IssueTypeSignaturePartial, model.IssueSeverityLow, "",
			fmt.Sprintf("Part of what the recipient reads is not signed: %s.", p.Detail),
			"Sign the message as a whole. A mailing list or a gateway adding a footer causes this too, and is not yours to fix.")
	case msgsign.CodeInline:
		return newIssue(model.IssueTypeSignatureInline, model.IssueSeverityLow, "",
			"The signature is written inside the text (inline PGP). It covers neither the attachments nor an HTML version, and most clients show it as plain text.",
			"Have your mail client sign with PGP/MIME instead.")
	case msgsign.CodeUnsupported:
		return newIssue(model.IssueTypeSignatureUnsupported, model.IssueSeverityInfo, "",
			because("This report cannot check this kind of signature, which does not mean that it is wrong"), "")
	case msgsign.CodeNoKey:
		if s.Format == msgsign.SMIME {
			return newIssue(model.IssueTypeSignatureKeyMissing, model.IssueSeverityMedium, "",
				"The signature does not carry the certificate of its signer, so a recipient who never received it cannot verify the message.",
				"Have your mail client include your certificate in the messages it signs.")
		}
		return newIssue(model.IssueTypeSignatureKeyMissing, model.IssueSeverityLow, "",
			"The public key of the signer was not found, so a recipient who does not already have it cannot verify the signature.",
			"Attach your public key to the messages you sign, or have your mail client add an Autocrypt header.")
	case msgsign.CodeTruncated:
		return newIssue(model.IssueTypeSignatureUnverifiable, model.IssueSeverityInfo, "",
			"The message arrived incomplete, so its signature cannot be judged.", "")
	case msgsign.CodeFile:
		return newIssue(model.IssueTypeSignatureUnverifiable, model.IssueSeverityLow, "",
			because("The signature of the attached file could not be verified"),
			"Attach the file exactly as it was signed, next to a signature bearing its name. A text file may be re-encoded when it is sent: signing the whole message with PGP/MIME avoids that.")
	case msgsign.CodeKeyRejected:
		return newIssue(model.IssueTypeSignatureUnverifiable, model.IssueSeverityMedium, "",
			because("The key matches the signature but was not allowed to make it"),
			"Sign with a key, or a subkey, meant for signing.")
	case msgsign.CodeSignatureExpired:
		return newIssue(model.IssueTypeSignatureExpired, model.IssueSeverityLow, "",
			"The signature was made for a limited time, which is over.",
			"Do not set an expiration date on the signature of a message.")
	case msgsign.CodeKeyExpired:
		return newIssue(model.IssueTypeSignatureKeyExpired, model.IssueSeverityMedium, "",
			because(fmt.Sprintf("The %s of the signer is out of its validity period", credential)),
			fmt.Sprintf("Renew your %s, and give the new version to your recipients.", credential))
	case msgsign.CodeKeyRevoked:
		return newIssue(model.IssueTypeSignatureKeyRevoked, model.IssueSeverityHigh, "",
			"The key of the signer was revoked: mail clients warn that the signature is not to be trusted.",
			"Sign with your current key, and remove the revoked one from your mail client.")
	case msgsign.CodeWeak:
		return newIssue(model.IssueTypeSignatureWeak, model.IssueSeverityMedium, "",
			fmt.Sprintf("The signature relies on %s, which is no longer considered safe: some clients refuse it.", p.Detail),
			"Sign with SHA-256 or better, and a key of the elliptic curve kind or an RSA one of at least 2048 bits.")
	case msgsign.CodeUntrusted:
		return newIssue(model.IssueTypeSignatureUntrusted, model.IssueSeverityMedium, "",
			because("Nothing links the certificate to an authority that mail clients trust"),
			"Use a certificate issued by an authority recognized for email, and have your mail client send the intermediate certificates along with it.")
	case msgsign.CodeUsage:
		return newIssue(model.IssueTypeSignatureWrongUsage, model.IssueSeverityMedium, "",
			"The certificate was not issued for email protection: mail clients refuse the signatures made with it.",
			"Sign with an S/MIME certificate, not with one meant for a server or for another purpose.")
	case msgsign.CodeIdentity:
		return newIssue(model.IssueTypeSignatureIdentityMismatch, model.IssueSeverityMedium, "",
			because(fmt.Sprintf("The %s of the signer does not name the From address", credential)),
			fmt.Sprintf("Sign with a %s that names the address you write from.", credential))
	default:
		return newIssue(model.IssueTypeSignatureMalformed, model.IssueSeverityMedium, "",
			fmt.Sprintf("Mail clients may not recognize the signature: %s.", p.Detail),
			"Let your mail client or a MIME library build the signed message, and make sure no gateway rewrites it.")
	}
}
