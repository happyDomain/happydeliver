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

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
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

	issues := make([]model.Issue, 0, len(s.Problems))
	for _, p := range s.Problems {
		issues = append(issues, signatureIssue(p))
	}
	if len(issues) > 0 {
		signature.Issues = &issues
	}

	return signature
}

// signatureIssue words one problem of a signature. None of them costs points:
// they are about the readers who check signatures, not about deliverability.
func signatureIssue(p msgsign.Problem) model.Issue {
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
	default:
		return newIssue(model.IssueTypeSignatureMalformed, model.IssueSeverityMedium, "",
			fmt.Sprintf("Mail clients may not recognize the signature: %s.", p.Detail),
			"Let your mail client or a MIME library build the signed message, and make sure no gateway rewrites it.")
	}
}
