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

package model

import (
	"errors"
	"iter"
	"slices"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/utils"
)

// ErrNoSuchAttachedMessage is returned when a message does not attach directly
// the one asked for.
var ErrNoSuchAttachedMessage = errors.New("no such message attached")

// AttachedEmail is a message attached (message/rfc822) to an analyzed one,
// analyzed on its own under TestID.
type AttachedEmail struct {
	TestID   uuid.UUID
	RawEmail []byte
	Report   *Report
}

// Link returns what the report of the parent message says of this one.
func (a *AttachedEmail) Link() *AttachedReport {
	link := &AttachedReport{Id: utils.UUIDToBase32(a.TestID), Score: a.Report.Score}
	if a.Report.Grade != nil {
		link.Grade = utils.PtrTo(string(*a.Report.Grade))
	}
	return link
}

// AttachedReportOf returns the link to the report of the attached message
// with this SHA-256, nil if it has none.
func (r *Report) AttachedReportOf(sha256 string) *AttachedReport {
	if r.AttachmentAnalysis == nil || r.AttachmentAnalysis.Attachments == nil {
		return nil
	}
	for _, check := range *r.AttachmentAnalysis.Attachments {
		if check.Sha256 == sha256 && check.AttachedReport != nil {
			return check.AttachedReport
		}
	}
	return nil
}

// HasAttachment reports whether an attachment check has this SHA-256. None has
// in a report made before attachments were analyzed.
func (r *Report) HasAttachment(sha256 string) bool {
	return r.AttachmentAnalysis != nil && r.AttachmentAnalysis.Attachments != nil &&
		slices.ContainsFunc(*r.AttachmentAnalysis.Attachments, func(check AttachmentCheck) bool {
			return check.Sha256 == sha256
		})
}

// RefreshAttachedReport replaces the links to the report link leads to, once
// that report changed.
func (r *Report) RefreshAttachedReport(link *AttachedReport) {
	for check := range r.attachedMessages() {
		if check.AttachedReport != nil && check.AttachedReport.Id == link.Id {
			check.AttachedReport = link
		}
	}
}

// SetAttachedMissing records on every attachment check with this SHA-256 why
// the attached message has no report. One that has a report keeps it.
func (r *Report) SetAttachedMissing(sha256 string, reason AttachedReportMissing) {
	for check := range r.attachedMessages() {
		if check.Sha256 == sha256 && check.AttachedReport == nil {
			check.AttachedReportMissing = &reason
		}
	}
}

// PendingAttached returns the SHA-256 of the attached messages waiting for
// their analysis.
func (r *Report) PendingAttached() []string {
	var pending []string
	for check := range r.attachedMessages() {
		if check.AttachedReportMissing != nil && *check.AttachedReportMissing == AttachedReportMissingPending &&
			!slices.Contains(pending, check.Sha256) {
			pending = append(pending, check.Sha256)
		}
	}
	return pending
}

// PlanAttached marks as pending the first limit attached messages that were
// not analyzed yet, and the others as over the limit. A limit of 0 leaves them
// all to be requested.
func (r *Report) PlanAttached(limit int) {
	if limit <= 0 {
		return
	}
	planned := map[string]AttachedReportMissing{}
	for check := range r.attachedMessages() {
		if check.AttachedReport != nil {
			continue
		}
		reason, seen := planned[check.Sha256]
		if !seen {
			reason = AttachedReportMissingPending
			if len(planned) >= limit {
				reason = AttachedReportMissingLimit
			}
			planned[check.Sha256] = reason
		}
		check.AttachedReportMissing = &reason
	}
}

// KeepAttached takes over from previous, an earlier report on the same
// message, what became of each attached message.
func (r *Report) KeepAttached(previous *Report) {
	kept := map[string]*AttachmentCheck{}
	for check := range previous.attachedMessages() {
		kept[check.Sha256] = check
	}
	for check := range r.attachedMessages() {
		if was := kept[check.Sha256]; was != nil {
			check.AttachedReport, check.AttachedReportMissing = was.AttachedReport, was.AttachedReportMissing
		}
	}
}

// attachedMessages iterates over the attachment checks of the messages
// attached directly: those with a report, or a reason not to have one.
func (r *Report) attachedMessages() iter.Seq[*AttachmentCheck] {
	return func(yield func(*AttachmentCheck) bool) {
		if r.AttachmentAnalysis == nil || r.AttachmentAnalysis.Attachments == nil {
			return
		}
		for i := range *r.AttachmentAnalysis.Attachments {
			check := &(*r.AttachmentAnalysis.Attachments)[i]
			if (check.AttachedReport != nil || check.AttachedReportMissing != nil) && !yield(check) {
				return
			}
		}
	}
}

// LinkAttachedReport links every attachment check with this SHA-256 to the
// report of the attached message.
func (r *Report) LinkAttachedReport(sha256 string, link *AttachedReport) {
	if r.AttachmentAnalysis == nil || r.AttachmentAnalysis.Attachments == nil {
		return
	}
	for i := range *r.AttachmentAnalysis.Attachments {
		check := &(*r.AttachmentAnalysis.Attachments)[i]
		if check.Sha256 == sha256 {
			check.AttachedReport = link
			check.AttachedReportMissing = nil
		}
	}
}
