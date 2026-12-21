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
	"slices"

	"git.happydns.org/happyDeliver/internal/model"
)

// raisedRules returns those of the given spam filter rules that SpamAssassin
// or rspamd raised on the message, in the order given. Either result may be
// nil.
func raisedRules(sa *model.SpamAssassinResult, rspamd *model.RspamdResult, rules ...string) []string {
	var raised []string
	for _, rule := range rules {
		inSA := sa != nil && sa.Tests != nil && slices.Contains(*sa.Tests, rule)
		inRspamd := false
		if rspamd != nil {
			_, inRspamd = rspamd.Symbols[rule]
		}
		if inSA || inRspamd {
			raised = append(raised, rule)
		}
	}
	return raised
}

// findIssue returns the first issue of the given type in the list, to be
// changed in place, or nil when there is none.
func findIssue(issues *[]model.Issue, issueType model.IssueType) *model.Issue {
	if issues == nil {
		return nil
	}
	for i := range *issues {
		if (*issues)[i].Type == issueType {
			return &(*issues)[i]
		}
	}
	return nil
}
