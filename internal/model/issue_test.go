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
	"slices"
	"testing"
)

func TestIssueCorroborate(t *testing.T) {
	var issue Issue

	issue.Corroborate("RDNS_NONE")
	if issue.CorroboratedBy == nil || !slices.Equal(*issue.CorroboratedBy, []string{"RDNS_NONE"}) {
		t.Fatalf("CorroboratedBy = %v, want [RDNS_NONE]", issue.CorroboratedBy)
	}

	issue.Corroborate("RDNS_DNSFAIL", "RDNS_NONE")
	if !slices.Equal(*issue.CorroboratedBy, []string{"RDNS_NONE", "RDNS_DNSFAIL"}) {
		t.Errorf("CorroboratedBy = %v, want [RDNS_NONE RDNS_DNSFAIL]", *issue.CorroboratedBy)
	}
}
