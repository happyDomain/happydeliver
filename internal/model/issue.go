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

import "slices"

// Corroborate names, on the issue, the other observers that reported the same
// defect: a spam filter rule, an antivirus engine or another check. A name
// already there is not repeated.
func (i *Issue) Corroborate(names ...string) {
	if len(names) == 0 {
		return
	}
	var corroborated []string
	if i.CorroboratedBy != nil {
		corroborated = *i.CorroboratedBy
	}
	for _, name := range names {
		if !slices.Contains(corroborated, name) {
			corroborated = append(corroborated, name)
		}
	}
	i.CorroboratedBy = &corroborated
}
