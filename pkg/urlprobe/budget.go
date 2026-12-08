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

package urlprobe

import (
	"context"
	"sync/atomic"
)

type requestBudgetKey struct{}

// requestBudget counts down the requests the probes of one message may still
// send.
type requestBudget struct {
	left atomic.Int64
}

func withRequestBudget(ctx context.Context, n int64) context.Context {
	budget := &requestBudget{}
	budget.left.Store(n)
	return context.WithValue(ctx, requestBudgetKey{}, budget)
}

// spendRequest takes one request out of the budget ctx carries, if any, and
// reports whether there was one left.
func spendRequest(ctx context.Context) bool {
	budget, ok := ctx.Value(requestBudgetKey{}).(*requestBudget)
	if !ok {
		return true
	}

	return budget.left.Add(-1) >= 0
}
