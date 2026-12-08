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

package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/sync/semaphore"

	"git.happydns.org/happyDeliver/internal/model"
)

// analysisQueueWait is how long a request waits for a running analysis to end.
// An analysis may take a minute: waiting longer only ties up a connection the
// client would rather have answered.
const analysisQueueWait = 10 * time.Second

// analysisAdmission decides whether the API may start an analysis: within the
// allowance of the client IP, shared with LMTP, then within the analyses
// running at once.
//
// It bounds the analyses this instance runs at once over the API: a request
// finding no free slot within analysisQueueWait is answered 503.
type analysisAdmission struct {
	slots *semaphore.Weighted // nil: no bound
}

func newAnalysisAdmission(maxConcurrent uint) analysisAdmission {
	var a analysisAdmission
	if maxConcurrent > 0 {
		a.slots = semaphore.NewWeighted(int64(maxConcurrent))
	}
	return a
}

// admit reports whether the analysis asked by c may start now. On false it
// has answered the request itself and the caller must return. On true the
// caller must call release once the analysis is over.
func (a analysisAdmission) admit(c *gin.Context) (release func(), ok bool) {
	if !a.acquireSlot(c.Request.Context()) {
		c.Header("Retry-After", strconv.Itoa(int(analysisQueueWait.Seconds())))
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, model.Error{
			Error:   "busy",
			Message: "Too many analyses are running on this instance, try again in a few seconds",
		})
		return nil, false
	}

	return a.releaseSlot, true
}

// acquireSlot waits up to analysisQueueWait for a free slot, or until the
// client goes away.
func (a analysisAdmission) acquireSlot(ctx context.Context) bool {
	if a.slots == nil {
		return true
	}

	ctx, cancel := context.WithTimeout(ctx, analysisQueueWait)
	defer cancel()

	return a.slots.Acquire(ctx, 1) == nil
}

func (a analysisAdmission) releaseSlot() {
	if a.slots != nil {
		a.slots.Release(1)
	}
}
