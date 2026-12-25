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
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/sync/semaphore"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/quota"
)

// analysisQueueWait is how long a request waits for a running analysis to end.
// An analysis may take a minute: waiting longer only ties up a connection the
// client would rather have answered.
const analysisQueueWait = 10 * time.Second

// analysisAdmission decides whether the API may start an analysis: within the
// allowance of the client IP, shared with LMTP, then within the analyses
// running at once.
//
// The allowance is checked first so that a client that spent it cannot fill
// the queue with requests bound to be refused. It is given back when the
// request is turned away as busy, which must not cost the client anything.
type analysisAdmission struct {
	slots *semaphore.Weighted // nil: no bound
	perIP *quota.Limiter      // nil: no limit
}

func newAnalysisAdmission(maxConcurrent uint, perIP *quota.Limiter) analysisAdmission {
	a := analysisAdmission{perIP: perIP}
	if maxConcurrent > 0 {
		a.slots = semaphore.NewWeighted(int64(maxConcurrent))
	}
	return a
}

// admit reports whether the analysis asked by c may start now. On false it
// has answered the request itself and the caller must return. On true the
// caller must call release once the analysis is over.
func (a analysisAdmission) admit(c *gin.Context) (release func(), ok bool) {
	cancel, allowed, wait := a.perIP.Reserve(quota.IPKey(c.ClientIP()))
	if !allowed {
		TooManyRequests(c, "Too many analyses asked from your address.", wait)
		return nil, false
	}

	release, ok = a.admitSlot(c)
	if !ok {
		cancel()
	}
	return release, ok
}

// admitSlot is admit without the allowance of the client IP, for the analyses
// that do not count in it but take a slot all the same.
func (a analysisAdmission) admitSlot(c *gin.Context) (release func(), ok bool) {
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

// TooManyRequests aborts the request with a 429, telling the client how many
// seconds to wait both in the Retry-After header and in the message.
func TooManyRequests(c *gin.Context, message string, wait time.Duration) {
	seconds := retryAfterSeconds(wait)
	c.Header("Retry-After", strconv.Itoa(seconds))
	c.AbortWithStatusJSON(http.StatusTooManyRequests, model.Error{
		Error:   "rate_limit_exceeded",
		Message: fmt.Sprintf("%s Try again in %ds.", message, seconds),
	})
}

// retryAfterSeconds rounds wait up to whole seconds, and to at least one:
// a client told to wait 0s would come back at once and be refused again.
func retryAfterSeconds(wait time.Duration) int {
	return max(1, int(math.Ceil(wait.Seconds())))
}
