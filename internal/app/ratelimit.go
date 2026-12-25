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

package app

import (
	"time"

	ratelimit "github.com/JGLTechnologies/gin-rate-limit"
	"github.com/gin-gonic/gin"

	"git.happydns.org/happyDeliver/internal/api"
	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/quota"
)

// rateLimitExceeded answers a request over its rate limit.
func rateLimitExceeded(c *gin.Context, info ratelimit.Info) {
	api.TooManyRequests(c, "Too many requests.", time.Until(info.ResetTime))
}

// reportImageLimits bounds the images the shared reports are previewed with, on
// an allowance apart from the API's: the average rate is the same, but a link
// posted in several places is previewed by bursts.
func reportImageLimits(cfg *config.Config) []gin.HandlerFunc {
	if cfg.RateLimit == 0 {
		return nil
	}
	return []gin.HandlerFunc{rateLimiter(10*time.Second, 10*cfg.RateLimit)}
}

// rateLimiter allows each client IP, each /64 in IPv6, limit requests every
// period.
func rateLimiter(period time.Duration, limit uint) gin.HandlerFunc {
	store := ratelimit.InMemoryStore(&ratelimit.InMemoryOptions{
		Rate:  period,
		Limit: limit,
	})

	return ratelimit.RateLimiter(store, &ratelimit.Options{
		ErrorHandler: rateLimitExceeded,
		KeyFunc: func(c *gin.Context) string {
			return quota.IPKey(c.ClientIP())
		},
	})
}
