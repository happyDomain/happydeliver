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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"git.happydns.org/happyDeliver/internal/config"
)

func TestMetricsRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, tt := range []struct {
		name, token, header string
		want                int
	}{
		{"disabled", "", "", http.StatusNotFound},
		{"disabled, empty bearer", "", "Bearer ", http.StatusNotFound},
		{"enabled, no token given", "s3cret", "", http.StatusUnauthorized},
		{"enabled, token given", "s3cret", "Bearer s3cret", http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.MetricsToken = tt.token
			counters := newMetrics(cfg)

			router := gin.New()
			router.Use(counters.CountRequests())
			declareMetricsRoute(router, cfg, counters)
			// What the web interface does with any other path
			router.NoRoute(func(c *gin.Context) { c.Status(http.StatusOK) })

			r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			r.Header.Set("Authorization", tt.header)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)

			if w.Code != tt.want {
				t.Errorf("got %d, want %d", w.Code, tt.want)
			}
		})
	}
}
