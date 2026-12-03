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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSameOriginOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name    string
		method  string
		headers map[string]string
		want    int
	}{
		{name: "curl", method: http.MethodPost, want: http.StatusOK},
		{name: "web UI", method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://deliver.example.com"}, want: http.StatusOK},
		{name: "typed address", method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "none"}, want: http.StatusOK},
		{name: "form on another site", method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://attacker.example.net"}, want: http.StatusForbidden},
		{name: "form on a sibling subdomain", method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://other.example.com"}, want: http.StatusForbidden},
		{name: "older browser, same origin", method: http.MethodPost, headers: map[string]string{"Origin": "https://deliver.example.com"}, want: http.StatusOK},
		{name: "older browser, behind a proxy", method: http.MethodPost, headers: map[string]string{"Origin": "https://public.example.com", "X-Forwarded-Host": "public.example.com"}, want: http.StatusOK},
		{name: "older browser, another site", method: http.MethodPost, headers: map[string]string{"Origin": "https://attacker.example.net"}, want: http.StatusForbidden},
		{name: "opaque origin", method: http.MethodPost, headers: map[string]string{"Origin": "null"}, want: http.StatusForbidden},
		{name: "cross-site read", method: http.MethodGet, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, want: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			router := gin.New()
			router.Use(SameOriginOnly())
			router.Handle(tt.method, "/api/test/upload", func(c *gin.Context) { c.Status(http.StatusOK) })

			req := httptest.NewRequest(tt.method, "http://deliver.example.com/api/test/upload", nil)
			for name, value := range tt.headers {
				req.Header.Set(name, value)
			}

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != tt.want {
				t.Errorf("Status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}
