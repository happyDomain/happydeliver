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
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
)

type headRequestKey struct{}

// routeHeadAsGet lets a HEAD request reach the GET route of its path: gin
// routes each method on its own and never derives HEAD from GET, so without
// this every HEAD request ends up on NoRoute and answers 404, whereas RFC 9110
// wants HEAD wherever GET is supported. net/http already drops the response
// body of a HEAD request, so handlers may write it as for a GET.
func routeHeadAsGet(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			r = r.WithContext(context.WithValue(r.Context(), headRequestKey{}, true))
			r.Method = http.MethodGet
		}
		next.ServeHTTP(w, r)
	})
}

// restoreHeadMethod puts back the HEAD method that routeHeadAsGet replaced,
// once gin has picked the route, so the access log shows the real method and
// handlers can skip the work of building a body nobody will receive.
func restoreHeadMethod(c *gin.Context) {
	if isHead, _ := c.Request.Context().Value(headRequestKey{}).(bool); isHead {
		c.Request.Method = http.MethodHead
	}
	c.Next()
}
