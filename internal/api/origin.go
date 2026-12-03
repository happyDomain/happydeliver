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
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"git.happydns.org/happyDeliver/internal/model"
)

// SameOriginOnly refuses a state-changing request a browser sent on behalf of
// another site.
//
// The API sets no CORS header, so another site cannot read its answers, but a
// browser still sends a plain form submission wherever it is told to: a page
// elsewhere could have each of its visitors upload a message, and have this
// instance fetch every URL it carries. Such a request is told apart by what the
// browser says of where it comes from: Sec-Fetch-Site when it sends one, the
// Origin header otherwise. A request carrying neither is not a browser's, and
// goes through: the API is meant to be called with curl and the like.
func SameOriginOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}

		if crossOrigin(c.Request) {
			c.AbortWithStatusJSON(http.StatusForbidden, model.Error{
				Error:   "cross_origin_request",
				Message: "This request was sent by another site on your behalf, and was refused",
			})
			return
		}

		c.Next()
	}
}

// crossOrigin reports whether a browser says the request comes from another
// site than the one it is sent to.
func crossOrigin(r *http.Request) bool {
	// "none" is the user typing the address or following a bookmark,
	// "same-origin" the web UI itself. A sibling subdomain is another site as
	// far as this instance is concerned.
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site != "same-origin" && site != "none"
	}

	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}

	// "null" is what an opaque origin, a sandboxed frame or a local file,
	// sends: nothing to compare, and nothing the web UI ever is.
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return true
	}

	// Behind a reverse proxy, the Host header may be the one of the backend;
	// the proxy then usually says the public one in X-Forwarded-Host. A
	// browser cannot set that header on a form submission, so trusting it
	// opens nothing.
	if strings.EqualFold(parsed.Host, r.Host) {
		return false
	}
	for _, forwarded := range strings.Split(r.Header.Get("X-Forwarded-Host"), ",") {
		if strings.EqualFold(parsed.Host, strings.TrimSpace(forwarded)) {
			return false
		}
	}

	return true
}
