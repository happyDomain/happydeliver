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

package web

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/gin-gonic/gin"

	"git.happydns.org/happyDeliver/internal/config"
)

var titlePattern = regexp.MustCompile(`<title>([^<]*)</title>`)

func get(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	DeclareRoutes(config.DefaultConfig(), router)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	return w
}

func TestPageFile(t *testing.T) {
	for urlPath, want := range map[string]string{
		"/":                    "index.html",
		"/blacklist/":          "blacklist/index.html",
		"/bimi/":               "bimi/index.html",
		"/domain/":             "domain/index.html",
		"/blacklist/192.0.2.1": fallbackPage,
		"/history/":            fallbackPage,
		"/../bimi/":            "bimi/index.html",
		"/unknown":             fallbackPage,
	} {
		if got := pageFile(urlPath); got != want {
			t.Errorf("pageFile(%q) = %q, want %q", urlPath, got, want)
		}
	}
}

// TestPrerenderedPages checks that the pages meant to be indexed are served
// prerendered, with their own title, and still get the app config.
func TestPrerenderedPages(t *testing.T) {
	for urlPath, want := range map[string]string{
		"/":           "HappyDeliver - Test Your Email Deliverability",
		"/blacklist/": "Blacklist Check - HappyDeliver",
		"/bimi/":      "BIMI Checker - HappyDeliver",
		"/domain/":    "Domain Test - HappyDeliver",
	} {
		w := get(t, urlPath)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d", urlPath, w.Code)
		}

		body := w.Body.String()
		if m := titlePattern.FindAllStringSubmatch(body, -1); len(m) != 1 || m[0][1] != want {
			t.Errorf("GET %s: titles %q, want one %q", urlPath, m, want)
		}
		if !regexp.MustCompile(`<meta name="description" content="[^"]+"`).MatchString(body) {
			t.Errorf("GET %s: no description", urlPath)
		}
		if !regexp.MustCompile(`<script id="app-config"`).MatchString(body) {
			t.Errorf("GET %s: no app config", urlPath)
		}
	}
}

// TestFallbackPageTitle checks that a page the SPA renders in the browser is
// still served with a title.
func TestFallbackPageTitle(t *testing.T) {
	body := get(t, "/history/").Body.String()
	if m := titlePattern.FindAllStringSubmatch(body, -1); len(m) != 1 || m[0][1] != defaultMeta.Title {
		t.Errorf("titles %q, want one %q", m, defaultMeta.Title)
	}
}

// TestDevProxyAppFiles checks that the files SvelteKit's dev server serves
// under /_app/ reach it: the client imports /_app/env.js once a route is
// prerendered, and does not start without it.
func TestDevProxyAppFiles(t *testing.T) {
	vite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		w.Write([]byte("export const env={}"))
	}))
	defer vite.Close()

	cfg := config.DefaultConfig()
	cfg.DevProxy = vite.URL

	gin.SetMode(gin.TestMode)
	router := gin.New()
	DeclareRoutes(cfg, router)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/_app/env.js", nil))
	if w.Code != http.StatusOK || w.Body.String() != "export const env={}" {
		t.Errorf("GET /_app/env.js: status %d, body %q", w.Code, w.Body.String())
	}
}
