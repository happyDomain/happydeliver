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
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/storage"
)

func newTestStore(t *testing.T) storage.Storage {
	t.Helper()

	store, err := storage.NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

// TestRestoreLastReports checks that a restart finds the last reports back.
func TestRestoreLastReports(t *testing.T) {
	store := newTestStore(t)
	cfg := config.DefaultConfig()
	cfg.MetricsToken = "s3cret"

	scrape := func() string {
		w := httptest.NewRecorder()
		newMetrics(cfg, store).Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return w.Body.String()
	}
	const metric = `happydeliver_last_report_timestamp_seconds{trigger="received"} `

	if strings.Contains(scrape(), metric) {
		t.Error("a last report from an empty database")
	}

	before := float64(time.Now().Unix())
	if _, err := store.CreateReport(uuid.New(), []byte("raw"), []byte(`{"source":"received"}`), nil); err != nil {
		t.Fatal(err)
	}

	_, after, found := strings.Cut(scrape(), metric)
	if !found {
		t.Fatal("the last report was not restored")
	}
	line, _, _ := strings.Cut(after, "\n")
	if got, err := strconv.ParseFloat(line, 64); err != nil || got < before {
		t.Errorf("last report at %q, want at least %v", line, before)
	}
}

func TestMetricsRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newTestStore(t)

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
			counters := newMetrics(cfg, store)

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
