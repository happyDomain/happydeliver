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
	"errors"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"

	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/metrics"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/storage"
)

// newMetrics returns the counters of this instance, or nil, which counts
// nothing, when no token gives access to them.
func newMetrics(cfg *config.Config, store storage.Storage) *metrics.Metrics {
	if cfg.MetricsToken == "" {
		return nil
	}

	log.Println("Serving Prometheus metrics on /metrics")
	counters := metrics.New()
	if postfixExporterURL != "" {
		counters.RelayPostfix(postfixExporterURL)
	}
	restoreLastReports(counters, store)
	return counters
}

// restoreLastReports gives counters the dates of the last reports stored, for
// a restart not to forget them.
func restoreLastReports(counters *metrics.Metrics, store storage.Storage) {
	for trigger, source := range map[metrics.Trigger]model.TestSummarySource{
		metrics.TriggerReceived: model.TestSummarySourceReceived,
		metrics.TriggerUploaded: model.TestSummarySourceUploaded,
	} {
		date, err := store.LastReportDate(source)
		if err == nil {
			counters.LastReport(trigger, date)
		} else if !errors.Is(err, storage.ErrNotFound) {
			log.Printf("Unable to read the date of the last %s report for the metrics: %v", source, err)
		}
	}
}

// declareMetricsRoute serves counters on /metrics to those who hold the token.
func declareMetricsRoute(router *gin.Engine, cfg *config.Config, counters *metrics.Metrics) {
	if counters == nil {
		// Left undeclared, the path would get a page of the web interface,
		// with a 200
		router.GET("/metrics", func(c *gin.Context) {
			c.String(http.StatusNotFound, "Metrics are disabled on this instance\n")
		})
		return
	}

	router.GET("/metrics", metrics.RequireBearer(cfg.MetricsToken), gin.WrapH(counters.Handler()))
}
