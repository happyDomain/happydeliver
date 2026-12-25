// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025 happyDomain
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
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"

	blacklist "git.happydns.org/checker-blacklist/checker"
	"git.happydns.org/happyDeliver/internal/api"
	"git.happydns.org/happyDeliver/internal/attached"
	"git.happydns.org/happyDeliver/internal/checkerhost"
	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/lmtp"
	"git.happydns.org/happyDeliver/internal/mailservers"
	"git.happydns.org/happyDeliver/internal/quota"
	"git.happydns.org/happyDeliver/internal/reputation"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/pkg/analyzer"
	"git.happydns.org/happyDeliver/pkg/urlprobe"
	"git.happydns.org/happyDeliver/web"
)

// RunServer starts the API server and LMTP server
func RunServer(cfg *config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}

	// Initialize storage
	store, err := storage.NewStorage(cfg.Database.Type, cfg.Database.DSN)
	if err != nil {
		return err
	}
	defer store.Close()

	log.Printf("Connected to %s database", cfg.Database.Type)

	// Start cleanup service for old reports
	ctx := context.Background()
	cleanupSvc := NewCleanupService(store, cfg.ReportRetention)
	cleanupSvc.Start(ctx)
	defer cleanupSvc.Stop()

	// Shared by HTTP and LMTP, so that neither side gets around the other
	analyses := quota.New(cfg.AnalysisRateLimit, time.Minute)

	// Shared by HTTP and LMTP, for the bounds to hold across both
	probes := urlprobe.NewGate(urlprobe.MaxConcurrentProbes, urlprobe.MaxConcurrentProbesPerDomain, urlprobe.MaxConcurrentProbesPerAddress)

	counters := newMetrics(cfg, store)

	// Create analyzer adapter for API
	analyzerAdapter := analyzer.NewAPIAdapter(cfg)
	analyzerAdapter.LimitProbes(probes)

	// Analyses of attached messages the previous run did not get to: nothing
	// is running yet, so none of them will ever end. They are not resumed, as
	// a message that brings the server down would do so at each start.
	abandoned, err := store.AbandonPendingAttached()
	if err != nil {
		log.Printf("Unable to clear the pending analyses of attached messages: %v", err)
	}
	if abandoned > 0 {
		log.Printf("%d reports had attached messages waiting for their analysis, left to be requested", abandoned)
	}
	attachedQueue := attached.NewQueue(store, analyzerAdapter, cfg.Analysis.MaxAttachedAnalyses, analyses)
	attachedQueue.Start(ctx)

	// Start LMTP server in background
	go func() {
		if err := lmtp.StartServer(cfg.Email.LMTPAddr, store, cfg, analyses, probes, attachedQueue, counters); err != nil {
			log.Fatalf("Failed to start LMTP server: %v", err)
		}
	}()

	// Create API handler
	blacklistChecker := reputation.NewChecker(blacklist.Provider(), cfg.Analysis.Blacklist).WithHost(checkerhost.FromConfig(cfg))
	handler := api.NewAPIHandler(store, cfg, analyzerAdapter, blacklistChecker, analyses).WithAttached(attachedQueue).WithMetrics(counters)
	if svc := mailservers.NewFromConfig(cfg); svc != nil {
		handler.WithMailServers(svc)
	}

	// Keep the blacklist feed caches warm so no check pays for filling them
	warmupSvc := NewBlacklistWarmupService(blacklistChecker, cfg)
	warmupSvc.Start(ctx)
	defer warmupSvc.Stop()

	// Set up Gin router
	if os.Getenv("GIN_MODE") == "" {
		gin.SetMode(gin.ReleaseMode)
	}
	router := gin.New()

	// Never let a caller pick the address it is rate limited under
	if err := setupTrustedProxies(router, cfg); err != nil {
		return err
	}

	router.Use(restoreHeadMethod, gin.Logger(), counters.CountRequests(), gin.Recovery(), warnUntrustedForwardedHeaders(cfg))

	apiGroup := router.Group("/api")

	if cfg.RateLimit > 0 {
		// 2x to handle burst
		apiGroup.Use(rateLimiter(2*time.Second, 2*cfg.RateLimit))
	}

	// Refuse the state-changing requests another site makes a browser send
	apiGroup.Use(api.SameOriginOnly())

	// Register API routes
	api.RegisterHandlers(apiGroup, handler)
	declareMetricsRoute(router, cfg, counters)
	web.DeclareRoutes(cfg, store, router, reportImageLimits(cfg)...)

	// Start API server
	log.Printf("Starting API server on %s", cfg.Bind)
	log.Printf("Test email domain: %s", cfg.Email.Domain)

	// No WriteTimeout: an analysis may legitimately take long before its
	// response is written.
	srv := &http.Server{
		Addr:              cfg.Bind,
		Handler:           routeHeadAsGet(router.Handler()),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute, // a MaxMessageSize EML over a slow uplink
		IdleTimeout:       2 * time.Minute,
	}

	if err := srv.ListenAndServe(); err != nil {
		return err
	}

	return nil
}
