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
	"fmt"
	"log"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"git.happydns.org/happyDeliver/internal/config"
)

// setupTrustedProxies restricts which peers may set client IP headers. Without
// it gin trusts every peer, so c.ClientIP() returns whatever X-Forwarded-For
// the caller sends and anyone can get around the per-IP rate limit by picking
// a new address on each request. An empty list (the default) trusts no
// proxy: callers are identified by their socket address.
func setupTrustedProxies(router *gin.Engine, cfg *config.Config) error {
	if err := router.SetTrustedProxies(cfg.TrustedProxies); err != nil {
		return fmt.Errorf("invalid -trusted-proxy value: %w", err)
	}

	return nil
}

// untrustedForwardedWarnInterval is how often warnUntrustedForwardedHeaders
// reports discarded client IP headers, so a flood of forged requests cannot
// flood the logs.
const untrustedForwardedWarnInterval = 15 * time.Minute

func trustedProxyPrefixes(cfg *config.Config) []netip.Prefix {
	return config.ParsePrefixes(cfg.TrustedProxies)
}

// warnUntrustedForwardedHeaders logs when a peer that is not a trusted proxy
// sends a client IP header: either a spoofing attempt, or a reverse proxy the
// operator forgot to declare. The header value is attacker controlled, and
// never logged.
//
// The peer is tested against the configured prefixes rather than inferred from
// ClientIP() falling back to the peer address: a trusted proxy also gets that
// fallback when it forwards a header gin cannot parse, and warning then would
// push the operator to widen a trust list that is already correct.
func warnUntrustedForwardedHeaders(cfg *config.Config) gin.HandlerFunc {
	trusted := trustedProxyPrefixes(cfg)

	// Unix nanos of the last warning. An atomic keeps the common case, a flood
	// of such headers, to a single load instead of a mutex on every request.
	var lastWarn atomic.Int64

	return func(c *gin.Context) {
		if c.GetHeader("X-Forwarded-For") != "" || c.GetHeader("X-Real-IP") != "" {
			if addrPort, err := netip.ParseAddrPort(c.Request.RemoteAddr); err == nil {
				peer := addrPort.Addr().Unmap()

				if !slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(peer) }) {
					warnUntrustedPeer(&lastWarn, peer)
				}
			}
		}

		c.Next()
	}
}

// warnUntrustedPeer emits the warning for peer unless one was already emitted
// less than untrustedForwardedWarnInterval ago.
func warnUntrustedPeer(lastWarn *atomic.Int64, peer netip.Addr) {
	previous := lastWarn.Load()

	now := time.Now().UnixNano()
	if now-previous <= int64(untrustedForwardedWarnInterval) {
		return
	}

	// Lost the race against a concurrent warning: that one covers this window.
	if !lastWarn.CompareAndSwap(previous, now) {
		return
	}

	log.Printf("%s: ignoring client IP header sent by an untrusted peer. If this address is your reverse proxy, declare it with -trusted-proxy; otherwise a client is trying to spoof its address.", peer)
}
