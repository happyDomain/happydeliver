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
	"net"
	"strings"
	"sync"
	"time"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

const (
	componentProbeTimeout = 2 * time.Second
	// componentProbeTTL keeps a public endpoint from opening connections to
	// every component per request.
	componentProbeTTL = 10 * time.Second
)

// componentAddrs tells where each bundled component listens: a host:port, or
// the path of a Unix socket. An empty address leaves the component out.
type componentAddrs struct {
	mta string
}

// componentProbe tells whether the bundled components accept connections.
type componentProbe struct {
	addrs componentAddrs

	mu        sync.Mutex
	checkedAt time.Time
	last      model.StatusComponents
}

// Check returns the state of each component, and whether all of them are up.
// The database is not one of them.
func (p *componentProbe) Check() (components model.StatusComponents, allUp bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.checkedAt.IsZero() || time.Since(p.checkedAt) >= componentProbeTTL {
		p.last = p.addrs.probe()
		p.checkedAt = time.Now()
	}

	allUp = true
	for _, state := range []*model.ComponentStatus{
		p.last.Mta,
	} {
		if state != nil && *state != model.ComponentStatusUp {
			allUp = false
		}
	}
	return p.last, allUp
}

func (a componentAddrs) probe() (components model.StatusComponents) {
	var wg sync.WaitGroup
	for _, c := range []struct {
		addr  string
		state **model.ComponentStatus
	}{
		{a.mta, &components.Mta},
	} {
		if c.addr != "" {
			wg.Go(func() { *c.state = utils.PtrTo(probeComponent(c.addr)) })
		}
	}
	wg.Wait()
	return components
}

// probeComponent only opens a connection, without waiting for an answer:
// Postfix serves very few connections at once (see docker/postfix/master.cf),
// so it answers late whenever it is busy, which does not make it down.
func probeComponent(addr string) model.ComponentStatus {
	network := "tcp"
	if strings.HasPrefix(addr, "/") {
		network = "unix"
	}

	conn, err := net.DialTimeout(network, addr, componentProbeTimeout)
	if err != nil {
		return model.ComponentStatusDown
	}
	conn.Close()
	return model.ComponentStatusUp
}
