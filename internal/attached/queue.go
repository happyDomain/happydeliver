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

// Package attached analyzes in the background the messages attached to the
// analyzed ones, so that the report of a message never waits for theirs.
package attached

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"runtime/debug"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/quota"
	"git.happydns.org/happyDeliver/internal/storage"
)

const (
	// workers is how many attached messages are analyzed at the same time, on
	// top of the messages being uploaded, reanalyzed or received.
	workers = 2
	// maxQueued bounds the attached messages waiting for a worker.
	maxQueued = 100
)

// Analyzer analyzes the message with this SHA-256 that rawEmail attaches.
type Analyzer interface {
	AnalyzeAttached(rawEmail []byte, parentID uuid.UUID, sha256 string) (*model.AttachedEmail, error)
}

// job names an attached message rather than holding it: a queue of whole
// emails could fill the memory.
type job struct {
	parentID uuid.UUID
	sha256   string
}

// Queue holds the attached messages waiting for their analysis. It lives in
// memory only: see storage.AbandonPendingAttached for those a restart loses.
//
// A nil Queue analyzes nothing, leaving every message to be requested.
type Queue struct {
	store         storage.Storage
	analyzer      Analyzer
	maxPerMessage int
	perIP         *quota.Limiter
	jobs          chan job
}

// NewQueue creates a queue analyzing at most maxPerMessage of the messages one
// attaches. perIP is the allowance in analyses of each IP, shared with the API
// and the LMTP receiver; nil lifts it.
func NewQueue(store storage.Storage, analyzer Analyzer, maxPerMessage uint, perIP *quota.Limiter) *Queue {
	return &Queue{
		store:         store,
		analyzer:      analyzer,
		maxPerMessage: int(min(maxPerMessage, math.MaxInt32)),
		perIP:         perIP,
		jobs:          make(chan job, maxQueued),
	}
}

// Start runs the workers until ctx is done.
func (q *Queue) Start(ctx context.Context) {
	for range workers {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-q.jobs:
					q.run(j)
				}
			}
		}()
	}
}

// Plan marks in report, before it is stored, the attached messages that Submit
// is to queue once it is.
func (q *Queue) Plan(report *model.Report) {
	if q != nil {
		report.PlanAttached(q.maxPerMessage)
	}
}

// Submit queues the messages Plan marked in the report of parentID, which must
// be stored. Each is counted in the allowance of ip, the client that sent or
// uploaded the parent, unless empty. Those that do not fit in the allowance or
// in the queue are left to be requested. Submit does not wait for any analysis.
func (q *Queue) Submit(parentID uuid.UUID, ip string, report *model.Report) {
	if q == nil {
		return
	}
	for _, sha256 := range report.PendingAttached() {
		if !q.enqueue(job{parentID, sha256}, ip) {
			q.giveUp(job{parentID, sha256}, model.AttachedReportMissingNotRequested)
		}
	}
}

func (q *Queue) enqueue(j job, ip string) bool {
	cancel := func() {}
	if ip != "" {
		var ok bool
		if cancel, ok, _ = q.perIP.Reserve(quota.IPKey(ip)); !ok {
			return false
		}
	}
	select {
	case q.jobs <- j:
		return true
	default:
		cancel()
		return false
	}
}

func (q *Queue) run(j job) {
	reportJSON, rawEmail, err := q.store.GetReport(j.parentID)
	if errors.Is(err, storage.ErrNotFound) {
		return // expired meanwhile
	}
	var parent model.Report
	if err == nil {
		err = json.Unmarshal(reportJSON, &parent)
	}
	if err == nil && parent.AttachedReportOf(j.sha256) != nil {
		return // requested meanwhile
	}

	var analyzed *model.AttachedEmail
	if err == nil {
		analyzed, err = q.analyze(rawEmail, j)
	}
	if err == nil {
		_, err = q.store.LinkAttached(j.parentID, j.sha256, analyzed)
	}
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		log.Printf("Unable to analyze the message attached to %s (%s): %v", j.parentID, j.sha256, err)
		q.giveUp(j, model.AttachedReportMissingError)
	}
}

// analyze turns a panic into an error: nothing recovers one in a worker, where
// a single message would bring the server down.
func (q *Queue) analyze(rawEmail []byte, j job) (analyzed *model.AttachedEmail, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v\n%s", r, debug.Stack())
		}
	}()
	return q.analyzer.AnalyzeAttached(rawEmail, j.parentID, j.sha256)
}

func (q *Queue) giveUp(j job, reason model.AttachedReportMissing) {
	if err := q.store.SetAttachedMissing(j.parentID, j.sha256, reason); err != nil && !errors.Is(err, storage.ErrNotFound) {
		log.Printf("Unable to record that the message attached to %s (%s) was not analyzed: %v", j.parentID, j.sha256, err)
	}
}
