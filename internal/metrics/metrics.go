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

// Package metrics counts what this instance does, for Prometheus.
//
// No label ever carries a domain, an address or a test ID: these are private,
// and each distinct value would be one more time series, whose number whoever
// sends a message would choose.
package metrics

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/sections"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/internal/version"
)

// Trigger is what made an analysis run.
type Trigger string

const (
	TriggerReceived   Trigger = "received"
	TriggerUploaded   Trigger = "uploaded"
	TriggerReanalyzed Trigger = "reanalyzed"
)

const (
	// gradeUngraded counts the sections that could not be graded, and the
	// reports left without grade nor score for want of an authentication one.
	gradeUngraded = "ungraded"
	resultPass    = "pass"
	// resultAbsent counts the messages without any result for a method.
	resultAbsent = "absent"
	// valueOther stands for any value this package does not know.
	valueOther = "other"
)

// allSections lists the sections a report can have, as its page shows them:
// attachments are only there once graded.
var allSections = sections.Summaries(&model.Report{
	Summary: &model.ScoreSummary{AttachmentsGrade: model.ScoreSummaryAttachmentsGradeA},
})

// Metrics holds the counters of this instance. A nil Metrics counts nothing.
type Metrics struct {
	registry *prometheus.Registry

	analyses       *prometheus.CounterVec
	analysisErrors *prometheus.CounterVec
	grades         *prometheus.CounterVec
	sectionGrades  *prometheus.CounterVec
	scores         prometheus.Histogram
	sectionScores  *prometheus.SummaryVec
	lastReport     *prometheus.GaugeVec
	authResults    *prometheus.CounterVec
	httpRequests   *prometheus.CounterVec

	postfix *postfixExporter // nil: no Postfix metrics
}

// New returns counters starting from zero.
func New() *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		analyses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "happydeliver_analyses_total",
			Help: "Analyses completed, by what triggered them.",
		}, []string{"trigger"}),
		analysisErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "happydeliver_analysis_errors_total",
			Help: "Analyses that failed, or whose report could not be stored.",
		}, []string{"trigger"}),
		grades: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "happydeliver_report_grades_total",
			Help: "New reports by grade, reanalyses excluded.",
		}, []string{"grade"}),
		sectionGrades: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "happydeliver_section_grades_total",
			Help: "New reports by grade of each of their sections, reanalyses excluded.",
		}, []string{"section", "grade"}),
		scores: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "happydeliver_report_score",
			Help:    "Score of the new graded reports, out of 100, reanalyses excluded.",
			Buckets: prometheus.LinearBuckets(10, 10, 10),
		}),
		sectionScores: prometheus.NewSummaryVec(prometheus.SummaryOpts{
			Name: "happydeliver_section_score",
			Help: "Score of each graded section of the new reports, out of 100, reanalyses excluded.",
		}, []string{"section"}),
		lastReport: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "happydeliver_last_report_timestamp_seconds",
			Help: "Unix time of the last new report, by what triggered it, reanalyses excluded. Absent until there is one.",
		}, []string{"trigger"}),
		authResults: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "happydeliver_auth_results_total",
			Help: "New reports by authentication result, reanalyses excluded. Each report counts once per method: one pass is enough for a method with several results, such as DKIM.",
		}, []string{"method", "result"}),
		httpRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "happydeliver_http_requests_total",
			Help: "HTTP requests answered, by route pattern.",
		}, []string{"route", "method", "code"}),
	}

	buildInfo := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "happydeliver_build_info",
		Help: "Always 1, labelled with the running version.",
	}, []string{"version"})
	buildInfo.WithLabelValues(version.Version).Set(1)

	m.registry.MustRegister(
		m.analyses, m.analysisErrors, m.grades, m.sectionGrades, m.scores, m.sectionScores, m.lastReport, m.authResults, m.httpRequests, buildInfo,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	// increase() misses the first event of a series that appears with it
	for _, trigger := range []Trigger{TriggerReceived, TriggerUploaded, TriggerReanalyzed} {
		m.analyses.WithLabelValues(string(trigger))
		m.analysisErrors.WithLabelValues(string(trigger))
	}
	for _, grade := range []string{"A+", "A", "B", "C", "D", "E", "F", gradeUngraded} {
		m.grades.WithLabelValues(grade)
		for _, section := range allSections {
			m.sectionGrades.WithLabelValues(string(section.Key), grade)
		}
	}
	for _, section := range allSections {
		m.sectionScores.WithLabelValues(string(section.Key))
	}
	for _, method := range authMethods {
		for _, result := range []string{resultPass, "fail", "none", resultAbsent} {
			m.authResults.WithLabelValues(method.name, result)
		}
	}

	return m
}

// AnalysisDone counts an analysis whose report was stored. The report of a
// reanalysis is not counted again: its message already was.
func (m *Metrics) AnalysisDone(trigger Trigger, reportJSON []byte) {
	if m == nil {
		return
	}

	m.analyses.WithLabelValues(string(trigger)).Inc()
	if trigger == TriggerReanalyzed {
		return
	}
	m.LastReport(trigger, time.Now())

	var report model.Report
	if err := json.Unmarshal(reportJSON, &report); err != nil {
		log.Printf("Unable to read a report for the metrics: %v", err)
		return
	}

	m.grades.WithLabelValues(gradeLabel(string(utils.Deref(report.Grade)))).Inc()

	sectionGrades := map[sections.Key]string{}
	for _, section := range sections.Summaries(&report) {
		sectionGrades[section.Key] = section.Grade
		// The score of a section left ungraded is a mere placeholder
		if model.ReportGrade(section.Grade).Valid() {
			m.sectionScores.WithLabelValues(string(section.Key)).Observe(float64(section.Score))
		}
	}
	for _, section := range allSections {
		m.sectionGrades.WithLabelValues(string(section.Key), gradeLabel(sectionGrades[section.Key])).Inc()
	}

	if report.Score != nil {
		m.scores.Observe(float64(*report.Score))
	}

	authentication := utils.Deref(report.Authentication)
	for _, method := range authMethods {
		m.authResults.WithLabelValues(method.name, method.result(authentication)).Inc()
	}
}

// LastReport records when the last report made by trigger was.
func (m *Metrics) LastReport(trigger Trigger, at time.Time) {
	if m == nil {
		return
	}
	m.lastReport.WithLabelValues(string(trigger)).Set(float64(at.Unix()))
}

// gradeLabel returns grade as a label value.
func gradeLabel(grade string) string {
	switch {
	case grade == "":
		return gradeUngraded
	case !model.ReportGrade(grade).Valid():
		return valueOther
	default:
		return grade
	}
}

// AnalysisFailed counts an analysis that ended without a stored report.
func (m *Metrics) AnalysisFailed(trigger Trigger) {
	if m == nil {
		return
	}
	m.analysisErrors.WithLabelValues(string(trigger)).Inc()
}

// Handler serves the metrics in the format the scraper asks for.
func (m *Metrics) Handler() http.Handler {
	gatherers := prometheus.Gatherers{m.registry}
	if m.postfix != nil {
		gatherers = append(gatherers, m.postfix)
	}

	// Should a metric of the exporter be inconsistent, serve all the others
	return promhttp.HandlerFor(gatherers, promhttp.HandlerOpts{
		ErrorLog:      log.Default(),
		ErrorHandling: promhttp.ContinueOnError,
	})
}
