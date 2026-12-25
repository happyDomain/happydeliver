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

package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()

	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("scrape answered %d: %s", w.Code, w.Body)
	}
	return w.Body.String()
}

func expectLines(t *testing.T, got string, want ...string) {
	t.Helper()

	for _, line := range want {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q", line)
		}
	}
}

func TestAnalysisDone(t *testing.T) {
	m := New()
	graded := []byte(`{"score":85,"grade":"B","summary":{"dns_grade":"A+","dns_score":100,"authentication_grade":"C","authentication_score":70},"authentication":{
		"spf":{"result":"softfail","domain":"example.com"},
		"dkim":[{"result":"fail"},{"result":"pass"}],
		"dmarc":{"result":"pass"},
		"bimi":{"result":"skipped"},
		"iprev":{"result":"pass","ip":"192.0.2.1"},
		"x_return_mx":[{"result":"warn","domain":"example.com"}],
		"issues":{}}}`)

	m.AnalysisDone(TriggerReceived, graded)
	m.AnalysisDone(TriggerReanalyzed, graded)
	m.AnalysisDone(TriggerUploaded, []byte(`{}`))
	m.AnalysisFailed(TriggerUploaded)

	got := scrape(t, m)
	expectLines(t, got,
		`happydeliver_analyses_total{trigger="received"} 1`,
		`happydeliver_analyses_total{trigger="reanalyzed"} 1`,
		`happydeliver_analyses_total{trigger="uploaded"} 1`,
		`happydeliver_analysis_errors_total{trigger="uploaded"} 1`,
		`happydeliver_report_grades_total{grade="B"} 1`,
		`happydeliver_report_grades_total{grade="ungraded"} 1`,
		`happydeliver_report_grades_total{grade="A+"} 0`,
		`happydeliver_section_grades_total{grade="A+",section="dns"} 1`,
		`happydeliver_section_grades_total{grade="ungraded",section="dns"} 1`,
		`happydeliver_section_grades_total{grade="C",section="authentication"} 1`,
		`happydeliver_section_grades_total{grade="ungraded",section="attachments"} 2`,
		`happydeliver_section_grades_total{grade="F",section="content"} 0`,
		`happydeliver_section_score_sum{section="dns"} 100`,
		`happydeliver_section_score_count{section="dns"} 1`,
		`happydeliver_section_score_sum{section="authentication"} 70`,
		`happydeliver_section_score_count{section="content"} 0`,
		`happydeliver_report_score_sum 85`,
		`happydeliver_report_score_count 1`,
		`happydeliver_auth_results_total{method="spf",result="softfail"} 1`,
		`happydeliver_auth_results_total{method="dkim",result="pass"} 1`,
		`happydeliver_auth_results_total{method="dkim",result="fail"} 0`,
		`happydeliver_auth_results_total{method="dmarc",result="pass"} 1`,
		`happydeliver_auth_results_total{method="dmarc",result="absent"} 1`,
		`happydeliver_auth_results_total{method="bimi",result="skipped"} 1`,
		`happydeliver_auth_results_total{method="iprev",result="pass"} 1`,
		`happydeliver_auth_results_total{method="x_return_mx",result="warn"} 1`,
		`happydeliver_auth_results_total{method="arc",result="absent"} 2`,
	)
	for _, leak := range []string{"example.com", "192.0.2.1"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q leaked into the metrics", leak)
		}
	}
	if strings.Contains(got, `method="issues"`) {
		t.Error("the issues were taken for a method")
	}
}

func TestAnalysisDoneUnknownValues(t *testing.T) {
	m := New()
	m.AnalysisDone(TriggerUploaded, []byte(`{"grade":"Z","authentication":{"spf":{"result":"evil.example.com"}}}`))

	got := scrape(t, m)
	expectLines(t, got,
		`happydeliver_report_grades_total{grade="other"} 1`,
		`happydeliver_auth_results_total{method="spf",result="other"} 1`,
	)
	if strings.Contains(got, "evil") {
		t.Error("a value of the message became a label")
	}
}

func TestLastReport(t *testing.T) {
	m := New()
	if got := scrape(t, m); strings.Contains(got, "happydeliver_last_report_timestamp_seconds{") {
		t.Error("a last report without any report")
	}

	m.LastReport(TriggerReceived, time.Unix(1000, 0))
	m.AnalysisDone(TriggerReanalyzed, []byte(`{}`))
	got := scrape(t, m)
	expectLines(t, got, `happydeliver_last_report_timestamp_seconds{trigger="received"} 1000`)
	if strings.Contains(got, `happydeliver_last_report_timestamp_seconds{trigger="reanalyzed"}`) {
		t.Error("a reanalysis was taken for a new report")
	}

	m.AnalysisDone(TriggerReceived, []byte(`{}`))
	if strings.Contains(scrape(t, m), `happydeliver_last_report_timestamp_seconds{trigger="received"} 1000`+"\n") {
		t.Error("a new report did not move the date")
	}
}

func TestNilMetrics(t *testing.T) {
	var m *Metrics
	m.AnalysisDone(TriggerReceived, []byte(`{}`))
	m.AnalysisFailed(TriggerReceived)
	m.LastReport(TriggerReceived, time.Now())
}

func TestCountRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	m := New()
	router := gin.New()
	router.Use(m.CountRequests())
	router.GET("/test/:testid", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/test/secret-id"},
		{http.MethodGet, "/nowhere/example.com"},
		{"BREW", "/test/secret-id"},
	} {
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(r.method, r.path, nil))
	}

	got := scrape(t, m)
	expectLines(t, got,
		`happydeliver_http_requests_total{code="200",method="GET",route="/test/:testid"} 1`,
		`happydeliver_http_requests_total{code="404",method="GET",route="other"} 1`,
		`happydeliver_http_requests_total{code="404",method="other",route="other"} 1`,
	)
	for _, leak := range []string{"secret-id", "example.com", "BREW"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q leaked into the metrics", leak)
		}
	}
}

func TestRequireBearer(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, tt := range []struct {
		name, token, header string
		want                int
	}{
		{"right token", "s3cret", "Bearer s3cret", http.StatusOK},
		{"scheme in lower case", "s3cret", "bearer s3cret", http.StatusOK},
		{"wrong token", "s3cret", "Bearer other", http.StatusUnauthorized},
		{"no header", "s3cret", "", http.StatusUnauthorized},
		{"no scheme", "s3cret", "s3cret", http.StatusUnauthorized},
		{"other scheme", "s3cret", "Basic s3cret", http.StatusUnauthorized},
		{"empty token configured", "", "Bearer ", http.StatusUnauthorized},
	} {
		t.Run(tt.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/metrics", RequireBearer(tt.token), func(c *gin.Context) { c.Status(http.StatusOK) })

			r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)

			if w.Code != tt.want {
				t.Errorf("got %d, want %d", w.Code, tt.want)
			}
			if w.Code == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
				t.Error("401 without WWW-Authenticate")
			}
		})
	}
}
