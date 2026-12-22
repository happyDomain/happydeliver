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
)

const exporterMetrics = `# HELP go_goroutines Number of goroutines that currently exist.
# TYPE go_goroutines gauge
go_goroutines 424242
# HELP postfix_smtpd_connects_total Total number of incoming connections.
# TYPE postfix_smtpd_connects_total counter
postfix_smtpd_connects_total 12
# HELP postfix_up Whether scraping Postfix's metrics was successful.
# TYPE postfix_up gauge
postfix_up{path="/var/log/messages"} 1
`

func TestRelayPostfix(t *testing.T) {
	exporter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(exporterMetrics))
	}))
	defer exporter.Close()

	m := New()
	m.RelayPostfix(exporter.URL)

	got := scrape(t, m)
	expectLines(t, got,
		`postfix_smtpd_connects_total 12`,
		`postfix_up{path="/var/log/messages"} 1`,
		`happydeliver_postfix_exporter_up 1`,
		`happydeliver_analyses_total{trigger="received"} 0`,
	)
	if strings.Contains(got, "424242") {
		t.Error("the go_* metrics of the exporter were relayed")
	}
}

func TestRelayPostfixDown(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()

	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("postfix_smtpd_connects_total 12\n<html>"))
	}))
	defer garbage.Close()

	for name, url := range map[string]string{
		"unreachable": closed.URL,
		"error":       notFound.URL,
		"garbage":     garbage.URL,
	} {
		t.Run(name, func(t *testing.T) {
			m := New()
			m.RelayPostfix(url)

			got := scrape(t, m)
			expectLines(t, got,
				`happydeliver_postfix_exporter_up 0`,
				`happydeliver_analyses_total{trigger="received"} 0`,
			)
			if strings.Contains(got, "\npostfix_") {
				t.Error("partial metrics were relayed")
			}
		})
	}
}

func TestNoPostfixRelay(t *testing.T) {
	if strings.Contains(scrape(t, New()), "postfix") {
		t.Error("Postfix is mentioned although no exporter is configured")
	}
}
