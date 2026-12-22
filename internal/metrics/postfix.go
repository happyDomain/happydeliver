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
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

const (
	// postfixTimeout stays well below the 10 seconds Prometheus grants a
	// scrape by default, for our own metrics to get through without it.
	postfixTimeout = 3 * time.Second
	// postfixMaxSize bounds what is read from the exporter, whose metrics
	// weigh some tens of kilobytes.
	postfixMaxSize = 4 << 20
	// postfixPrefix starts the name of the metrics kept: the go_* and
	// process_* of the exporter would clash with ours.
	postfixPrefix = "postfix_"
)

// postfixExporter gathers the metrics of a postfix_exporter.
type postfixExporter struct {
	url    string
	client *http.Client
	down   atomic.Bool // to log changes only, not every scrape
}

// RelayPostfix serves the metrics of the postfix_exporter found at url along
// with the ones counted here.
func (m *Metrics) RelayPostfix(url string) {
	m.postfix = &postfixExporter{
		url:    url,
		client: &http.Client{Timeout: postfixTimeout},
	}
}

// Gather implements prometheus.Gatherer. It never fails: a metric tells
// whether the exporter answered.
func (p *postfixExporter) Gather() ([]*dto.MetricFamily, error) {
	families, err := p.fetch()

	if down := err != nil; p.down.Swap(down) != down {
		if down {
			log.Printf("No Postfix metrics: %v", err)
		} else {
			log.Println("Postfix metrics are back")
		}
	}

	up := 1.0
	if err != nil {
		up = 0
	}

	return append(families, &dto.MetricFamily{
		Name:   new("happydeliver_postfix_exporter_up"),
		Help:   new("Whether postfix_exporter gave its metrics."),
		Type:   dto.MetricType_GAUGE.Enum(),
		Metric: []*dto.Metric{{Gauge: &dto.Gauge{Value: &up}}},
	}), nil
}

func (p *postfixExporter) fetch() ([]*dto.MetricFamily, error) {
	resp, err := p.client.Get(p.url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", p.url, resp.Status)
	}

	parser := expfmt.NewTextParser(model.LegacyValidation)
	parsed, err := parser.TextToMetricFamilies(io.LimitReader(resp.Body, postfixMaxSize))
	if err != nil {
		return nil, fmt.Errorf("unable to read the metrics of %s: %w", p.url, err)
	}

	var families []*dto.MetricFamily
	for name, family := range parsed {
		if strings.HasPrefix(name, postfixPrefix) {
			families = append(families, family)
		}
	}
	return families, nil
}
