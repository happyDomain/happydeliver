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

package ogimage

import (
	"bytes"
	"encoding/json"
	"image/png"
	"os"
	"testing"

	"git.happydns.org/happyDeliver/internal/model"
)

// newRenderer loads the web app's build, which the tests need: they are
// skipped where it was not built.
func newRenderer(t *testing.T) *Renderer {
	t.Helper()
	if _, err := os.Stat("../build/img/og-report.png"); err != nil {
		t.Skip("web/build is not built")
	}
	r, err := New(os.DirFS("../build"))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const sampleReport = `{
	"id": "r", "test_id": "t", "score": 82, "grade": "B",
	"created_at": "2026-01-01T00:00:00Z", "source": "received",
	"summary": {
		"dns_score": 100, "dns_grade": "A+",
		"authentication_score": 95, "authentication_grade": "A",
		"spam_score": 100, "spam_grade": "A+",
		"blacklist_score": 75, "blacklist_grade": "B",
		"header_score": 96, "header_grade": "A",
		"content_score": 94, "content_grade": "A",
		"attachments_score": 0, "attachments_grade": ""
	},
	"authentication": {
		"spf": {"result": "pass", "domain": "example.com"},
		"dmarc": {"result": "pass", "domain": "example.com"},
		"issues": {"bimi": [{"type": "bimi_missing", "category": "branding", "severity": "low", "message": "No BIMI"}]}
	},
	"dns_results": {"from_domain": "example.com"},
	"blacklists": {"192.0.2.1": [{"rbl": "zen.spamhaus.org", "listed": true}]},
	"blacklist_issues": {"192.0.2.1": [{"type": "rbl_listed", "category": "reputation", "severity": "medium", "message": "Listed"}]},
	"spamassassin": {"score": 0, "required_score": 5, "is_spam": false, "deliverability_score": 100}
}`

func sample(t *testing.T) *model.Report {
	t.Helper()
	var r model.Report
	if err := json.Unmarshal([]byte(sampleReport), &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func TestRender(t *testing.T) {
	r := newRenderer(t)

	for name, domain := range map[string]string{
		"domain":    "example.com",
		"long":      "a-rather-long-subdomain.of-an-even-longer-example-domain.example.com",
		"no-domain": "",
		"unicode":   "例え.テスト",
	} {
		t.Run(name, func(t *testing.T) {
			out, err := r.Render(sample(t), domain)
			if err != nil {
				t.Fatal(err)
			}

			img, err := png.Decode(bytes.NewReader(out))
			if err != nil {
				t.Fatal(err)
			}
			if b := img.Bounds(); b.Dx() != Width || b.Dy() != Height {
				t.Errorf("image is %v", b.Size())
			}

			// OGIMAGE_PREVIEW=dir writes the images there, to look at them.
			if dir := os.Getenv("OGIMAGE_PREVIEW"); dir != "" {
				if err := os.WriteFile(dir+"/"+name+".png", out, 0o644); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// The background is shared: drawing one report must not leave anything on
// the next.
func TestRenderLeavesBackground(t *testing.T) {
	r := newRenderer(t)
	before := append([]byte(nil), r.background.Pix...)

	if _, err := r.Render(sample(t), "example.com"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, r.background.Pix) {
		t.Error("rendering changed the background")
	}
}

func BenchmarkRender(b *testing.B) {
	if _, err := os.Stat("../build/img/og-report.png"); err != nil {
		b.Skip("web/build is not built")
	}
	r, err := New(os.DirFS("../build"))
	if err != nil {
		b.Fatal(err)
	}
	var report model.Report
	if err := json.Unmarshal([]byte(sampleReport), &report); err != nil {
		b.Fatal(err)
	}

	for b.Loop() {
		if _, err := r.Render(&report, "example.com"); err != nil {
			b.Fatal(err)
		}
	}
}
