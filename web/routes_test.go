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

package web

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/internal/utils"
)

type fakeSummaries map[uuid.UUID]*model.TestSummary

func (f fakeSummaries) GetReportSummary(testID uuid.UUID) (*model.TestSummary, error) {
	if summary, ok := f[testID]; ok {
		return summary, nil
	}
	return nil, storage.ErrNotFound
}

// GetReportJSON makes up the report of a summary: its grade and domain are
// all the image of a report needs.
func (f fakeSummaries) GetReportJSON(testID uuid.UUID) ([]byte, error) {
	summary, ok := f[testID]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return json.Marshal(model.Report{
		Score:      summary.Score,
		Grade:      (*model.ReportGrade)(summary.Grade),
		DnsResults: &model.DNSResults{FromDomain: *summary.FromDomain},
	})
}

var (
	reportID      = uuid.MustParse("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
	shadyReportID = uuid.MustParse("6ba7b811-9dad-11d1-80b4-00c04fd430c8")
	pendingID     = uuid.MustParse("6ba7b812-9dad-11d1-80b4-00c04fd430c8")
	ungradedID    = uuid.MustParse("6ba7b813-9dad-11d1-80b4-00c04fd430c8")

	summaries = fakeSummaries{
		reportID: {
			Score:      utils.PtrTo(85),
			Grade:      utils.PtrTo(model.TestSummaryGradeB),
			FromDomain: utils.PtrTo("example.com"),
		},
		shadyReportID: {
			Score:      utils.PtrTo(12),
			Grade:      utils.PtrTo(model.TestSummaryGradeF),
			FromDomain: utils.PtrTo("<b>example.com</b>"),
		},
		// Authentication could not be graded: no overall score nor grade
		ungradedID: {
			FromDomain: utils.PtrTo("example.com"),
		},
	}
)

var titlePattern = regexp.MustCompile(`<title>([^<]*)</title>`)

func get(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()
	return getWith(t, config.DefaultConfig(), target)
}

func getWith(t *testing.T, cfg *config.Config, target string) *httptest.ResponseRecorder {
	t.Helper()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	DeclareRoutes(cfg, summaries, router)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	return w
}

// TestAppConfigEmlUpload checks that the UI is only told about the EML upload
// when the instance accepts it.
func TestAppConfigEmlUpload(t *testing.T) {
	savedHead := CustomHeadHTML
	t.Cleanup(func() { CustomHeadHTML = savedHead })

	for _, disabled := range []bool{false, true} {
		// DeclareRoutes appends the config to it
		CustomHeadHTML = ""

		cfg := config.DefaultConfig()
		cfg.DisableEmlUpload = disabled

		body := getWith(t, cfg, "/").Body.String()
		if !strings.Contains(body, `id="app-config"`) {
			t.Fatalf("DisableEmlUpload = %v: no app config in the page", disabled)
		}
		if got := strings.Contains(body, `"eml_upload_enabled": true`); got == disabled {
			t.Errorf("DisableEmlUpload = %v: eml_upload_enabled = %v", disabled, got)
		}
	}
}

// TestAppConfigReportRetention checks that the UI is told when the reports are
// kept for ever: without it, it takes the retention as unknown.
func TestAppConfigReportRetention(t *testing.T) {
	savedHead := CustomHeadHTML
	t.Cleanup(func() { CustomHeadHTML = savedHead })
	CustomHeadHTML = ""

	cfg := config.DefaultConfig()
	cfg.ReportRetention = 0

	if body := getWith(t, cfg, "/").Body.String(); !strings.Contains(body, `"report_retention": 0`) {
		t.Error("no report_retention in the page")
	}
}

func TestPageFile(t *testing.T) {
	for urlPath, want := range map[string]string{
		"/":                    "index.html",
		"/blacklist/":          "blacklist/index.html",
		"/bimi/":               "bimi/index.html",
		"/domain/":             "domain/index.html",
		"/blacklist/192.0.2.1": fallbackPage,
		"/history/":            fallbackPage,
		"/../bimi/":            "bimi/index.html",
		"/unknown":             fallbackPage,
	} {
		if got := pageFile(urlPath); got != want {
			t.Errorf("pageFile(%q) = %q, want %q", urlPath, got, want)
		}
	}
}

// TestPrerenderedPages checks that the pages meant to be indexed are served
// prerendered, with their own title, and still get the app config.
func TestPrerenderedPages(t *testing.T) {
	for urlPath, want := range map[string]string{
		"/":           "HappyDeliver - Test Your Email Deliverability",
		"/blacklist/": "Blacklist Check - HappyDeliver",
		"/bimi/":      "BIMI Checker - HappyDeliver",
		"/domain/":    "Domain Test - HappyDeliver",
	} {
		w := get(t, urlPath)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d", urlPath, w.Code)
		}

		body := w.Body.String()
		if m := titlePattern.FindAllStringSubmatch(body, -1); len(m) != 1 || m[0][1] != want {
			t.Errorf("GET %s: titles %q, want one %q", urlPath, m, want)
		}
		if !regexp.MustCompile(`<meta name="description" content="[^"]+"`).MatchString(body) {
			t.Errorf("GET %s: no description", urlPath)
		}
		if !regexp.MustCompile(`<script id="app-config"`).MatchString(body) {
			t.Errorf("GET %s: no app config", urlPath)
		}
	}
}

// TestFallbackPageMeta checks the title and description the pages the SPA
// renders in the browser are served with, and that they stay out of search
// engines.
func TestFallbackPageMeta(t *testing.T) {
	short := func(id uuid.UUID) string { return utils.UUIDToBase32(id)[:7] }

	for _, tt := range []struct {
		target, title, description string
	}{
		{"/blacklist/192.0.2.1", "192.0.2.1 - Blacklist Check - HappyDeliver", blacklistDescription},
		{"/blacklist/2001:DB8::0001", "2001:db8::1 - Blacklist Check - HappyDeliver", blacklistDescription},
		{"/blacklist/fe80::1%25%3Cb%3E", "Blacklist Check - HappyDeliver", blacklistDescription},
		{"/blacklist/example.com", "Blacklist Check - HappyDeliver", blacklistDescription},
		{"/bimi/example.com", "example.com - BIMI Checker - HappyDeliver", bimiDescription},
		{"/bimi/xn--xample-9ua.com", "éxample.com - BIMI Checker - HappyDeliver", bimiDescription},
		{"/bimi/%3Cscript%3Ealert(1)", "BIMI Checker - HappyDeliver", bimiDescription},
		{"/domain/Example.COM.", "example.com - Domain Test - HappyDeliver", domainDescription},
		{"/domain/a%20b", "Domain Test - HappyDeliver", domainDescription},
		{"/domain/%22example.com", "Domain Test - HappyDeliver", domainDescription},
		{"/test/" + utils.UUIDToBase32(reportID), "Test of example.com " + short(reportID) + " - HappyDeliver", "Deliverability score: 85/100 (grade B)."},
		{"/test/" + utils.UUIDToBase32(shadyReportID), "Test " + short(shadyReportID) + " - HappyDeliver", "Deliverability score: 12/100 (grade F)."},
		{"/test/" + utils.UUIDToBase32(ungradedID), "Test of example.com " + short(ungradedID) + " - HappyDeliver", "Deliverability report: authentication could not be graded."},
		{"/test/" + utils.UUIDToBase32(pendingID), "Test " + short(pendingID) + " - HappyDeliver", defaultMeta.Description},
		{"/test/not-a-test", "Test - HappyDeliver", defaultMeta.Description},
		{"/history/", "Test History - HappyDeliver", defaultMeta.Description},
		{"/unknown/page", defaultMeta.Title, defaultMeta.Description},
	} {
		// The pages that are not one of the routes are still served,
		// the SPA showing its error page, but with a 404.
		w := get(t, tt.target)
		if w.Code != http.StatusOK && w.Code != http.StatusNotFound {
			t.Fatalf("GET %s: status %d", tt.target, w.Code)
		}

		// A report has its own image, drawn without the domain when it is
		// not a valid one.
		image := "http://example.com" + defaultImage
		for _, id := range []uuid.UUID{reportID, shadyReportID, ungradedID} {
			if tt.target == "/test/"+utils.UUIDToBase32(id) && reportImages() != nil {
				image = "http://example.com" + reportImagePath(id)
			}
		}

		want := pageMeta{Title: tt.title, Description: tt.description, NoIndex: true, Image: image}.HTML()
		if body := w.Body.String(); !strings.Contains(body, want) {
			t.Errorf("GET %s: want %s in\n%s", tt.target, want, titlePattern.FindString(body))
		}
	}
}

// TestPrerenderedPagesIndexed checks that the pages worth indexing do not
// tell search engines otherwise.
func TestPrerenderedPagesIndexed(t *testing.T) {
	for _, urlPath := range []string{"/", "/blacklist/", "/bimi/", "/domain/"} {
		if body := get(t, urlPath).Body.String(); strings.Contains(body, `name="robots"`) {
			t.Errorf("GET %s: has a robots meta", urlPath)
		}
	}
}

func TestPageMetaHTMLEscapes(t *testing.T) {
	got := pageMeta{Title: `a"<b>`, Description: `c&'d`}.HTML()
	if strings.ContainsAny(strings.NewReplacer("<title>", "", "</title>", "", "<meta ", "", `">`, "", `="`, "").Replace(got), "<>") {
		t.Errorf("unescaped markup in %s", got)
	}
	if !strings.Contains(got, "<title>a&#34;&lt;b&gt;</title>") {
		t.Errorf("unexpected title in %s", got)
	}
}

// TestDevProxyAppFiles checks that the files SvelteKit's dev server serves
// under /_app/ reach it: the client imports /_app/env.js once a route is
// prerendered, and does not start without it.
func TestDevProxyAppFiles(t *testing.T) {
	vite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		w.Write([]byte("export const env={}"))
	}))
	defer vite.Close()

	cfg := config.DefaultConfig()
	cfg.DevProxy = vite.URL

	gin.SetMode(gin.TestMode)
	router := gin.New()
	DeclareRoutes(cfg, summaries, router)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/_app/env.js", nil))
	if w.Code != http.StatusOK || w.Body.String() != "export const env={}" {
		t.Errorf("GET /_app/env.js: status %d, body %q", w.Code, w.Body.String())
	}
}

var imagePattern = regexp.MustCompile(`<meta property="og:image" content="([^"]*)"`)

// TestPreviewImage checks that every page names one image for its preview,
// absolute, and that the image of a report is its own.
func TestPreviewImage(t *testing.T) {
	report := "/test/" + utils.UUIDToBase32(reportID)
	for _, target := range []string{"/", "/blacklist/", "/bimi/192.0.2.1", "/test/not-a-test", report} {
		m := imagePattern.FindAllStringSubmatch(get(t, target).Body.String(), -1)
		if len(m) != 1 {
			t.Errorf("GET %s: %d og:image, want 1", target, len(m))
			continue
		}

		want := "http://example.com" + defaultImage
		if target == report && reportImages() != nil {
			want = "http://example.com" + reportImagePath(reportID)
		}
		if m[0][1] != want {
			t.Errorf("GET %s: og:image %q, want %q", target, m[0][1], want)
		}
	}
}

func TestReportImage(t *testing.T) {
	if reportImages() == nil {
		t.Skip("the web app's build is not embedded")
	}

	w := get(t, reportImagePath(reportID))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("status %d, type %q", w.Code, w.Header().Get("Content-Type"))
	}
	img, err := png.Decode(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if size := img.Bounds().Size(); size.X != 1200 || size.Y != 630 {
		t.Errorf("image is %v", size)
	}

	etag := w.Header().Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	DeclareRoutes(config.DefaultConfig(), summaries, router)
	req := httptest.NewRequest(http.MethodGet, reportImagePath(reportID), nil)
	req.Header.Set("If-None-Match", etag)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusNotModified {
		t.Errorf("If-None-Match: status %d, want 304", w.Code)
	}

	for _, target := range []string{reportImagePath(pendingID), "/test/not-a-test/og.png"} {
		if w := get(t, target); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", target, w.Code)
		}
	}
}

// TestReportImageLimits checks that the limits hold the images, and only them.
func TestReportImageLimits(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	DeclareRoutes(config.DefaultConfig(), summaries, router, func(c *gin.Context) {
		c.AbortWithStatus(http.StatusTooManyRequests)
	})

	for target, limited := range map[string]bool{
		reportImagePath(reportID):               true,
		"/test/" + utils.UUIDToBase32(reportID): false,
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if got := w.Code == http.StatusTooManyRequests; got != limited {
			t.Errorf("GET %s: status %d, limited should be %v", target, w.Code, limited)
		}
	}
}

func TestETagMatches(t *testing.T) {
	const etag = `"abc"`
	for header, want := range map[string]bool{
		"":              false,
		`"abc"`:         true,
		`W/"abc"`:       true,
		`"old", "abc"`:  true,
		`"old",W/"abc"`: true,
		"*":             true,
		`"old"`:         false,
		`"abcd"`:        false,
	} {
		if got := etagMatches(header, etag); got != want {
			t.Errorf("etagMatches(%q) = %v, want %v", header, got, want)
		}
	}
}

func TestAbsoluteURL(t *testing.T) {
	trusted := config.ParsePrefixes([]string{"192.0.2.0/24"})

	for _, tt := range []struct {
		public string
		peer   string
		host   string
		proto  string
		fwd    string
		want   string
	}{
		{"", "198.51.100.7:1234", "example.com", "", "", "http://example.com/x.png"},
		{"", "192.0.2.10:1234", "example.com:8080", "https", "", "https://example.com:8080/x.png"},
		{"", "192.0.2.10:1234", "internal:8081", "https, http", "example.org", "https://example.org/x.png"},
		{"", "192.0.2.10:1234", "example.com", "gopher", "", "http://example.com/x.png"},
		{"", "192.0.2.10:1234", "example.com", "", `"><script>`, "/x.png"},
		// Anyone else's forwarded headers are not believed.
		{"", "198.51.100.7:1234", "example.com", "https", "evil.example", "http://example.com/x.png"},
		// The public URL wins over the request, forwarded or not.
		{"https://example.net", "198.51.100.7:1234", "example.com", "", "", "https://example.net/x.png"},
		{"https://example.net", "192.0.2.10:1234", "internal:8081", "http", "example.org", "https://example.net/x.png"},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		c.Request.RemoteAddr = tt.peer
		c.Request.Host = tt.host
		if tt.proto != "" {
			c.Request.Header.Set("X-Forwarded-Proto", tt.proto)
		}
		if tt.fwd != "" {
			c.Request.Header.Set("X-Forwarded-Host", tt.fwd)
		}

		o := origin{public: tt.public, trusted: trusted}
		if got := o.absoluteURL(c, "/x.png"); got != tt.want {
			t.Errorf("public %q, peer %s, host %q, proto %q, forwarded %q: %q, want %q", tt.public, tt.peer, tt.host, tt.proto, tt.fwd, got, tt.want)
		}
	}
}

// TestDecodeReport checks that reports stored by older releases are still
// read, as the result page reads them.
func TestDecodeReport(t *testing.T) {
	// A field in a shape the model no longer has does not lose the rest.
	r, err := decodeReport([]byte(`{"grade": "B", "dns_results": {"from_domain": "example.com", "bimi_record": {"checks": [{"messages": ["old"]}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.Grade == nil || *r.Grade != "B" || r.DnsResults == nil || r.DnsResults.FromDomain != "example.com" {
		t.Errorf("got %+v", r)
	}

	if _, err := decodeReport([]byte(`not json`)); err == nil {
		t.Error("no error on a report that is not JSON")
	}
}

var (
	ogURLPattern     = regexp.MustCompile(`<meta property="og:url" content="([^"]*)"`)
	canonicalPattern = regexp.MustCompile(`<link rel="canonical" href="([^"]*)"`)
)

// TestPageURL checks that every page names its own absolute URL to link
// previews, and that the indexable ones give it as canonical, without the
// query string. The others keep it, as it can change what they show.
func TestPageURL(t *testing.T) {
	public := config.DefaultConfig()
	public.PublicURL = "https://happydeliver.example.net"

	for _, tt := range []struct {
		cfg       *config.Config
		target    string
		url       string
		canonical bool
	}{
		{config.DefaultConfig(), "/", "http://example.com/", true},
		{config.DefaultConfig(), "/?utm_source=example", "http://example.com/", true},
		{config.DefaultConfig(), "/blacklist/?ip=192.0.2.1", "http://example.com/blacklist/", true},
		{config.DefaultConfig(), "/domain/", "http://example.com/domain/", true},
		// Paths only NoRoute matches still lead to the prerendered page.
		{config.DefaultConfig(), "/x/../bimi/", "http://example.com/bimi/", true},
		{config.DefaultConfig(), "/bimi/example.com", "http://example.com/bimi/example.com", false},
		{config.DefaultConfig(), "/bimi/example.com?selector=brand2&local_part=a%26b", "http://example.com/bimi/example.com?selector=brand2&amp;local_part=a%26b", false},
		{config.DefaultConfig(), "/bimi/%22%3E%3Cb%3E", "http://example.com/bimi/%22%3E%3Cb%3E", false},
		{config.DefaultConfig(), "/test/" + utils.UUIDToBase32(reportID), "http://example.com/test/" + utils.UUIDToBase32(reportID), false},
		{config.DefaultConfig(), "/history/", "http://example.com/history/", false},
		{public, "/bimi/", "https://happydeliver.example.net/bimi/", true},
		{public, "/test/" + utils.UUIDToBase32(reportID), "https://happydeliver.example.net/test/" + utils.UUIDToBase32(reportID), false},
	} {
		body := getWith(t, tt.cfg, tt.target).Body.String()

		if m := ogURLPattern.FindAllStringSubmatch(body, -1); len(m) != 1 || m[0][1] != tt.url {
			t.Errorf("GET %s: og:url %q, want one %q", tt.target, m, tt.url)
		}

		m := canonicalPattern.FindAllStringSubmatch(body, -1)
		if !tt.canonical {
			if len(m) != 0 {
				t.Errorf("GET %s: canonical %q, want none on a page kept out of search engines", tt.target, m)
			}
		} else if len(m) != 1 || m[0][1] != tt.url {
			t.Errorf("GET %s: canonical %q, want one %q", tt.target, m, tt.url)
		}
	}
}
