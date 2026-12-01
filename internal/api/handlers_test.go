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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	blacklist "git.happydns.org/checker-blacklist/checker"
	sdk "git.happydns.org/checker-sdk-go/checker"

	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/reputation"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/internal/utils"
)

const sampleEML = "From: sender@example.net\r\n" +
	"To: recipient@example.com\r\n" +
	"Subject: Hello\r\n" +
	"\r\n" +
	"Body\r\n"

// fakeStorage records what a handler stored, so tests can assert on it without a database.
type fakeStorage struct {
	reports    map[uuid.UUID][]byte
	rawEmails  map[uuid.UUID][]byte
	parents    map[uuid.UUID]*uuid.UUID
	updated    []uuid.UUID
	createErr  error
	updateErr  error
	lastCreate uuid.UUID
}

func newFakeStorage() *fakeStorage {
	return &fakeStorage{
		reports:   map[uuid.UUID][]byte{},
		rawEmails: map[uuid.UUID][]byte{},
		parents:   map[uuid.UUID]*uuid.UUID{},
	}
}

func (f *fakeStorage) CreateReport(testID uuid.UUID, rawEmail []byte, reportJSON []byte, parentID *uuid.UUID) (*storage.Report, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.lastCreate = testID
	f.reports[testID] = reportJSON
	f.rawEmails[testID] = rawEmail
	f.parents[testID] = parentID
	return &storage.Report{TestID: testID, RawEmail: rawEmail, ReportJSON: reportJSON}, nil
}

func (f *fakeStorage) GetReport(testID uuid.UUID) ([]byte, []byte, error) {
	reportJSON, ok := f.reports[testID]
	if !ok {
		return nil, nil, storage.ErrNotFound
	}
	return reportJSON, f.rawEmails[testID], nil
}

func (f *fakeStorage) ReportExists(testID uuid.UUID) (bool, error) {
	_, ok := f.reports[testID]
	return ok, nil
}

func (f *fakeStorage) UpdateReport(testID uuid.UUID, reportJSON []byte) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	f.reports[testID] = reportJSON
	f.updated = append(f.updated, testID)
	return nil
}

func (f *fakeStorage) DeleteOldReports(olderThan time.Time) (int64, error) { return 0, nil }

func (f *fakeStorage) ListReportSummaries(offset, limit int) ([]model.TestSummary, int64, error) {
	return nil, 0, nil
}

func (f *fakeStorage) Close() error { return nil }

// fakeAnalyzer records the source it was called with and returns a minimal report.
type fakeAnalyzer struct {
	lastSource model.ReportSource
	lastRaw    []byte
	err        error

	// attached are the SHA-256 of the messages the analyzed email is taken to attach;
	// attachedIDs records the test ID each was reported under, by SHA-256.
	attached    []string
	attachedIDs map[string]uuid.UUID

	lastBIMIDomain    string
	lastBIMISelector  string
	lastBIMILocalPart string
}

func (f *fakeAnalyzer) AnalyzeEmailBytes(rawEmail []byte, testID uuid.UUID, source model.ReportSource) ([]byte, error) {
	f.lastSource = source
	f.lastRaw = rawEmail
	if f.err != nil {
		return nil, f.err
	}
	return json.Marshal(map[string]any{
		"id":      "report",
		"test_id": "test",
		"score":   42,
		"grade":   "B",
		"source":  source,
	})
}

func (f *fakeAnalyzer) AnalyzeEmailWithAttached(rawEmail []byte, testID uuid.UUID, source model.ReportSource, idFor func(string) uuid.UUID, save func(uuid.UUID, []byte, []byte) error) ([]byte, error) {
	f.attachedIDs = map[string]uuid.UUID{}
	var checks []map[string]any
	for _, sum := range f.attached {
		id := idFor(sum)
		child, err := json.Marshal(map[string]any{
			"id":        "child",
			"test_id":   "child",
			"score":     70,
			"grade":     "C",
			"source":    model.ReportSourceUploaded,
			"parent_id": utils.UUIDToBase32(testID),
		})
		if err != nil {
			return nil, err
		}
		if err := save(id, []byte("attached "+sum), child); err != nil {
			return nil, err
		}
		f.attachedIDs[sum] = id
		checks = append(checks, map[string]any{
			"sha256":          sum,
			"size":            1,
			"attached_report": map[string]any{"id": utils.UUIDToBase32(id), "score": 70, "grade": "C"},
		})
	}

	report, err := f.AnalyzeEmailBytes(rawEmail, testID, source)
	if err != nil || len(checks) == 0 {
		return report, err
	}

	var decoded map[string]any
	if err := json.Unmarshal(report, &decoded); err != nil {
		return nil, err
	}
	decoded["attachment_analysis"] = map[string]any{"has_attachments": true, "attachments": checks}
	return json.Marshal(decoded)
}

func (f *fakeAnalyzer) AnalyzeDomain(domain string) (*model.DNSResults, int, string) {
	return &model.DNSResults{}, 0, "F"
}

func (f *fakeAnalyzer) CheckBlacklistIP(ip string) ([]model.BlacklistCheck, []model.BlacklistCheck, []model.Issue, int, int, string, error) {
	return nil, nil, nil, 0, 0, "F", nil
}

func (f *fakeAnalyzer) CheckBIMI(domain, selector, localPart string) (*model.BIMIRecord, *model.DMARCRecord, *model.DNSIssues) {
	f.lastBIMIDomain, f.lastBIMISelector, f.lastBIMILocalPart = domain, selector, localPart
	return &model.BIMIRecord{Domain: domain, Selector: selector}, nil, nil
}

func newTestHandler(t *testing.T, cfg *config.Config) (*APIHandler, *fakeStorage, *fakeAnalyzer) {
	t.Helper()
	return newTestHandlerWithBlacklist(t, cfg, nil)
}

// fakeBlacklistProvider is a hand-written sdk.ObservationProvider stand-in so
// tests never need to reach a real DNSBL/HTTP reputation source.
type fakeBlacklistProvider struct {
	data *blacklist.BlacklistData
	err  error

	// deadline records the ceiling the handler put on the aggregation.
	deadline time.Time
}

func (f *fakeBlacklistProvider) Key() sdk.ObservationKey {
	return blacklist.ObservationKeyBlacklist
}

func (f *fakeBlacklistProvider) Collect(ctx context.Context, opts sdk.CheckerOptions) (any, error) {
	f.deadline, _ = ctx.Deadline()
	if f.err != nil {
		return nil, f.err
	}
	return f.data, nil
}

func newTestHandlerWithBlacklist(t *testing.T, cfg *config.Config, blacklistProvider sdk.ObservationProvider) (*APIHandler, *fakeStorage, *fakeAnalyzer) {
	t.Helper()

	gin.SetMode(gin.TestMode)

	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	store := newFakeStorage()
	analyzer := &fakeAnalyzer{}

	var checker *reputation.Checker
	if blacklistProvider != nil {
		checker = reputation.NewChecker(blacklistProvider, cfg.Analysis.Blacklist)
	}

	return NewAPIHandler(store, cfg, analyzer, checker), store, analyzer
}

// uploadRequest builds a multipart request carrying body under the given field name.
func uploadRequest(t *testing.T, field, filename, body string) *http.Request {
	t.Helper()

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile(field, filename)
	if err != nil {
		t.Fatalf("Failed to build multipart body: %v", err)
	}
	if _, err := part.Write([]byte(body)); err != nil {
		t.Fatalf("Failed to write multipart body: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Failed to close multipart writer: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/test/upload", &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req
}

func TestUploadEml(t *testing.T) {
	t.Run("analyzes and stores the file as an upload", func(t *testing.T) {
		handler, store, analyzer := newTestHandler(t, nil)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = uploadRequest(t, "file", "message.eml", sampleEML)

		handler.UploadEml(c)

		if rec.Code != http.StatusCreated {
			t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
		}

		var resp model.EmlUploadResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}
		if resp.Status != model.EmlUploadResponseStatusAnalyzed {
			t.Errorf("Status = %q, expected analyzed", resp.Status)
		}
		if resp.Source != model.EmlUploadResponseSourceUploaded {
			t.Errorf("Source = %q, expected upload", resp.Source)
		}
		if resp.Id == "" {
			t.Error("Expected a test id in the response")
		}

		// The analyzer must be told this is not a message we received ourselves
		if analyzer.lastSource != model.ReportSourceUploaded {
			t.Errorf("Analyzed with source %q, expected %q", analyzer.lastSource, model.ReportSourceUploaded)
		}
		if string(analyzer.lastRaw) != sampleEML {
			t.Errorf("Analyzed %q, expected the uploaded bytes", analyzer.lastRaw)
		}

		// The raw file is kept, so /report/{id}/raw and reanalysis keep working
		if string(store.rawEmails[store.lastCreate]) != sampleEML {
			t.Error("Expected the uploaded file to be stored")
		}

		// The stored report is reachable under the id handed back to the client
		rec = httptest.NewRecorder()
		c, _ = gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/report/"+resp.Id, nil)
		handler.GetReport(c, resp.Id)
		if rec.Code != http.StatusOK {
			t.Fatalf("GetReport status = %d, expected 200: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"source":"uploaded"`) {
			t.Errorf("Stored report does not record the upload source: %s", rec.Body.String())
		}
	})

	t.Run("stores the report of an attached message before its own", func(t *testing.T) {
		handler, store, analyzer := newTestHandler(t, nil)
		analyzer.attached = []string{"aa11"}

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = uploadRequest(t, "file", "message.eml", sampleEML)

		handler.UploadEml(c)

		if rec.Code != http.StatusCreated {
			t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
		}
		if len(store.reports) != 2 {
			t.Fatalf("Expected the upload and its attached message to be stored, got %d reports", len(store.reports))
		}

		parentID := store.lastCreate
		childID := analyzer.attachedIDs["aa11"]
		if store.parents[parentID] != nil {
			t.Error("Expected the upload's report to have no parent")
		}
		if p := store.parents[childID]; p == nil || *p != parentID {
			t.Errorf("Expected the attached report to be tied to %s, got %v", parentID, p)
		}
	})

	t.Run("rejects a missing file", func(t *testing.T) {
		handler, _, _ := newTestHandler(t, nil)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = uploadRequest(t, "eml", "message.eml", sampleEML)

		handler.UploadEml(c)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
	})

	t.Run("rejects a file over the limit", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.MaxMessageSize = 64

		handler, store, _ := newTestHandler(t, cfg)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = uploadRequest(t, "file", "message.eml", strings.Repeat("x", 4096))

		handler.UploadEml(c)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
		if len(store.reports) != 0 {
			t.Error("Expected nothing to be stored for an oversized upload")
		}
	})

	t.Run("rejects an unparsable file", func(t *testing.T) {
		handler, store, analyzer := newTestHandler(t, nil)
		analyzer.err = errors.New("failed to parse email")

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = uploadRequest(t, "file", "not-an-email.txt", "this is not an email")

		handler.UploadEml(c)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
		if len(store.reports) != 0 {
			t.Error("Expected nothing to be stored when the analysis failed")
		}
	})

	t.Run("refuses when the feature is disabled", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.DisableEmlUpload = true

		handler, _, analyzer := newTestHandler(t, cfg)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = uploadRequest(t, "file", "message.eml", sampleEML)

		handler.UploadEml(c)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusForbidden, rec.Body.String())
		}
		if analyzer.lastSource != "" {
			t.Error("Expected the file not to be analyzed at all")
		}
	})
}

func TestReanalyzeReportKeepsSource(t *testing.T) {
	tests := []struct {
		name     string
		stored   string
		expected model.ReportSource
	}{
		{
			name:     "an upload stays an upload",
			stored:   `{"source":"uploaded"}`,
			expected: model.ReportSourceUploaded,
		},
		{
			name:     "a received message stays received",
			stored:   `{"source":"received"}`,
			expected: model.ReportSourceReceived,
		},
		{
			name:     "a report predating the field counts as received",
			stored:   `{"score":42}`,
			expected: model.ReportSourceReceived,
		},
		{
			name:     "an unreadable report falls back to received",
			stored:   `not json`,
			expected: model.ReportSourceReceived,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler, store, analyzer := newTestHandler(t, nil)

			testID := uuid.New()
			store.reports[testID] = []byte(tt.stored)
			store.rawEmails[testID] = []byte(sampleEML)

			base32ID := utils.UUIDToBase32(testID)

			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/report/%s/reanalyze", base32ID), nil)

			handler.ReanalyzeReport(c, base32ID)

			if rec.Code != http.StatusOK {
				t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
			}
			if analyzer.lastSource != tt.expected {
				t.Errorf("Reanalyzed with source %q, expected %q", analyzer.lastSource, tt.expected)
			}
		})
	}
}

func TestReanalyzeReportAttachedMessages(t *testing.T) {
	t.Run("reanalyzes the attached messages under their former IDs", func(t *testing.T) {
		handler, store, analyzer := newTestHandler(t, nil)
		analyzer.attached = []string{"aa11", "bb22"}

		parentID := uuid.New()
		childID := uuid.New()
		store.reports[parentID] = []byte(`{"source":"uploaded","attachment_analysis":{"has_attachments":true,"attachments":[` +
			`{"sha256":"aa11","size":1,"attached_report":{"id":"` + utils.UUIDToBase32(childID) + `"}}]}}`)
		store.rawEmails[parentID] = []byte(sampleEML)
		store.reports[childID] = []byte(`{"source":"uploaded"}`)
		store.rawEmails[childID] = []byte("attached aa11")

		base32ID := utils.UUIDToBase32(parentID)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/report/%s/reanalyze", base32ID), nil)

		handler.ReanalyzeReport(c, base32ID)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
		}
		if analyzer.attachedIDs["aa11"] != childID {
			t.Errorf("Attached message reported under %s, expected its former ID %s", analyzer.attachedIDs["aa11"], childID)
		}
		if !strings.Contains(string(store.reports[childID]), `"grade":"C"`) {
			t.Errorf("Expected the attached report to be updated, got %s", store.reports[childID])
		}
		newID := analyzer.attachedIDs["bb22"]
		if p := store.parents[newID]; p == nil || *p != parentID {
			t.Errorf("Expected a newly attached message to be created under %s, got %v", parentID, p)
		}
	})

	t.Run("an attached message keeps its parent and is not searched for attachments", func(t *testing.T) {
		handler, store, analyzer := newTestHandler(t, nil)
		analyzer.attached = []string{"cc33"}

		childID := uuid.New()
		store.reports[childID] = []byte(`{"source":"uploaded","parent_id":"parent-id"}`)
		store.rawEmails[childID] = []byte(sampleEML)

		base32ID := utils.UUIDToBase32(childID)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/report/%s/reanalyze", base32ID), nil)

		handler.ReanalyzeReport(c, base32ID)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(string(store.reports[childID]), `"parent_id":"parent-id"`) {
			t.Errorf("Expected the parent to be kept, got %s", store.reports[childID])
		}
		if analyzer.lastSource != model.ReportSourceUploaded {
			t.Errorf("Reanalyzed with source %q, expected uploaded", analyzer.lastSource)
		}
		if len(store.reports) != 1 {
			t.Errorf("Expected no report for the messages it attaches, got %d reports", len(store.reports))
		}
	})
}

// bimiRequest builds a JSON request for the /bimi endpoint.
func bimiRequest(t *testing.T, body string) *http.Request {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/api/bimi", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestCheckBimi(t *testing.T) {
	t.Run("an omitted selector means the default one", func(t *testing.T) {
		handler, _, analyzer := newTestHandler(t, nil)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = bimiRequest(t, `{"domain":"example.com"}`)

		handler.CheckBimi(c)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
		}
		if analyzer.lastBIMISelector != "default" {
			t.Errorf("Looked up selector %q, expected \"default\"", analyzer.lastBIMISelector)
		}

		var response model.BIMICheckResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}
		if response.Selector != "default" {
			t.Errorf("Response selector = %q, expected \"default\"", response.Selector)
		}
		if response.LocalPart != nil {
			t.Errorf("Response carries a local-part %q, expected none", *response.LocalPart)
		}
		if response.BimiRecord.Domain != "example.com" {
			t.Errorf("Response record domain = %q, expected \"example.com\"", response.BimiRecord.Domain)
		}
	})

	t.Run("the selector and the local-part reach the analyzer", func(t *testing.T) {
		handler, _, analyzer := newTestHandler(t, nil)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = bimiRequest(t, `{"domain":"example.com","selector":"brand","local_part":"newsletter"}`)

		handler.CheckBimi(c)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
		}
		if analyzer.lastBIMIDomain != "example.com" || analyzer.lastBIMISelector != "brand" || analyzer.lastBIMILocalPart != "newsletter" {
			t.Errorf("Analyzed (%q, %q, %q), expected (\"example.com\", \"brand\", \"newsletter\")",
				analyzer.lastBIMIDomain, analyzer.lastBIMISelector, analyzer.lastBIMILocalPart)
		}

		var response model.BIMICheckResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}
		if response.LocalPart == nil || *response.LocalPart != "newsletter" {
			t.Errorf("Response local-part = %v, expected \"newsletter\"", response.LocalPart)
		}
	})

	t.Run("a missing domain is refused rather than looked up", func(t *testing.T) {
		handler, _, analyzer := newTestHandler(t, nil)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = bimiRequest(t, `{}`)

		handler.CheckBimi(c)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("Status = %d, expected 400: %s", rec.Code, rec.Body.String())
		}
		if analyzer.lastBIMISelector != "" {
			t.Error("Analyzer was called, expected the request to be refused first")
		}
	})

	t.Run("a trailing root label is trimmed", func(t *testing.T) {
		handler, _, analyzer := newTestHandler(t, nil)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = bimiRequest(t, `{"domain":"example.com."}`)

		handler.CheckBimi(c)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
		}
		if analyzer.lastBIMIDomain != "example.com" {
			t.Errorf("Analyzed %q, expected %q", analyzer.lastBIMIDomain, "example.com")
		}
	})

	t.Run("a selector that is not a single label is refused", func(t *testing.T) {
		handler, _, analyzer := newTestHandler(t, nil)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = bimiRequest(t, `{"domain":"example.com","selector":"brand._bimi.example.net"}`)

		handler.CheckBimi(c)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("Status = %d, expected 400: %s", rec.Code, rec.Body.String())
		}
		if analyzer.lastBIMIDomain != "" {
			t.Errorf("Analyzer was called with %q, expected the request to be refused first", analyzer.lastBIMIDomain)
		}
	})
}

func domainRequest(t *testing.T, body string) *http.Request {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/api/domain", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestTestDomain(t *testing.T) {
	t.Run("a populated blacklist result is included in the response", func(t *testing.T) {
		provider := &fakeBlacklistProvider{
			data: &blacklist.BlacklistData{
				Domain:           "example.com",
				RegisteredDomain: "example.com",
				CollectedAt:      time.Now(),
				Results: []blacklist.SourceResult{
					{SourceID: "dnsbl", SourceName: "DNS blocklists", Subject: "zen.spamhaus.org", Enabled: true},
				},
			},
		}
		handler, _, _ := newTestHandlerWithBlacklist(t, nil, provider)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = domainRequest(t, `{"domain":"example.com"}`)

		handler.TestDomain(c)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
		}

		var response model.DomainTestResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}
		if response.DomainReputation == nil {
			t.Fatal("Response carries no blacklist result, expected one")
		}
		if response.DomainReputation.RegisteredDomain != "example.com" {
			t.Errorf("RegisteredDomain = %q, expected \"example.com\"", response.DomainReputation.RegisteredDomain)
		}
		if len(response.DomainReputation.Results) != 1 {
			t.Errorf("len(Results) = %d, expected 1", len(response.DomainReputation.Results))
		}
	})

	t.Run("the aggregation is not bounded by the HTTP timeout", func(t *testing.T) {
		// Regression test: the ceiling used to be Analysis.HTTPTimeout, which
		// budgets a single outbound call. The API sources each get up to 30s
		// from the module, so the two cannot share a budget.
		cfg := config.DefaultConfig()
		cfg.Analysis.HTTPTimeout = time.Second

		provider := &fakeBlacklistProvider{}
		handler, _, _ := newTestHandlerWithBlacklist(t, cfg, provider)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = domainRequest(t, `{"domain":"example.com"}`)

		handler.TestDomain(c)

		if provider.deadline.IsZero() {
			t.Fatal("Collect received no deadline, expected one")
		}
		if budget := time.Until(provider.deadline); budget < 30*time.Second {
			t.Errorf("Collect budget = %v, expected more than the 30s the module gives each source: the handler is still using Analysis.HTTPTimeout", budget)
		}
	})

	t.Run("a failing blacklist provider does not fail the domain analysis", func(t *testing.T) {
		provider := &fakeBlacklistProvider{err: errors.New("collect failed")}
		handler, _, _ := newTestHandlerWithBlacklist(t, nil, provider)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = domainRequest(t, `{"domain":"example.com"}`)

		handler.TestDomain(c)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
		}

		var response model.DomainTestResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}
		if response.DomainReputation != nil {
			t.Errorf("Response carries a blacklist result %+v, expected none", response.DomainReputation)
		}
		if response.Domain != "example.com" {
			t.Errorf("Domain = %q, expected \"example.com\"", response.Domain)
		}
	})

	t.Run("no blacklist provider configured does not fail the domain analysis", func(t *testing.T) {
		handler, _, _ := newTestHandler(t, nil)

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = domainRequest(t, `{"domain":"example.com"}`)

		handler.TestDomain(c)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
		}

		var response model.DomainTestResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}
		if response.DomainReputation != nil {
			t.Errorf("Response carries a blacklist result %+v, expected none", response.DomainReputation)
		}
	})
}
