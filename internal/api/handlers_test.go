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

	"git.happydns.org/happyDeliver/internal/attached"
	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/mailservers"
	"git.happydns.org/happyDeliver/internal/metrics"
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
	progress   map[uuid.UUID]model.TestStatus
	createErr  error
	updateErr  error
	existsErr  error
	lastCreate uuid.UUID
}

func newFakeStorage() *fakeStorage {
	return &fakeStorage{
		reports:   map[uuid.UUID][]byte{},
		rawEmails: map[uuid.UUID][]byte{},
		parents:   map[uuid.UUID]*uuid.UUID{},
		progress:  map[uuid.UUID]model.TestStatus{},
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

func (f *fakeStorage) GetReportJSON(testID uuid.UUID) ([]byte, error) {
	reportJSON, ok := f.reports[testID]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return reportJSON, nil
}

func (f *fakeStorage) ReportExists(testID uuid.UUID) (bool, error) {
	if f.existsErr != nil {
		return false, f.existsErr
	}
	_, ok := f.reports[testID]
	return ok, nil
}

func (f *fakeStorage) ReplaceReport(testID uuid.UUID, reportJSON []byte) ([]byte, error) {
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	f.reports[testID] = reportJSON
	return reportJSON, nil
}

func (f *fakeStorage) LinkAttached(parentID uuid.UUID, sha256 string, attached *model.AttachedEmail) (*model.AttachedReport, error) {
	var parent model.Report
	if err := json.Unmarshal(f.reports[parentID], &parent); err != nil {
		return nil, err
	}
	if link := parent.AttachedReportOf(sha256); link != nil {
		return link, nil
	}
	reportJSON, err := json.Marshal(attached.Report)
	if err != nil {
		return nil, err
	}
	if _, err := f.CreateReport(attached.TestID, attached.RawEmail, reportJSON, &parentID); err != nil {
		return nil, err
	}
	link := attached.Link()
	parent.LinkAttachedReport(sha256, link)
	f.reports[parentID], err = json.Marshal(parent)
	return link, err
}

func (f *fakeStorage) SetAttachedMissing(uuid.UUID, string, model.AttachedReportMissing) error {
	return nil
}

func (f *fakeStorage) StartAnalysis(testID uuid.UUID) (uuid.UUID, error) {
	return uuid.New(), nil
}

func (f *fakeStorage) FailAnalysis(analysisID uuid.UUID) error {
	return nil
}

func (f *fakeStorage) DeferTest(testID uuid.UUID) error {
	return nil
}

func (f *fakeStorage) TestStatus(testID uuid.UUID) (model.TestStatus, error) {
	if exists, err := f.ReportExists(testID); err != nil {
		return "", err
	} else if exists {
		return model.TestStatusAnalyzed, nil
	}
	if status, ok := f.progress[testID]; ok {
		return status, nil
	}
	return model.TestStatusPending, nil
}

func (f *fakeStorage) DeleteOldTestProgress(olderThan time.Time) (int64, error) { return 0, nil }

func (f *fakeStorage) AbandonPendingAttached() (int, error) { return 0, nil }

func (f *fakeStorage) DeleteOldReports(olderThan time.Time) (int64, error) { return 0, nil }

func (f *fakeStorage) ListReportSummaries(offset, limit int) ([]model.TestSummary, int64, error) {
	return nil, 0, nil
}

func (*fakeStorage) GetReportSummary(testID uuid.UUID) (*model.TestSummary, error) {
	return nil, storage.ErrNotFound
}

func (*fakeStorage) LastReportDate(source model.TestSummarySource) (time.Time, error) {
	return time.Time{}, storage.ErrNotFound
}

func (f *fakeStorage) Close() error { return nil }

// fakeAnalyzer records the source it was called with and returns a minimal report.
type fakeAnalyzer struct {
	lastSource model.ReportSource
	lastRaw    []byte
	err        error

	// attachment is the analysis of the attachments of the analyzed email.
	attachment *model.AttachmentAnalysis
	// lastPrevious is the stored report ReanalyzeEmailBytes was last handed.
	lastPrevious []byte
	// attachedCalls counts the calls to AnalyzeAttached, which runs duringAttached, if set.
	attachedCalls  int
	duringAttached func(parentID uuid.UUID)

	lastBIMIDomain    string
	lastBIMISelector  string
	lastBIMILocalPart string

	mailPolicies *model.MailPolicies
	// lastDomain is the domain AnalyzeDomain was last asked about.
	lastDomain string
}

func (f *fakeAnalyzer) AnalyzeEmailBytes(rawEmail []byte, testID uuid.UUID, source model.ReportSource) (*model.Report, error) {
	f.lastSource = source
	f.lastRaw = rawEmail
	if f.err != nil {
		return nil, f.err
	}
	return &model.Report{
		Id:                 "report",
		TestId:             "test",
		Score:              utils.PtrTo(42),
		Grade:              utils.PtrTo(model.ReportGradeB),
		Source:             &source,
		AttachmentAnalysis: f.attachment,
	}, nil
}

func (f *fakeAnalyzer) ReanalyzeEmailBytes(rawEmail []byte, testID uuid.UUID, source model.ReportSource, previousJSON []byte) ([]byte, error) {
	f.lastPrevious = previousJSON
	report, err := f.AnalyzeEmailBytes(rawEmail, testID, source)
	if err != nil {
		return nil, err
	}
	return json.Marshal(report)
}

func (f *fakeAnalyzer) AnalyzeAttached(rawEmail []byte, parentID uuid.UUID, sha256 string) (*model.AttachedEmail, error) {
	f.attachedCalls++
	if f.err != nil {
		return nil, f.err
	}
	if f.duringAttached != nil {
		f.duringAttached(parentID)
	}
	return &model.AttachedEmail{TestID: uuid.New(), RawEmail: []byte(sampleEML), Report: &model.Report{Score: utils.PtrTo(42)}}, nil
}

func (f *fakeAnalyzer) AnalyzeDomain(_ context.Context, domain string) (*model.DNSResults, *model.MailPolicies, int, string) {
	f.lastDomain = domain
	return &model.DNSResults{}, f.mailPolicies, 0, "F"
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

	return NewAPIHandler(store, cfg, analyzer, checker, nil), store, analyzer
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

func TestGetTestStatus(t *testing.T) {
	get := func(handler *APIHandler, id uuid.UUID) (int, model.Test) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/test/id", nil)
		handler.GetTest(c, utils.UUIDToBase32(id))

		var resp model.Test
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return rec.Code, resp
	}

	handler, store, _ := newTestHandler(t, nil)
	id := uuid.New()
	if code, resp := get(handler, id); code != http.StatusOK || resp.Status != model.TestStatusPending {
		t.Errorf("unknown test: got %d %q, want pending", code, resp.Status)
	}

	for _, status := range []model.TestStatus{model.TestStatusReceived, model.TestStatusDeferred, model.TestStatusFailed} {
		store.progress[id] = status
		if code, resp := get(handler, id); code != http.StatusOK || resp.Status != status {
			t.Errorf("got %d %q, want %q", code, resp.Status, status)
		}
	}

	store.reports[id] = []byte(`{}`)
	if code, resp := get(handler, id); code != http.StatusOK || resp.Status != model.TestStatusAnalyzed {
		t.Errorf("with a report: got %d %q, want analyzed", code, resp.Status)
	}

	store.existsErr = errors.New("db down")
	if code, _ := get(handler, id); code != http.StatusInternalServerError {
		t.Errorf("storage error: got %d, want 500", code)
	}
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

	t.Run("does not wait for the attached messages", func(t *testing.T) {
		handler, store, analyzer := newTestHandler(t, nil)
		handler.WithAttached(attached.NewQueue(store, analyzer, 1, nil)) // never started
		analyzer.attachment = &model.AttachmentAnalysis{Attachments: &[]model.AttachmentCheck{
			{Sha256: "aa", AttachedReportMissing: utils.PtrTo(model.AttachedReportMissingNotRequested)},
		}}

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = uploadRequest(t, "file", "message.eml", sampleEML)

		handler.UploadEml(c)

		if rec.Code != http.StatusCreated {
			t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
		}
		var report model.Report
		if err := json.Unmarshal(store.reports[store.lastCreate], &report); err != nil {
			t.Fatal(err)
		}
		if pending := report.PendingAttached(); len(store.reports) != 1 || len(pending) != 1 {
			t.Errorf("%d reports stored, pending %v, expected the upload's alone, with one pending", len(store.reports), pending)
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
			name:     "a report without a source counts as received",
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

func TestReanalyzeReportHandsThePreviousReport(t *testing.T) {
	handler, store, analyzer := newTestHandler(t, nil)
	testID := uuid.New()
	previous := `{"source":"uploaded","parent_id":"parent"}`
	store.reports[testID] = []byte(previous)
	store.rawEmails[testID] = []byte(sampleEML)

	base32ID := utils.UUIDToBase32(testID)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/report/%s/reanalyze", base32ID), nil)

	handler.ReanalyzeReport(c, base32ID)

	if rec.Code != http.StatusOK {
		t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
	}
	if string(analyzer.lastPrevious) != previous {
		t.Errorf("Reanalyzed with previous report %q, expected %q", analyzer.lastPrevious, previous)
	}
}

func TestAnalyzeAttachedMessage(t *testing.T) {
	const sum = "aa"
	post := func(handler *APIHandler, id string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/report/%s/attached/%s", id, sum), nil)
		handler.AnalyzeAttachedMessage(c, id, sum)
		return rec
	}
	store := func(s *fakeStorage) uuid.UUID {
		id := uuid.New()
		s.reports[id] = []byte(`{"attachment_analysis":{"has_attachments":true,"attachments":[` +
			`{"sha256":"aa","size":1,"attached_report_missing":"limit"},{"sha256":"bb","size":1}]}}`)
		s.rawEmails[id] = []byte(sampleEML)
		return id
	}

	t.Run("stores the report and links it once", func(t *testing.T) {
		handler, s, analyzer := newTestHandler(t, nil)
		parentID := store(s)

		for range 2 {
			rec := post(handler, utils.UUIDToBase32(parentID))
			var link model.AttachedReport
			if err := json.Unmarshal(rec.Body.Bytes(), &link); rec.Code != http.StatusOK || err != nil {
				t.Fatalf("Status = %d, expected 200: %s", rec.Code, rec.Body.String())
			}
			if link.Id != utils.UUIDToBase32(s.lastCreate) {
				t.Errorf("Answered report %s, expected the stored one", link.Id)
			}
		}
		if analyzer.attachedCalls != 1 {
			t.Errorf("Analyzed %d times, expected once", analyzer.attachedCalls)
		}
		if p := s.parents[s.lastCreate]; p == nil || *p != parentID {
			t.Errorf("Stored under parent %v, expected %s", p, parentID)
		}

		var parent model.Report
		if err := json.Unmarshal(s.reports[parentID], &parent); err != nil {
			t.Fatal(err)
		}
		checks := *parent.AttachmentAnalysis.Attachments
		if checks[0].AttachedReport == nil || checks[0].AttachedReportMissing != nil {
			t.Errorf("Parent not linked: %+v", checks[0])
		}
		if checks[1].AttachedReport != nil {
			t.Error("Another attachment got the link")
		}
	})

	t.Run("a link added meanwhile wins", func(t *testing.T) {
		handler, s, analyzer := newTestHandler(t, nil)
		parentID := store(s)
		analyzer.duringAttached = func(id uuid.UUID) {
			s.reports[id] = []byte(`{"attachment_analysis":{"attachments":[{"sha256":"aa","size":1,"attached_report":{"id":"first"}}]}}`)
		}

		rec := post(handler, utils.UUIDToBase32(parentID))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"first"`) {
			t.Errorf("Got %d %s, expected the first link", rec.Code, rec.Body.String())
		}
		if len(s.reports) != 1 {
			t.Errorf("%d reports stored, expected only the parent", len(s.reports))
		}
	})

	t.Run("a report that cannot link it stores nothing", func(t *testing.T) {
		handler, s, analyzer := newTestHandler(t, nil)
		parentID := uuid.New()
		s.reports[parentID] = []byte(`{"source":"received"}`)
		s.rawEmails[parentID] = []byte(sampleEML)

		if rec := post(handler, utils.UUIDToBase32(parentID)); rec.Code != http.StatusNotFound {
			t.Errorf("Status = %d, expected 404: %s", rec.Code, rec.Body.String())
		}
		if analyzer.attachedCalls != 0 || len(s.reports) != 1 {
			t.Errorf("Analyzed %d times, %d reports stored, expected only the parent", analyzer.attachedCalls, len(s.reports))
		}
	})

	t.Run("an unreadable report is to be reanalyzed", func(t *testing.T) {
		handler, s, analyzer := newTestHandler(t, nil)
		parentID := store(s)
		s.reports[parentID] = []byte(`{"score":"outdated"}`)

		rec := post(handler, utils.UUIDToBase32(parentID))
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "reanalyze it first") {
			t.Errorf("Got %d %s, expected a 500 asking for a reanalysis", rec.Code, rec.Body.String())
		}
		if analyzer.attachedCalls != 0 {
			t.Errorf("Analyzed %d times, expected none", analyzer.attachedCalls)
		}
	})

	t.Run("errors", func(t *testing.T) {
		handler, s, analyzer := newTestHandler(t, nil)
		parentID := store(s)
		if rec := post(handler, utils.UUIDToBase32(uuid.New())); rec.Code != http.StatusNotFound {
			t.Errorf("Unknown report: status = %d, expected 404", rec.Code)
		}
		analyzer.err = model.ErrNoSuchAttachedMessage
		if rec := post(handler, utils.UUIDToBase32(parentID)); rec.Code != http.StatusNotFound {
			t.Errorf("Unknown attached message: status = %d, expected 404", rec.Code)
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
	t.Run("analyzes a normalized domain", func(t *testing.T) {
		handler, _, analyzer := newTestHandler(t, nil)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = domainRequest(t, `{"domain":"Example.COM."}`)
		handler.TestDomain(c)
		if rec.Code != http.StatusOK || analyzer.lastDomain != "example.com" {
			t.Errorf("status = %d, domain = %q: %s", rec.Code, analyzer.lastDomain, rec.Body.String())
		}
	})

	// The domain ends up in the URL of the MTA-STS policy, whose body the
	// response carries: anything but a hostname would choose the page.
	t.Run("refuses what is not a domain", func(t *testing.T) {
		for _, body := range []string{
			`{"domain":"x@victim.example/private/notes.txt?"}`,
			`{"domain":"example.com:8443"}`,
			`{"domain":"localhost"}`,
			`{}`,
		} {
			handler, _, analyzer := newTestHandler(t, nil)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = domainRequest(t, body)
			handler.TestDomain(c)
			if rec.Code != http.StatusBadRequest || analyzer.lastDomain != "" {
				t.Errorf("%s: status = %d, analyzed %q", body, rec.Code, analyzer.lastDomain)
			}
		}
	})

	t.Run("the mail policies are included in the response", func(t *testing.T) {
		handler, _, analyzer := newTestHandler(t, nil)
		analyzer.mailPolicies = &model.MailPolicies{
			MtaSts:  &model.MTASTSResult{Status: model.MTASTSResultStatusValid},
			Penalty: utils.PtrTo(0),
		}

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = domainRequest(t, `{"domain":"example.com"}`)
		handler.TestDomain(c)

		var response model.DomainTestResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}
		if response.MailPolicies == nil || response.MailPolicies.MtaSts == nil || response.MailPolicies.MtaSts.Status != model.MTASTSResultStatusValid {
			t.Errorf("mail_policies = %+v, want the analyzer's", response.MailPolicies)
		}
	})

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

// fakeMailServers answers the probes of mail servers without connecting
// anywhere.
type fakeMailServers struct {
	err    error
	client string
	domain string
}

func (f *fakeMailServers) Check(_ context.Context, client, domain string) (*model.MailServersResult, error) {
	f.client, f.domain = client, domain
	if f.err != nil {
		return nil, f.err
	}
	return &model.MailServersResult{Domain: domain, Status: model.MailServersResultStatusComplete}, nil
}

func TestTestMailServers(t *testing.T) {
	post := func(handler *APIHandler, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/domain/mail-servers", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		handler.TestMailServers(c)
		return rec
	}

	t.Run("disabled without a checker", func(t *testing.T) {
		handler, _, _ := newTestHandler(t, nil)
		if rec := post(handler, `{"domain":"example.com"}`); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "feature_disabled") {
			t.Errorf("status = %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("disabled by configuration", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.DisableMXProbes = true
		handler, _, _ := newTestHandler(t, cfg)
		handler.WithMailServers(&fakeMailServers{})
		if rec := post(handler, `{"domain":"example.com"}`); rec.Code != http.StatusForbidden {
			t.Errorf("status = %d", rec.Code)
		}
	})

	t.Run("probes a normalized domain", func(t *testing.T) {
		handler, _, _ := newTestHandler(t, nil)
		fake := &fakeMailServers{}
		handler.WithMailServers(fake)
		rec := post(handler, `{"domain":"Example.COM."}`)
		if rec.Code != http.StatusOK || fake.domain != "example.com" {
			t.Errorf("status = %d, domain = %q: %s", rec.Code, fake.domain, rec.Body.String())
		}
	})

	t.Run("refuses what is not a domain", func(t *testing.T) {
		handler, _, _ := newTestHandler(t, nil)
		fake := &fakeMailServers{}
		handler.WithMailServers(fake)
		for _, body := range []string{`{"domain":"example.com\r\nDATA"}`, `{"domain":"localhost"}`, `{}`} {
			if rec := post(handler, body); rec.Code != http.StatusBadRequest || fake.domain != "" {
				t.Errorf("%s: status = %d", body, rec.Code)
			}
		}
	})

	t.Run("rate limited", func(t *testing.T) {
		handler, _, _ := newTestHandler(t, nil)
		handler.WithMailServers(&fakeMailServers{err: mailservers.ErrRateLimited})
		if rec := post(handler, `{"domain":"example.com"}`); rec.Code != http.StatusTooManyRequests {
			t.Errorf("status = %d", rec.Code)
		}
	})
}

func TestAnalysesAreCounted(t *testing.T) {
	h, store, analyzer := newTestHandler(t, nil)
	counters := metrics.New()
	h.WithMetrics(counters)

	router := gin.New()
	router.POST("/upload", h.UploadEml)
	router.POST("/reanalyze/:id", func(c *gin.Context) { h.ReanalyzeReport(c, c.Param("id")) })

	upload := func() {
		r := uploadRequest(t, "file", "message.eml", sampleEML)
		r.URL.Path = "/upload"
		router.ServeHTTP(httptest.NewRecorder(), r)
	}
	upload()
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/reanalyze/"+utils.UUIDToBase32(store.lastCreate), nil))
	analyzer.err = errors.New("unreadable")
	upload()

	w := httptest.NewRecorder()
	counters.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range []string{
		`happydeliver_analyses_total{trigger="uploaded"} 1`,
		`happydeliver_analyses_total{trigger="reanalyzed"} 1`,
		`happydeliver_analysis_errors_total{trigger="uploaded"} 1`,
		`happydeliver_report_grades_total{grade="B"} 1`,
	} {
		if !strings.Contains(w.Body.String(), line+"\n") {
			t.Errorf("missing %q", line)
		}
	}
}
