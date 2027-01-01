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

package receiver

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/attached"
	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/metrics"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/quota"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/internal/utils"
)

// mockStorage is a minimal in-memory storage.Storage implementation for tests.
type mockStorage struct {
	reportExists    bool
	reportExistsErr error
	createErr       error

	existsCalls    int
	createdEmails  [][]byte
	createdReports [][]byte

	progress         []model.TestStatus
	progressErr      error
	progressAtCreate []model.TestStatus // what was recorded once the analysis was over
	createPanics     bool
}

func (m *mockStorage) CreateReport(testID uuid.UUID, rawEmail []byte, reportJSON []byte, parentID *uuid.UUID) (*storage.Report, error) {
	m.progressAtCreate = slices.Clone(m.progress)
	if m.createPanics {
		panic("boom")
	}
	if m.createErr != nil {
		return nil, m.createErr
	}
	m.createdEmails = append(m.createdEmails, rawEmail)
	m.createdReports = append(m.createdReports, reportJSON)
	return &storage.Report{TestID: testID, RawEmail: rawEmail, ReportJSON: reportJSON}, nil
}

func (m *mockStorage) GetReport(testID uuid.UUID) ([]byte, []byte, error) {
	return nil, nil, errors.New("not implemented")
}

func (m *mockStorage) GetReportJSON(testID uuid.UUID) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func (m *mockStorage) ReportExists(testID uuid.UUID) (bool, error) {
	m.existsCalls++
	return m.reportExists, m.reportExistsErr
}

func (m *mockStorage) ReplaceReport(testID uuid.UUID, reportJSON []byte) ([]byte, error) {
	return reportJSON, nil
}

func (m *mockStorage) LinkAttached(uuid.UUID, string, *model.AttachedEmail) (*model.AttachedReport, error) {
	return nil, errors.New("not implemented")
}

func (m *mockStorage) SetAttachedMissing(uuid.UUID, string, model.AttachedReportMissing) error {
	return nil
}

func (m *mockStorage) StartAnalysis(testID uuid.UUID) (uuid.UUID, error) {
	m.progress = append(m.progress, model.TestStatusReceived)
	return uuid.New(), m.progressErr
}

func (m *mockStorage) FailAnalysis(analysisID uuid.UUID) error {
	m.progress = append(m.progress, model.TestStatusFailed)
	return m.progressErr
}

func (m *mockStorage) DeferTest(testID uuid.UUID) error {
	m.progress = append(m.progress, model.TestStatusDeferred)
	return m.progressErr
}

func (m *mockStorage) TestStatus(testID uuid.UUID) (model.TestStatus, error) {
	return model.TestStatusPending, nil
}

func (m *mockStorage) DeleteOldTestProgress(olderThan time.Time) (int64, error) { return 0, nil }

func (m *mockStorage) AbandonPendingAttached() (int, error) { return 0, nil }

func (m *mockStorage) DeleteOldReports(olderThan time.Time) (int64, error) { return 0, nil }

func (m *mockStorage) ListReportSummaries(offset, limit int) ([]model.TestSummary, int64, error) {
	return nil, 0, nil
}

func (*mockStorage) GetReportSummary(testID uuid.UUID) (*model.TestSummary, error) {
	return nil, storage.ErrNotFound
}

func (*mockStorage) LastReportDate(source model.TestSummarySource) (time.Time, error) {
	return time.Time{}, storage.ErrNotFound
}

func (m *mockStorage) Close() error { return nil }

// errReader is an io.Reader that always fails, to exercise read-error paths.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

// testConfig returns a minimal config suitable for the receiver/analyzer.
func testConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Email.Domain = "example.com"
	cfg.Email.TestAddressPrefix = "test-"
	return cfg
}

// testRecipient builds a valid recipient address for the given test UUID.
func testRecipient(id uuid.UUID) string {
	return "test-" + utils.UUIDToBase32(id) + "@example.com"
}

func TestNewEmailReceiver(t *testing.T) {
	cfg := testConfig()
	store := &mockStorage{}
	r := NewEmailReceiver(store, cfg)
	if r == nil {
		t.Fatal("NewEmailReceiver returned nil")
	}
	if r.storage != store {
		t.Error("storage not wired to the provided store")
	}
	if r.config != cfg {
		t.Error("config not wired to the provided config")
	}
	if r.analyzer == nil {
		t.Error("analyzer not initialized")
	}
}

func TestProcessEmailReadError(t *testing.T) {
	r := NewEmailReceiver(&mockStorage{}, testConfig())
	err := r.ProcessEmail(errReader{}, testRecipient(uuid.New()))
	if err == nil {
		t.Fatal("expected error when reader fails, got nil")
	}
	if !strings.Contains(err.Error(), "failed to read email") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestProcessEmailDelegates(t *testing.T) {
	// reportExists=true short-circuits before analysis, so a minimal body is fine.
	store := &mockStorage{reportExists: true}
	r := NewEmailReceiver(store, testConfig())
	err := r.ProcessEmail(strings.NewReader("Subject: hi\r\n\r\nbody\r\n"), testRecipient(uuid.New()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if store.existsCalls != 1 {
		t.Errorf("expected ProcessEmailBytes to be reached (1 exists call), got %d", store.existsCalls)
	}
}

func TestProcessEmailBytesInvalidRecipient(t *testing.T) {
	r := NewEmailReceiver(&mockStorage{}, testConfig())
	err := r.ProcessEmailBytes([]byte("body"), "not-a-test-address@example.com")
	if err == nil {
		t.Fatal("expected error for recipient without test prefix, got nil")
	}
	if !strings.Contains(err.Error(), "failed to extract test ID") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestProcessEmailBytesReportExistsError(t *testing.T) {
	store := &mockStorage{reportExistsErr: errors.New("db down")}
	r := NewEmailReceiver(store, testConfig())
	err := r.ProcessEmailBytes([]byte("body"), testRecipient(uuid.New()))
	if err == nil {
		t.Fatal("expected error when ReportExists fails, got nil")
	}
	if !strings.Contains(err.Error(), "failed to check report existence") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestProcessEmailBytesReportAlreadyExists(t *testing.T) {
	store := &mockStorage{reportExists: true}
	r := NewEmailReceiver(store, testConfig())
	err := r.ProcessEmailBytes([]byte("body"), testRecipient(uuid.New()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(store.createdEmails) != 0 {
		t.Errorf("expected analysis to be skipped, but a report was created")
	}
}

func TestProcessEmailBytesSuccess(t *testing.T) {
	store := &mockStorage{reportExists: false}
	r := NewEmailReceiver(store, testConfig())
	id := uuid.New()
	raw := []byte("Subject: hi\r\n\r\nbody\r\n")
	if err := r.ProcessEmailBytes(raw, testRecipient(id)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(store.createdEmails) != 1 {
		t.Fatalf("expected 1 stored report, got %d", len(store.createdEmails))
	}
	if string(store.createdEmails[0]) != string(raw) {
		t.Errorf("stored raw email does not match the input")
	}
}

func TestProcessEmailBytesAttachedMessage(t *testing.T) {
	store := &mockStorage{reportExists: false}
	r := NewEmailReceiver(store, testConfig())
	// Never started: the email must not wait for it
	r.AnalyzeAttached(attached.NewQueue(store, nil, 1, nil))
	id := uuid.New()
	raw := []byte("From: forwarder@example.com\r\n" +
		"Subject: Fwd: hi\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"OUTER\"\r\n" +
		"\r\n" +
		"--OUTER\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"See below.\r\n" +
		"--OUTER\r\n" +
		"Content-Type: message/rfc822\r\n" +
		"Content-Disposition: attachment; filename=\"hi.eml\"\r\n" +
		"\r\n" +
		"From: original@example.com\r\n" +
		"Subject: hi\r\n" +
		"\r\n" +
		"body\r\n" +
		"--OUTER--\r\n")
	if err := r.ProcessEmailBytes(raw, testRecipient(id)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(store.createdReports) != 1 {
		t.Fatalf("expected only the email's own report to be stored, got %d", len(store.createdReports))
	}
	var report model.Report
	if err := json.Unmarshal(store.createdReports[0], &report); err != nil {
		t.Fatal(err)
	}
	if pending := report.PendingAttached(); len(pending) != 1 {
		t.Errorf("expected the attached message to be pending, got %v", pending)
	}
}

func TestProcessEmailBytesCreateError(t *testing.T) {
	store := &mockStorage{reportExists: false, createErr: errors.New("write failed")}
	r := NewEmailReceiver(store, testConfig())
	err := r.ProcessEmailBytes([]byte("Subject: hi\r\n\r\nbody\r\n"), testRecipient(uuid.New()))
	if err == nil {
		t.Fatal("expected error when CreateReport fails, got nil")
	}
	if !strings.Contains(err.Error(), "failed to store report") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestProcessEmailBytesReceiverHostnameMismatch(t *testing.T) {
	// Set a receiver hostname that won't match the (absent) Received chain,
	// exercising the mismatch-warning branch without changing the outcome.
	cfg := testConfig()
	cfg.Email.ReceiverHostname = "mx.expected.example.com"
	store := &mockStorage{reportExists: false}
	r := NewEmailReceiver(store, cfg)
	// A Received hop whose "by" differs from the configured hostname drives the
	// warning branch.
	raw := []byte("Received: from sender.example.org by mx.actual.example.com with ESMTP id 1\r\n" +
		"Subject: hi\r\n\r\nbody\r\n")
	if err := r.ProcessEmailBytes(raw, testRecipient(uuid.New())); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(store.createdEmails) != 1 {
		t.Errorf("expected report to be stored despite hostname config, got %d", len(store.createdEmails))
	}
}

// TestExtractTestID exercises extractTestID, which recovers the UUID a test
// email was addressed to. A valid address has the shape
// "<prefix><base32-uuid>@<domain>" (angle brackets optional), e.g. with the
// default "test-" prefix:
//
//	test-64s3z6vfmzxeu5dfor4ne3bqp4@example.com  -> valid, decodes to a UUID
//
// It is rejected when any of these hold:
//   - there is no "@" splitting local-part and domain ("test-whatever")
//   - the local part doesn't start with the configured prefix ("nope-abcd@example.com")
//   - the remainder isn't valid Base32 ("test-not!valid!base32@example.com")
//   - the decoded Base32 isn't exactly 16 bytes, i.e. a full UUID ("test-AA@example.com")
func TestExtractTestID(t *testing.T) {
	r := NewEmailReceiver(&mockStorage{}, testConfig())

	t.Run("valid with angle brackets", func(t *testing.T) {
		id := uuid.New()
		got, err := r.extractTestID("<" + testRecipient(id) + ">")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != id {
			t.Errorf("expected %s, got %s", id, got)
		}
	})

	t.Run("missing at sign", func(t *testing.T) {
		if _, err := r.extractTestID("test-whatever"); err == nil {
			t.Fatal("expected error for address without @, got nil")
		}
	})

	t.Run("wrong prefix", func(t *testing.T) {
		if _, err := r.extractTestID("nope-abcd@example.com"); err == nil {
			t.Fatal("expected error for missing prefix, got nil")
		}
	})

	t.Run("invalid base32", func(t *testing.T) {
		if _, err := r.extractTestID("test-not!valid!base32@example.com"); err == nil {
			t.Fatal("expected error for invalid base32, got nil")
		}
	})

	t.Run("wrong decoded length", func(t *testing.T) {
		// "AA" decodes to a single byte, far short of the 16 a UUID needs.
		if _, err := r.extractTestID("test-AA@example.com"); err == nil {
			t.Fatal("expected error for wrong decoded length, got nil")
		}
	})
}

func TestBase32ToUUIDRoundTrip(t *testing.T) {
	id := uuid.New()
	encoded := utils.UUIDToBase32(id)
	got, err := base32ToUUID(encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != id {
		t.Errorf("round trip mismatch: expected %s, got %s", id, got)
	}

	t.Run("hyphens are ignored", func(t *testing.T) {
		withHyphens := encoded[:4] + "-" + encoded[4:]
		got, err := base32ToUUID(withHyphens)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != id {
			t.Errorf("hyphenated round trip mismatch: expected %s, got %s", id, got)
		}
	})

	t.Run("invalid characters", func(t *testing.T) {
		if _, err := base32ToUUID("1890!!"); err == nil {
			t.Fatal("expected error for invalid base32, got nil")
		}
	})
}

func TestProcessEmailBytesProgress(t *testing.T) {
	raw := []byte("Subject: hi\r\n\r\nbody\r\n")
	received := []model.TestStatus{model.TestStatusReceived}
	failed := []model.TestStatus{model.TestStatusReceived, model.TestStatusFailed}

	t.Run("received during the analysis", func(t *testing.T) {
		store := &mockStorage{}
		if err := NewEmailReceiver(store, testConfig()).ProcessEmailBytes(raw, testRecipient(uuid.New())); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(store.progressAtCreate, received) || !slices.Equal(store.progress, received) {
			t.Errorf("progress = %v then %v, want received only", store.progressAtCreate, store.progress)
		}
	})

	t.Run("failed without a report", func(t *testing.T) {
		store := &mockStorage{createErr: errors.New("write failed")}
		if err := NewEmailReceiver(store, testConfig()).ProcessEmailBytes(raw, testRecipient(uuid.New())); err == nil {
			t.Fatal("expected an error")
		}
		if !slices.Equal(store.progress, failed) {
			t.Errorf("progress = %v, want %v", store.progress, failed)
		}
	})

	t.Run("failed on a panic", func(t *testing.T) {
		store := &mockStorage{createPanics: true}
		func() {
			defer func() {
				if recover() == nil {
					t.Error("the panic was swallowed")
				}
			}()
			_ = NewEmailReceiver(store, testConfig()).ProcessEmailBytes(raw, testRecipient(uuid.New()))
		}()
		if !slices.Equal(store.progress, failed) {
			t.Errorf("progress = %v, want %v", store.progress, failed)
		}
	})

	t.Run("untouched by a duplicate", func(t *testing.T) {
		store := &mockStorage{reportExists: true}
		if err := NewEmailReceiver(store, testConfig()).ProcessEmailBytes(raw, testRecipient(uuid.New())); err != nil {
			t.Fatal(err)
		}
		if len(store.progress) != 0 {
			t.Errorf("progress = %v, want none", store.progress)
		}
	})

	t.Run("analyzed even if it cannot be recorded", func(t *testing.T) {
		store := &mockStorage{progressErr: errors.New("db down")}
		if err := NewEmailReceiver(store, testConfig()).ProcessEmailBytes(raw, testRecipient(uuid.New())); err != nil {
			t.Fatal(err)
		}
		if len(store.createdEmails) != 1 {
			t.Error("the message was not analyzed")
		}
	})
}

// receivedFrom is a message our MTA received from 192.0.2.1.
const receivedFrom = "Received: from mail.example.net (mail.example.net [192.0.2.1])\r\n" +
	"\tby mx.example.com (Postfix) with ESMTPS id 4ABCD;\r\n" +
	"\tFri, 4 Dec 2026 10:00:00 +0000 (UTC)\r\n" +
	"Received: from [198.51.100.7] by mail.example.net;\r\n" +
	"\tFri, 4 Dec 2026 09:59:59 +0000 (UTC)\r\n" +
	"Subject: hi\r\n\r\nbody\r\n"

func TestProcessEmailBytesRateLimited(t *testing.T) {
	analyses := quota.New(1, time.Minute)

	// The sending IP used up its allowance already, by an upload for instance.
	if ok, _ := analyses.Allow("192.0.2.1"); !ok {
		t.Fatal("the first analysis was refused")
	}

	t.Run("refuses a new test from that IP", func(t *testing.T) {
		store := &mockStorage{}
		r := NewEmailReceiver(store, testConfig())
		r.LimitAnalyses(analyses)

		err := r.ProcessEmailBytes([]byte(receivedFrom), testRecipient(uuid.New()))
		if !IsRateLimited(err) {
			t.Fatalf("err = %v, want a RateLimitedError", err)
		}
		// The IP counted is the one our MTA saw, not one further down.
		if !strings.Contains(err.Error(), "192.0.2.1") {
			t.Errorf("err = %v, want it to name 192.0.2.1", err)
		}
		if len(store.createdEmails) != 0 {
			t.Error("the message was analysed and stored")
		}
		if !slices.Equal(store.progress, []model.TestStatus{model.TestStatusDeferred}) {
			t.Errorf("progress = %v, want deferred", store.progress)
		}
	})

	t.Run("lets a duplicate through without counting it", func(t *testing.T) {
		store := &mockStorage{reportExists: true}
		r := NewEmailReceiver(store, testConfig())
		r.LimitAnalyses(analyses)

		if err := r.ProcessEmailBytes([]byte(receivedFrom), testRecipient(uuid.New())); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("does not count a message without a sending IP", func(t *testing.T) {
		store := &mockStorage{}
		r := NewEmailReceiver(store, testConfig())
		r.LimitAnalyses(analyses)

		if err := r.ProcessEmailBytes([]byte("Subject: hi\r\n\r\nbody\r\n"), testRecipient(uuid.New())); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(store.createdEmails) != 1 {
			t.Errorf("expected 1 stored report, got %d", len(store.createdEmails))
		}
	})
}

func TestSendingIP(t *testing.T) {
	const (
		// Our MTA receiving from a content filter on loopback.
		fromLoopback = "from localhost (localhost [127.0.0.1]) by mx.example.com (Postfix) with ESMTP id 4ABCE"
		// Our MTA, or the front MX, receiving from the sender.
		fromSender = "from mail.example.net (mail.example.net [192.0.2.1]) by mx.example.com (Postfix) with ESMTPS id 4ABCD"
		// Our MTA receiving from a front MX.
		fromFrontMX = "from mx1.example.com (mx1.example.com [198.51.100.10]) by mx.example.com (Postfix) with ESMTP id 4ABCF"
		// Written by the sender's own MTA: not to be believed.
		fromForged = "from [203.0.113.66] by mail.example.net"
		// Local pickup: no client address.
		pickup = "by mx.example.com (Postfix, from userid 0) id 4ABCG"
	)

	tests := map[string]struct {
		trusted  []string
		received []string
		want     string
	}{
		"direct": {
			trusted:  []string{"127.0.0.0/8"},
			received: []string{fromSender, fromForged},
			want:     "192.0.2.1",
		},
		"reinjected by a content filter on loopback": {
			trusted:  []string{"127.0.0.0/8"},
			received: []string{fromLoopback, fromSender, fromForged},
			want:     "192.0.2.1",
		},
		"through a trusted front MX": {
			trusted:  []string{"127.0.0.0/8", "198.51.100.10"},
			received: []string{fromLoopback, fromFrontMX, fromSender, fromForged},
			want:     "192.0.2.1",
		},
		"through a front MX that is not trusted": {
			trusted:  []string{"127.0.0.0/8"},
			received: []string{fromFrontMX, fromSender, fromForged},
			want:     "198.51.100.10",
		},
		"loopback not trusted": {
			received: []string{fromLoopback, fromSender},
			want:     "127.0.0.1",
		},
		"injected locally behind a trusted relay": {
			trusted:  []string{"127.0.0.0/8"},
			received: []string{fromLoopback, pickup},
			want:     "",
		},
		"chain of trusted relays that ends": {
			trusted:  []string{"127.0.0.0/8"},
			received: []string{fromLoopback, fromLoopback},
			want:     "",
		},
		"chain of trusted relays longer than the bound": {
			trusted:  []string{"127.0.0.0/8"},
			received: append(slices.Repeat([]string{fromLoopback}, maxRelayHops), fromSender),
			want:     "",
		},
		"no Received header": {
			trusted: []string{"127.0.0.0/8"},
			want:    "",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			cfg.TrustedRelays = tt.trusted
			r := NewEmailReceiver(&mockStorage{}, cfg)

			header := mail.Header{}
			if tt.received != nil {
				header["Received"] = tt.received
			}

			if got := r.sendingIP(header); got != tt.want {
				t.Errorf("sendingIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReceivedAnalysesAreCounted(t *testing.T) {
	counters := metrics.New()
	raw := []byte("Subject: hi\r\n\r\nbody\r\n")

	for _, store := range []*mockStorage{
		{},
		{createErr: errors.New("write failed")},
		{reportExists: true}, // not analysed again, so not counted
	} {
		r := NewEmailReceiver(store, testConfig())
		r.CountIn(counters)
		_ = r.ProcessEmailBytes(raw, testRecipient(uuid.New()))
	}

	w := httptest.NewRecorder()
	counters.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range []string{
		`happydeliver_analyses_total{trigger="received"} 1`,
		`happydeliver_analysis_errors_total{trigger="received"} 1`,
	} {
		if !strings.Contains(w.Body.String(), line+"\n") {
			t.Errorf("missing %q", line)
		}
	}
}
