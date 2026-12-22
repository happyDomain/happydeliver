// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025 happyDomain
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
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/attached"
	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/metrics"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/quota"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/pkg/analyzer"
	"git.happydns.org/happyDeliver/pkg/urlprobe"
)

// EmailReceiver handles incoming emails from the MTA
type EmailReceiver struct {
	storage  storage.Storage
	config   *config.Config
	analyzer *analyzer.EmailAnalyzer

	// analyses is shared with the API; nil allows every message.
	analyses      *quota.Limiter
	trustedRelays []netip.Prefix
	attached      *attached.Queue

	metrics *metrics.Metrics // nil: nothing is counted
}

// maxRelayHops bounds the Received headers read to find the sending IP of a
// message.
const maxRelayHops = 10

// RateLimitedError reports a message left unanalysed because the IP that
// sent it used up its allowance in analyses.
type RateLimitedError struct {
	IP         string
	RetryAfter time.Duration
}

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("too many messages to analyse from %s, try again in %s", e.IP, e.RetryAfter.Round(time.Second))
}

// IsRateLimited reports whether err is, or wraps, a RateLimitedError.
func IsRateLimited(err error) bool {
	var limited *RateLimitedError
	return errors.As(err, &limited)
}

// NewEmailReceiver creates a new email receiver
func NewEmailReceiver(store storage.Storage, cfg *config.Config) *EmailReceiver {
	return &EmailReceiver{
		storage:       store,
		config:        cfg,
		analyzer:      analyzer.NewEmailAnalyzer(cfg),
		trustedRelays: config.ParsePrefixes(cfg.TrustedRelays),
	}
}

// LimitAnalyses holds each sending IP to its allowance in analyses.
func (r *EmailReceiver) LimitAnalyses(analyses *quota.Limiter) {
	r.analyses = analyses
}

// LimitProbes holds the URL probes of the analyses to the bounds of gate.
func (r *EmailReceiver) LimitProbes(gate *urlprobe.Gate) {
	r.analyzer.LimitProbes(gate)
}

// AnalyzeAttached sets the queue analyzing the messages attached to the
// received ones. Left unset, they are only analyzed on request.
func (r *EmailReceiver) AnalyzeAttached(queue *attached.Queue) {
	r.attached = queue
}

// CountIn counts the analyses in counters.
func (r *EmailReceiver) CountIn(counters *metrics.Metrics) {
	r.metrics = counters
}

// clientIP returns the IP the message came from, or "" when it was injected
// locally or cannot be read.
func (r *EmailReceiver) clientIP(rawEmail []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(rawEmail))
	if err != nil {
		return ""
	}

	return r.sendingIP(msg.Header)
}

// allowAnalysis spends one analysis of the allowance of ip. A message without
// one was injected locally, and is not counted.
func (r *EmailReceiver) allowAnalysis(ip string) error {
	if r.analyses == nil || ip == "" {
		return nil
	}

	if ok, retryAfter := r.analyses.Allow(quota.IPKey(ip)); !ok {
		return &RateLimitedError{IP: ip, RetryAfter: retryAfter}
	}

	return nil
}

// sendingIP returns the address of the client the message entered through,
// or "" when it was injected locally.
//
// Only the topmost Received header, written by our MTA, can be believed. When
// it records a trusted relay, the header below was written by that relay and
// can be believed in turn, and so on: counting the relay itself would put
// every message behind it under one allowance.
func (r *EmailReceiver) sendingIP(header mail.Header) string {
	for _, ip := range analyzer.ReceivedClientIPs(header, maxRelayHops) {
		if ip == "" {
			return ""
		}

		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return ""
		}

		if !r.isTrustedRelay(addr.Unmap()) {
			return ip
		}
	}

	return ""
}

func (r *EmailReceiver) isTrustedRelay(addr netip.Addr) bool {
	for _, prefix := range r.trustedRelays {
		if prefix.Contains(addr) {
			return true
		}
	}

	return false
}

// ProcessEmail reads an email from the reader, analyzes it, and stores the results
func (r *EmailReceiver) ProcessEmail(emailData io.Reader, recipientEmail string) error {
	// Read the entire email
	rawEmail, err := io.ReadAll(emailData)
	if err != nil {
		return fmt.Errorf("failed to read email: %w", err)
	}

	return r.ProcessEmailBytes(rawEmail, recipientEmail)
}

// ProcessEmailBytes processes an email from a byte slice
func (r *EmailReceiver) ProcessEmailBytes(rawEmail []byte, recipientEmail string) error {

	log.Printf("Received email for %s (%d bytes)", recipientEmail, len(rawEmail))

	// Extract test ID from recipient email address
	testID, err := r.extractTestID(recipientEmail)
	if err != nil {
		return fmt.Errorf("failed to extract test ID: %w", err)
	}

	log.Printf("Extracted test ID: %s", testID)

	// Check if a report already exists for this test ID
	reportExists, err := r.storage.ReportExists(testID)
	if err != nil {
		return fmt.Errorf("failed to check report existence: %w", err)
	}

	if reportExists {
		log.Printf("Report already exists for test %s, skipping analysis", testID)
		return nil
	}

	// Only a message that would be analysed is counted: one for a test that
	// has its report already costs nothing.
	ip := r.clientIP(rawEmail)
	if err := r.allowAnalysis(ip); err != nil {
		return err
	}

	log.Printf("Analyzing email for test %s", testID)

	result, err := r.analyzer.AnalyzeEmailBytes(rawEmail, testID, analyzer.AnalysisOptions{
		Source: model.ReportSourceReceived,
	})
	if err != nil {
		r.metrics.AnalysisFailed(metrics.TriggerReceived)
		return fmt.Errorf("failed to analyze email: %w", err)
	}

	if result.Report.Score != nil && result.Report.Grade != nil {
		log.Printf("Analysis complete. Grade: %s. Score: %d/100", *result.Report.Grade, *result.Report.Score)
	} else {
		log.Printf("Analysis complete. Not graded: authentication could not be graded")
	}

	// Warn if the last Received hop doesn't match the expected receiver hostname
	if r.config.Email.ReceiverHostname != "" &&
		result.Report.HeaderAnalysis != nil &&
		result.Report.HeaderAnalysis.ReceivedChain != nil &&
		len(*result.Report.HeaderAnalysis.ReceivedChain) > 0 {
		lastHop := (*result.Report.HeaderAnalysis.ReceivedChain)[0]
		if lastHop.By != nil && *lastHop.By != r.config.Email.ReceiverHostname {
			log.Printf("WARNING: Last Received hop 'by' field (%s) does not match expected receiver hostname (%s): check your RECEIVER_HOSTNAME config as authentication results will be false", *lastHop.By, r.config.Email.ReceiverHostname)
		}
	}

	r.attached.Plan(result.Report)

	// Marshal report to JSON
	reportJSON, err := json.Marshal(result.Report)
	if err != nil {
		r.metrics.AnalysisFailed(metrics.TriggerReceived)
		return fmt.Errorf("failed to marshal report: %w", err)
	}

	// Store the report
	if _, err := r.storage.CreateReport(testID, rawEmail, reportJSON, nil); err != nil {
		r.metrics.AnalysisFailed(metrics.TriggerReceived)
		return fmt.Errorf("failed to store report: %w", err)
	}
	r.attached.Submit(testID, ip, result.Report)
	r.metrics.AnalysisDone(metrics.TriggerReceived, reportJSON)

	log.Printf("Report stored successfully for test %s", testID)
	return nil
}

// base32ToUUID converts a URL-safe Base32 string (without padding) to a UUID
// Hyphens are ignored during decoding
func base32ToUUID(encoded string) (uuid.UUID, error) {
	// Remove hyphens for decoding
	encoded = strings.ReplaceAll(encoded, "-", "")

	// Convert to uppercase for Base32 decoding
	encoded = strings.ToUpper(encoded)

	// Decode from Base32
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	if err != nil {
		return uuid.Nil, fmt.Errorf("failed to decode base32: %w", err)
	}

	// Ensure we have exactly 16 bytes for UUID
	if len(decoded) != 16 {
		return uuid.Nil, fmt.Errorf("decoded bytes length is %d, expected 16", len(decoded))
	}

	// Convert bytes to UUID
	var id uuid.UUID
	copy(id[:], decoded)
	return id, nil
}

// extractTestID extracts the UUID from the test email address
// Expected format: test-<base32-uuid>@domain.com
func (r *EmailReceiver) extractTestID(email string) (uuid.UUID, error) {
	// Remove angle brackets if present (e.g., <test-uuid@domain.com>)
	email = strings.Trim(email, "<>")

	// Extract the local part (before @)
	parts := strings.Split(email, "@")
	if len(parts) != 2 {
		return uuid.Nil, fmt.Errorf("invalid email format: %s", email)
	}

	localPart := parts[0]

	// Remove the prefix (e.g., "test-")
	if !strings.HasPrefix(localPart, r.config.Email.TestAddressPrefix) {
		return uuid.Nil, fmt.Errorf("email does not have expected prefix: %s", email)
	}

	uuidStr := strings.TrimPrefix(localPart, r.config.Email.TestAddressPrefix)

	// Decode Base32 to UUID
	testID, err := base32ToUUID(uuidStr)
	if err != nil {
		return uuid.Nil, fmt.Errorf("invalid Base32 encoding in email address: %s - %w", uuidStr, err)
	}

	return testID, nil
}

// ExtractRecipientFromHeaders attempts to extract the recipient email from email headers
// This is useful when the email is piped and we need to determine the recipient
func ExtractRecipientFromHeaders(rawEmail []byte) (string, error) {
	emailStr := string(rawEmail)

	// Look for common recipient headers
	headerPatterns := []string{
		`(?im)^To:\s*(.+)$`,
		`(?im)^X-Original-To:\s*(.+)$`,
		`(?im)^Delivered-To:\s*(.+)$`,
		`(?im)^Envelope-To:\s*(.+)$`,
	}

	for _, pattern := range headerPatterns {
		re := regexp.MustCompile(pattern)
		matches := re.FindStringSubmatch(emailStr)
		if len(matches) > 1 {
			recipient := strings.TrimSpace(matches[1])
			// Clean up the email address
			recipient = strings.Trim(recipient, "<>")
			// Take only the first email if there are multiple
			if idx := strings.Index(recipient, ","); idx != -1 {
				recipient = recipient[:idx]
			}
			if recipient != "" {
				return recipient, nil
			}
		}
	}

	return "", fmt.Errorf("could not extract recipient from email headers")
}
