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

package analyzer

import (
	"strconv"
	"strings"

	"git.happydns.org/happyDeliver/internal/utils"
)

// ScannerSophosFirewall is Sophos Firewall (SFOS) and its predecessor UTM,
// scanning the mail going through them with the Sophos Anti-Spam Interface
// (SASI).
const ScannerSophosFirewall SpamScanner = "sophosfirewall"

func init() {
	registerUpstreamSpamVerdictFilter(upstreamSpamVerdictFilter{
		profile: spamScannerProfile{
			scanner: ScannerSophosFirewall,
			ownHeaders: []string{
				"X-Sophos-Ibs",
				"X-Sophos-Obs",
				"X-Sasi-Version",
				"X-Sasi-Rcode",
				"X-Sasi-Spamprobability",
				// The name some UTM releases give the probability.
				"X-Sasi-Probability",
				"X-Sasi-Hits",
				// The kind of mail the engine recognised, since SFOS 19.5 MR1.
				"X-Sasi-Mailtype",
			},
		},
		name:    "Sophos Firewall",
		analyze: analyzeSophosFirewallVerdict,
	})
}

// Sophos's spam probability thresholds, in percent: from 90 the message is
// confirmed spam, from 50 spam; both are quarantined. Below, it is delivered.
//
// https://support.sophos.com/support/s/article/KBA-000006709
const (
	sophosConfirmedSpam = 90
	sophosSpam          = 50
)

// sophosHit is a rule of Sophos's anti-spam engine the message triggered, with
// the weight it added.
type sophosHit struct {
	Name   string  `json:"name"`
	Weight float64 `json:"weight"`
}

const (
	sophosInbound  = "inbound"
	sophosOutbound = "outbound"
)

// sophosFirewallDetails is what Sophos Firewall stamped on the message, as the
// web interface shows it.
type sophosFirewallDetails struct {
	// Direction is whether the firewall scanned the message entering its
	// network (X-Sophos-IBS) or leaving it (X-Sophos-OBS).
	Direction *string `json:"direction,omitempty"`

	// Scan is the outcome of the scan the X-Sophos-IBS or -OBS header tells:
	// success or fail.
	Scan *string `json:"scan,omitempty"`

	// Rcode is SASI's return code, 200 for a message it scanned.
	Rcode *string `json:"rcode,omitempty"`

	// Probability is the likelihood of the message being spam, in percent.
	Probability float64 `json:"probability"`

	// Engine and Data are the versions of the anti-spam engine and of its
	// rules (X-SASI-Version).
	Engine *string `json:"engine,omitempty"`
	Data   *string `json:"data,omitempty"`

	// Hits are the rules the message triggered, in the order reported.
	Hits []sophosHit `json:"hits,omitempty"`

	// MailType is the kind of mail the engine recognised (X-SASI-MailType),
	// as written: Bulk for solicited mass mailing such as newsletters. It is
	// shown, not graded: Sophos says bulk is not spam, though each firewall
	// chooses what to do with it.
	MailType *string `json:"mail_type,omitempty"`
}

// analyzeSophosFirewallVerdict reads Sophos Firewall's verdict for the registry.
func analyzeSophosFirewallVerdict(headers ScannerHeaders) *UpstreamSpamVerdict {
	details := AnalyzeSophosFirewall(headers)
	if details == nil {
		return nil
	}

	score, grade := sophosGrade(details.Probability)

	return &UpstreamSpamVerdict{
		IsSpam:  details.Probability >= sophosSpam,
		Verdict: sophosOutcome(details.Probability),
		Score:   score,
		Grade:   grade,
		Details: details,
	}
}

// AnalyzeSophosFirewall reads the verdict Sophos Firewall stamped on the message
// from the headers SpamScannerHeaders attributed to it. It returns nil when they
// carry none: no probability, or a scan that failed.
func AnalyzeSophosFirewall(headers ScannerHeaders) *sophosFirewallDetails {
	raw := headers["X-Sasi-Spamprobability"]
	if raw == "" {
		raw = headers["X-Sasi-Probability"]
	}

	probability, ok := parseSophosPercent(raw)
	if !ok {
		return nil
	}

	result := &sophosFirewallDetails{Probability: probability}

	// Should a message cross two firewalls, the inbound scan is the receiver's:
	// it is the one read.
	for _, scanned := range []struct{ header, direction string }{
		{"X-Sophos-Obs", sophosOutbound},
		{"X-Sophos-Ibs", sophosInbound},
	} {
		if scan := strings.ToLower(strings.TrimSpace(headers[scanned.header])); scan != "" {
			result.Direction = &scanned.direction
			result.Scan = &scan
		}
	}

	if result.Scan != nil && *result.Scan != "success" {
		return nil
	}

	if rcode := strings.TrimSpace(headers["X-Sasi-Rcode"]); rcode != "" {
		if rcode != "200" {
			return nil
		}
		result.Rcode = &rcode
	}

	result.Engine, result.Data, _ = parseSophosVersion(headers["X-Sasi-Version"])
	result.Hits = parseSophosHits(headers["X-Sasi-Hits"])

	if mailType := strings.TrimSpace(headers["X-Sasi-Mailtype"]); mailType != "" {
		result.MailType = &mailType
	}

	return result
}

// sophosOutcome names the class Sophos puts a message of this probability in.
func sophosOutcome(probability float64) string {
	switch {
	case probability >= sophosConfirmedSpam:
		return "Confirmed spam"
	case probability >= sophosSpam:
		return "Spam"
	default:
		return "Not spam"
	}
}

// sophosGrade returns the spam grade a Sophos spam probability, in percent,
// holds the message to, or an empty grade when it does not count against it.
//
// Whoever handed the message over controls these headers, so only a verdict
// against the message is taken: anyone can stamp a low probability, nobody
// stamps their own mail as spam.
func sophosGrade(probability float64) (int, string) {
	switch {
	case probability >= sophosConfirmedSpam:
		return spamBandF.top()
	case probability >= sophosSpam:
		return spamBandE.top()
	default:
		return 100, ""
	}
}

// parseSophosPercent parses a probability written as a percentage, "8%".
func parseSophosPercent(value string) (float64, bool) {
	value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), "%"))

	p, err := strconv.ParseFloat(value, 64)
	if err != nil || p < 0 || p > 100 {
		return 0, false
	}

	return p, true
}

// parseSophosVersion splits the versions Sophos stamps of its engine,
// "[eu-central-1] Antispam-Engine: 6.0.3, AntispamData: 2026.11.27.115719",
// into the engine's, its data's, and the region in brackets ahead of them.
func parseSophosVersion(value string) (engine, data, region *string) {
	value = strings.TrimSpace(value)

	if rest, ok := strings.CutPrefix(value, "["); ok {
		if r, after, ok := strings.Cut(rest, "]"); ok {
			if r = strings.TrimSpace(r); r != "" {
				region = &r
			}
			value = after
		}
	}

	for part := range strings.SplitSeq(value, ",") {
		key, v, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}

		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}

		switch strings.ToLower(strings.TrimSpace(key)) {
		case "antispam-engine":
			engine = &v
		case "antispamdata":
			data = &v
		}
	}

	return engine, data, region
}

// parseSophosHits splits the rules Sophos reports the message triggered,
// "FROM_NAME_ONE_WORD 0.050000, HTML_70_90 0.100000, ...", folded over as many
// lines as it takes.
func parseSophosHits(value string) []sophosHit {
	var hits []sophosHit

	for part := range strings.SplitSeq(value, ",") {
		fields := strings.Fields(part)
		if len(fields) != 2 {
			continue
		}

		weight, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}

		hits = append(hits, sophosHit{Name: fields[0], Weight: weight})
	}

	return hits
}

// ScannerSophosEmail is Sophos Email, the email security of Sophos Central,
// filtering what its customers send and receive with the same engine as Sophos
// Firewall.
const ScannerSophosEmail SpamScanner = "sophosemail"

func init() {
	registerUpstreamSpamVerdictFilter(upstreamSpamVerdictFilter{
		profile: spamScannerProfile{
			scanner: ScannerSophosEmail,
			ownHeaders: []string{
				"X-Sophos-Email",
				"X-Lased-Spamprobability",
				"X-Lased-Spam",
				"X-Lased-Hits",
				"X-Lased-Impersonation",
				"X-Sophos-Senderhistory",
			},
		},
		name:    "Sophos Email",
		analyze: analyzeSophosEmailVerdict,
	})
}

// The classes of X-LASED-Spam that judge the message as spam. Sophos does not
// document the header's values, only NonSpam being seen in the wild; its
// categories also hold Bulk, solicited mass mailing such as newsletters, and
// policy matches like a disallowed country or language. Only Confirmed and
// Suspected count against the message; NonSpam and Bulk clear it, whatever
// the probability; any other class leaves the probability to decide.
//
// https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/LogsReports/Logs/EmailHistoryReport/EmailReportProcessed/EmailMessageCategories/index.html
const (
	sophosEmailConfirmed = "confirmed"
	// Suspected spam, followed by its level, L1 to L5.
	sophosEmailSuspected = "suspected"

	sophosEmailNonSpam = "nonspam"
	// Solicited mass mailing, as newsletters: not spam, Sophos says.
	sophosEmailBulk = "bulk"
)

// sophosEmailCleanClass tells whether the class, lowercased, is one Sophos
// Email gives a message it does not hold as spam.
func sophosEmailCleanClass(class string) bool {
	return class == sophosEmailNonSpam || class == sophosEmailBulk
}

// sophosEmailSuspectedClass tells whether the class, lowercased, is suspected spam.
func sophosEmailSuspectedClass(class string) bool {
	return strings.HasPrefix(class, sophosEmailSuspected)
}

// sophosEmailDetails is what Sophos Email stamped on the message, as the web
// interface shows it.
type sophosEmailDetails struct {
	// IsSpam tells whether Sophos Email classified the message as spam, by
	// its class or, failing one, its probability. The verdict carries it.
	IsSpam bool `json:"-"`

	// Region is the Sophos Central region that filtered the message.
	Region *string `json:"region,omitempty"`

	// Engine and Data are the versions of the anti-spam engine and of its
	// rules (X-Sophos-Email).
	Engine *string `json:"engine,omitempty"`
	Data   *string `json:"data,omitempty"`

	// Probability is the likelihood of the message being spam, in percent;
	// X-LASED-SpamProbability gives it between 0 and 1.
	Probability *float64 `json:"probability,omitempty"`

	// Spam is the class Sophos Email put the message in (X-LASED-Spam), as
	// written: NonSpam, Confirmed...
	Spam *string `json:"spam,omitempty"`

	// Impersonation tells whether Sophos Email found the message to
	// impersonate someone (X-LASED-Impersonation). It is shown, not graded.
	Impersonation *bool `json:"impersonation,omitempty"`

	// Hits are the rules the message triggered, in the order reported.
	Hits []sophosHit `json:"hits,omitempty"`

	// SenderHistory is the raw X-Sophos-SenderHistory header: what Sophos
	// knows of the sender, in fields it does not document.
	SenderHistory *string `json:"sender_history,omitempty"`
}

// analyzeSophosEmailVerdict reads Sophos Email's verdict for the registry.
func analyzeSophosEmailVerdict(headers ScannerHeaders) *UpstreamSpamVerdict {
	details := AnalyzeSophosEmail(headers)
	if details == nil {
		return nil
	}

	score, grade := CalculateSophosEmailScore(details)

	return &UpstreamSpamVerdict{
		IsSpam:  details.IsSpam,
		Verdict: sophosEmailOutcome(details),
		Score:   score,
		Grade:   grade,
		Details: details,
	}
}

// AnalyzeSophosEmail reads the verdict Sophos Email stamped on the message from
// the headers SpamScannerHeaders attributed to it. It returns nil when they
// carry none: neither a class nor a probability.
func AnalyzeSophosEmail(headers ScannerHeaders) *sophosEmailDetails {
	result := &sophosEmailDetails{}

	if p, err := strconv.ParseFloat(strings.TrimSpace(headers["X-Lased-Spamprobability"]), 64); err == nil && p >= 0 && p <= 1 {
		p *= 100
		result.Probability = &p
	}
	if spam := strings.TrimSpace(headers["X-Lased-Spam"]); spam != "" {
		result.Spam = &spam
	}

	if result.Probability == nil && result.Spam == nil {
		return nil
	}

	if impersonation, err := strconv.ParseBool(strings.TrimSpace(headers["X-Lased-Impersonation"])); err == nil {
		result.Impersonation = &impersonation
	}
	if history := strings.TrimSpace(headers["X-Sophos-Senderhistory"]); history != "" {
		result.SenderHistory = &history
	}

	result.Engine, result.Data, result.Region = parseSophosVersion(headers["X-Sophos-Email"])
	result.Hits = parseSophosHits(headers["X-Lased-Hits"])

	_, grade := CalculateSophosEmailScore(result)
	result.IsSpam = grade != ""

	return result
}

// sophosEmailOutcome names what Sophos Email made of the message.
func sophosEmailOutcome(details *sophosEmailDetails) string {
	class := strings.ToLower(utils.Deref(details.Spam))

	switch {
	case class == sophosEmailConfirmed:
		return "Confirmed spam"
	case class == sophosEmailNonSpam:
		return "Not spam"
	case sophosEmailSuspectedClass(class), sophosEmailCleanClass(class):
		return utils.Deref(details.Spam)
	case details.Probability != nil:
		return sophosOutcome(*details.Probability)
	case class != "":
		return utils.Deref(details.Spam)
	default:
		return "Not spam"
	}
}

// CalculateSophosEmailScore returns the spam grade Sophos Email's verdict holds
// the message to, or an empty grade when it does not count against it. Only a
// verdict against the message counts, as for sophosGrade.
//
// The class is Sophos's verdict, under the customer's own policy: it is taken
// over the probability, whose thresholds Sophos Email does not publish and
// lets each customer move. The probability is read against Sophos Firewall's
// thresholds only when the class is missing, or is one this code does not
// know. Impersonation does not count: it is checked against the receiving
// organisation's VIPs, and Sophos itself merely bannered such a message.
func CalculateSophosEmailScore(result *sophosEmailDetails) (int, string) {
	if result == nil {
		return 100, ""
	}

	class := strings.ToLower(utils.Deref(result.Spam))

	switch {
	case class == sophosEmailConfirmed:
		return spamBandF.top()
	case sophosEmailSuspectedClass(class):
		return spamBandE.top()
	case sophosEmailCleanClass(class):
		return 100, ""
	case result.Probability != nil:
		return sophosGrade(*result.Probability)
	default:
		return 100, ""
	}
}
