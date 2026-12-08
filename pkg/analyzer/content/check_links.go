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

package content

import (
	"context"
	"fmt"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/pkg/reading"
	"git.happydns.org/happyDeliver/pkg/urlprobe"
)

// templatePlaceholderCheck reports a link whose URL still carries a merge
// field, which means the send went out before the field was substituted, and
// one whose URL does not parse at all.
//
// It deducts nothing here: such a URL designates no destination, so it is
// counted as a broken link by the links criterion of Score.
var templatePlaceholderCheck = contentCheck{
	Name:     "unreplaced_template",
	Category: reading.CategoryContent,
	Reports:  []*reading.Defect{defectUnreplacedTemplate, defectDeadLink},
	Run: func(_ context.Context, in *contentInput) ([]reading.Finding, error) {
		var issues []reading.Finding

		for _, link := range in.Results.Links {
			if !link.Valid && !link.IsTemplate {
				issues = append(issues, reading.NewFinding(
					defectDeadLink,
					model.IssueTypeUnreachableLink,
					model.IssueSeverityHigh,
					link.URL,
					fmt.Sprintf("Link is not a valid URL: %s", link.Error),
					"Fix the URL in the template; a link that does not parse leads nowhere",
				))
				continue
			}
			if !link.IsTemplate {
				continue
			}

			issues = append(issues, reading.NewFinding(
				defectUnreplacedTemplate,
				model.IssueTypeUnreplacedTemplate,
				model.IssueSeverityHigh,
				link.URL,
				fmt.Sprintf("Link contains an unreplaced template placeholder: %s", link.URL),
				"Ensure all merge fields and template placeholders are substituted before sending",
			))
		}

		return issues, nil
	},
}

// linkSuspicionCheck reports what the shape of a destination says, before
// anything is fetched: a public shortener, a user field, an obfuscated host.
var linkSuspicionCheck = contentCheck{
	Name:     "link_suspicion",
	Category: reading.CategorySecurity,
	Reports:  []*reading.Defect{defectSuspiciousURL},
	Run: func(_ context.Context, in *contentInput) ([]reading.Finding, error) {
		var issues []reading.Finding

		for _, link := range in.Results.Links {
			for _, suspicion := range link.Suspicions {
				found := reading.NewFinding(
					defectSuspiciousURL,
					model.IssueTypeSuspiciousLink,
					suspicion.Severity,
					link.URL,
					suspicion.Message,
					suspicion.Advice,
				)
				found.Concern = suspicionConcern(suspicion.Kind, link.URL)

				issues = append(issues, found)
			}
		}

		return issues, nil
	},
}

// probeFindingCheck reports what fetching the URLs revealed, for links, image
// sources and the addresses of the List-Unsubscribe header alike. Each
// distinct URL is reported once, however many times the message writes it.
//
// What it costs depends on what the URL was found as, which is why it reports
// four defects rather than one: a dead body link and a dead image source are
// already graded by the links and images criteria, so they deduct nothing
// twice, while a dead unsubscribe address and a chain of redirections answer
// under the probe cap, nothing else looking at either.
//
// That cap is its own rather than the URL-suspicion one: a message whose links
// are at once deceptive and dead has two independent defects, and answers for
// each.
var probeFindingCheck = contentCheck{
	Name:     "probe_finding",
	Category: reading.CategoryDeliverability,
	Reports: []*reading.Defect{
		defectDeadLink,
		defectDeadImage,
		defectDeadUnsubscribe,
		defectRedirectChain,
	},
	Run: func(_ context.Context, in *contentInput) ([]reading.Finding, error) {
		var issues []reading.Finding

		for _, probed := range in.Results.probedURLs() {
			for _, finding := range probed.HTTPFindings {
				issues = append(issues, reading.Finding{
					Defect: finding.defect(probed.Role),
					Issue:  httpFindingIssue(probed.Location, probed.Role, finding),
				})
			}
		}

		return issues, nil
	},
}

// unprobedURLsCheck says what was left unfetched, so that the URLs reported
// above are not read as the whole of what the message carries.
//
// It deducts nothing: it describes a limit of the analysis, not a defect of
// the message. The advice it carries is the only part addressed to the sender.
var unprobedURLsCheck = contentCheck{
	Name:     "unprobed_urls",
	Category: reading.CategoryDeliverability,
	Reports:  []*reading.Defect{defectUnprobedURLs},
	Run: func(_ context.Context, in *contentInput) ([]reading.Finding, error) {
		if in.Results.UnprobedURLs <= 0 {
			return nil, nil
		}

		return []reading.Finding{reading.NewFinding(
			defectUnprobedURLs,
			model.IssueTypeUnreachableLink,
			model.IssueSeverityInfo,
			"",
			fmt.Sprintf("%d of the distinct URLs the message carries were left unchecked: one analysis fetches at most %d of them, within a limited number of requests, redirections included, only on the standard web ports (80 and 443), and gives up on those it finds no room for while the instance is busy", in.Results.UnprobedURLs, urlprobe.MaxURLs),
			"Cut the number of distinct destinations and of redirections down, and serve them on the standard web ports; a message with hundreds of them, or with links to unusual ports, is harder to check, for this report and for the filters that do the same",
		)}, nil
	},
}

// suspicionConcern keys the suspicions a symbol of the spam filter also
// describes, so the two are reported once. The others get no key: a suspicion
// nothing else observes has nothing to be merged with, and keying it anyway
// would risk collapsing two distinct suspicions about one URL into one.
func suspicionConcern(kind URLSuspicionKind, rawURL string) string {
	switch kind {
	case URLSuspicionShortener, URLSuspicionIPHost, URLSuspicionUserInfo:
		return concernForURL(string(kind), rawURL)
	default:
		return ""
	}
}

// maxLinks is how many links a message carries before it reads as a list of
// destinations rather than a message.
const maxLinks = 30

// excessiveLinksCheck reports a message carrying more than maxLinks links.
var excessiveLinksCheck = contentCheck{
	Name:     "excessive_links",
	Category: reading.CategoryDeliverability,
	Reports:  []*reading.Defect{defectExcessiveLinks},
	Run: func(_ context.Context, in *contentInput) ([]reading.Finding, error) {
		if len(in.Results.Links) <= maxLinks {
			return nil, nil
		}

		return []reading.Finding{reading.NewFinding(
			defectExcessiveLinks,
			model.IssueTypeExcessiveLinks,
			model.IssueSeverityMedium,
			"",
			fmt.Sprintf("The message carries %d links, more than the %d a mailing needs.", len(in.Results.Links), maxLinks),
			"Link to fewer destinations, or to a page gathering them; filters weigh a message made mostly of links as one",
		)}, nil
	},
}
