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

package app

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"strings"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/pkg/analyzer"
	contentanalyzer "git.happydns.org/happyDeliver/pkg/analyzer/content"
	"git.happydns.org/happyDeliver/pkg/reading"
)

// RunAnalyzer runs the standalone email analyzer (from stdin)
func RunAnalyzer(cfg *config.Config, args []string, reader io.Reader, writer io.Writer) error {
	// Parse command-line flags
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	jsonOutput := fs.Bool("json", false, "Output results as JSON")
	eml := fs.Bool("eml", false, "Treat the input as a user-supplied EML file rather than a message received by this instance: the authserv-id to trust is then detected from the file instead of being taken from -receiver-hostname")
	if err := fs.Parse(args); err != nil {
		return err
	}

	source := model.ReportSourceReceived
	if *eml {
		source = model.ReportSourceUploaded
	}

	if err := cfg.Validate(); err != nil {
		return err
	}

	log.Printf("Email analyzer ready, reading from stdin...")

	// Read email from stdin
	emailData, err := io.ReadAll(reader)
	if err != nil {
		return fmt.Errorf("failed to read email from stdin: %w", err)
	}

	// Create analyzer with configuration
	emailAnalyzer := analyzer.NewEmailAnalyzer(cfg)

	// Analyze the email (using a dummy test ID for standalone mode)
	result, err := emailAnalyzer.AnalyzeEmailBytes(emailData, uuid.New(), analyzer.AnalysisOptions{Source: source})
	if err != nil {
		return fmt.Errorf("failed to analyze email: %w", err)
	}

	log.Printf("Analyzing email from: %s", result.Email.From)

	// Output results
	if *jsonOutput {
		return outputJSON(result, writer)
	}
	return outputHumanReadable(result, emailAnalyzer, writer)
}

// outputJSON outputs the report as JSON
func outputJSON(result *analyzer.AnalysisResult, writer io.Writer) error {
	reportJSON, err := json.MarshalIndent(result.Report, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal report: %w", err)
	}
	fmt.Fprintln(writer, string(reportJSON))
	return nil
}

// outputHumanReadable outputs a human-readable summary
func outputHumanReadable(result *analyzer.AnalysisResult, emailAnalyzer *analyzer.EmailAnalyzer, writer io.Writer) error {
	report := result.Report

	// Header with overall score
	fmt.Fprintln(writer, "\n"+strings.Repeat("=", 70))
	fmt.Fprintln(writer, "EMAIL DELIVERABILITY ANALYSIS REPORT")
	fmt.Fprintln(writer, strings.Repeat("=", 70))
	if report.Score != nil && report.Grade != nil {
		fmt.Fprintf(writer, "\nOverall Score: %d/100 (Grade: %s)\n", *report.Score, *report.Grade)
	} else {
		fmt.Fprintln(writer, "\nOverall Score: N/A (authentication could not be graded)")
	}
	fmt.Fprintf(writer, "Test ID: %s\n", report.TestId)
	fmt.Fprintf(writer, "Generated: %s\n", report.CreatedAt.Format("2006-01-02 15:04:05 MST"))

	// Score Summary
	if report.Summary != nil {
		fmt.Fprintln(writer, "\n"+strings.Repeat("-", 70))
		fmt.Fprintln(writer, "SCORE BREAKDOWN")
		fmt.Fprintln(writer, strings.Repeat("-", 70))

		summary := report.Summary
		fmt.Fprintf(writer, "  DNS Configuration:              %3d%% (%s)\n",
			summary.DnsScore, summary.DnsGrade)
		authGrade := string(summary.AuthenticationGrade)
		if authGrade == "" {
			authGrade = "N/A"
		}
		fmt.Fprintf(writer, "  Authentication:                 %3d%% (%s)\n",
			summary.AuthenticationScore, authGrade)
		fmt.Fprintf(writer, "  Blacklist Status:               %3d%% (%s)\n",
			summary.BlacklistScore, summary.BlacklistGrade)
		fmt.Fprintf(writer, "  Header Quality:                 %3d%% (%s)\n",
			summary.HeaderScore, summary.HeaderGrade)
		fmt.Fprintf(writer, "  Spam Score:                     %3d%% (%s)\n",
			summary.SpamScore, summary.SpamGrade)
		fmt.Fprintf(writer, "  Content Quality:                %3d%% (%s)\n",
			summary.ContentScore, summary.ContentGrade)
		// A message carrying nothing is not graded on its attachments.
		if summary.AttachmentsGrade != "" {
			fmt.Fprintf(writer, "  Attachments:                    %3d%% (%s)\n",
				summary.AttachmentsScore, summary.AttachmentsGrade)
		}
	}

	// DNS Results
	if report.DnsResults != nil {
		fmt.Fprintln(writer, "\n"+strings.Repeat("-", 70))
		fmt.Fprintln(writer, "DNS CONFIGURATION")
		fmt.Fprintln(writer, strings.Repeat("-", 70))

		dns := report.DnsResults
		fmt.Fprintf(writer, "\nFrom Domain: %s\n", dns.FromDomain)
		printDomainInfo(writer, dns.FromDomainInfo)
		if dns.RpDomain != nil && *dns.RpDomain != dns.FromDomain {
			fmt.Fprintf(writer, "Return-Path Domain: %s\n", *dns.RpDomain)
			printDomainInfo(writer, dns.RpDomainInfo)
		}

		// MX Records
		if dns.FromMxRecords != nil && len(*dns.FromMxRecords) > 0 {
			fmt.Fprintln(writer, "\n  MX Records (From Domain):")
			for _, mx := range *dns.FromMxRecords {
				status := "✓"
				if !mx.Valid {
					status = "✗"
				}
				fmt.Fprintf(writer, "    %s [%d] %s", status, mx.Priority, mx.Host)
				if mx.Error != nil {
					fmt.Fprintf(writer, " - ERROR: %s", *mx.Error)
				}
				fmt.Fprintln(writer)
			}
		}

		// SPF Records
		if dns.SpfRecords != nil && len(*dns.SpfRecords) > 0 {
			fmt.Fprintln(writer, "\n  SPF Records:")
			for _, spf := range *dns.SpfRecords {
				status := "✓"
				if !spf.Valid {
					status = "✗"
				}
				fmt.Fprintf(writer, "    %s ", status)
				if spf.Domain != nil {
					fmt.Fprintf(writer, "Domain: %s", *spf.Domain)
				}
				if spf.AllQualifier != nil {
					fmt.Fprintf(writer, " (all: %s)", *spf.AllQualifier)
				}
				fmt.Fprintln(writer)
				if spf.Record != nil {
					fmt.Fprintf(writer, "      %s\n", *spf.Record)
				}
				if spf.Error != nil {
					fmt.Fprintf(writer, "      ERROR: %s\n", *spf.Error)
				}
			}
		}

		// SPF records of the announced HELO hostname: a recommendation, never a
		// failure, so the hostname's own record is never marked as an error
		if dns.HeloSpfRecords != nil && len(*dns.HeloSpfRecords) > 0 {
			fmt.Fprintln(writer, "\n  SPF Records for the HELO hostname (optional):")
			for i, helo := range *dns.HeloSpfRecords {
				status, label, errLabel := "✓", "Domain", "ERROR"
				if i == 0 {
					label, errLabel = "Hostname", "NOTE"
				}
				if !helo.Valid {
					status = "✗"
					if i == 0 {
						status = "ℹ"
					}
				}
				fmt.Fprintf(writer, "    %s ", status)
				if helo.Domain != nil {
					fmt.Fprintf(writer, "%s: %s", label, *helo.Domain)
				}
				if helo.AllQualifier != nil {
					fmt.Fprintf(writer, " (all: %s)", *helo.AllQualifier)
				}
				fmt.Fprintln(writer)
				if helo.Record != nil {
					fmt.Fprintf(writer, "      %s\n", *helo.Record)
				}
				if helo.Error != nil {
					fmt.Fprintf(writer, "      %s: %s\n", errLabel, *helo.Error)
				}
			}
		}

		// DKIM Records
		if dns.DkimRecords != nil && len(*dns.DkimRecords) > 0 {
			fmt.Fprintln(writer, "\n  DKIM Records:")
			for _, dkim := range *dns.DkimRecords {
				status := "✓"
				if !dkim.Valid {
					status = "✗"
				}
				fmt.Fprintf(writer, "    %s Selector: %s, Domain: %s\n", status, dkim.Selector, dkim.Domain)
				if dkim.Record != nil {
					fmt.Fprintf(writer, "      %s\n", *dkim.Record)
				}
				if dkim.Error != nil {
					fmt.Fprintf(writer, "      ERROR: %s\n", *dkim.Error)
				}
			}
		}

		// DKIM2 Records (IETF draft): the keys of each signature of the chain
		if dns.Dkim2Records != nil && len(*dns.Dkim2Records) > 0 {
			fmt.Fprintln(writer, "\n  DKIM2 Records (draft):")
			for _, dkim2 := range *dns.Dkim2Records {
				status := "✓"
				if !dkim2.Valid {
					status = "✗"
				}
				fmt.Fprintf(writer, "    %s i=%d Selector: %s, Domain: %s", status, dkim2.Instance, dkim2.Selector, dkim2.Domain)
				if dkim2.SigningAlgorithm != nil {
					fmt.Fprintf(writer, ", Algorithm: %s", *dkim2.SigningAlgorithm)
				}
				fmt.Fprintln(writer)
				if dkim2.Record != nil {
					fmt.Fprintf(writer, "      %s\n", *dkim2.Record)
				}
				if dkim2.DeprecatedTags != nil && len(*dkim2.DeprecatedTags) > 0 {
					fmt.Fprintf(writer, "      NOTE: deprecated tags, ignored by DKIM2: %s\n", strings.Join(*dkim2.DeprecatedTags, ", "))
				}
				if dkim2.Error != nil {
					fmt.Fprintf(writer, "      ERROR: %s\n", *dkim2.Error)
				}
			}
		}
		if dns.Dkim2PolicyRecords != nil {
			for _, policy := range *dns.Dkim2PolicyRecords {
				switch {
				case policy.Error != nil:
					fmt.Fprintf(writer, "    ✗ DKIM2 Domain Policy (_domainkey.%s): %s\n", policy.Domain, *policy.Error)
				case policy.Record != nil:
					fmt.Fprintf(writer, "    ✓ DKIM2 Domain Policy (_domainkey.%s): %s\n", policy.Domain, *policy.Record)
				}
			}
		}

		// DMARC Record
		if dns.DmarcRecord != nil {
			fmt.Fprintln(writer, "\n  DMARC Record:")
			status := "✓"
			if !dns.DmarcRecord.Valid {
				status = "✗"
			}
			fmt.Fprintf(writer, "    %s Valid: %t", status, dns.DmarcRecord.Valid)
			if dns.DmarcRecord.Policy != nil {
				fmt.Fprintf(writer, ", Policy: %s", *dns.DmarcRecord.Policy)
			}
			if dns.DmarcRecord.SubdomainPolicy != nil {
				fmt.Fprintf(writer, ", Subdomain Policy: %s", *dns.DmarcRecord.SubdomainPolicy)
			}
			if dns.DmarcRecord.NonexistentSubdomainPolicy != nil {
				fmt.Fprintf(writer, ", Non-Existent Subdomain Policy: %s", *dns.DmarcRecord.NonexistentSubdomainPolicy)
			}
			fmt.Fprintln(writer)
			if dns.DmarcRecord.Record != nil {
				fmt.Fprintf(writer, "      %s\n", *dns.DmarcRecord.Record)
			}
			if dns.DmarcRecord.Error != nil {
				fmt.Fprintf(writer, "      ERROR: %s\n", *dns.DmarcRecord.Error)
			}
		}

		// BIMI Record
		if dns.BimiRecord != nil {
			fmt.Fprintln(writer, "\n  BIMI Record:")
			status := "✓"
			if !dns.BimiRecord.Valid {
				status = "✗"
			}
			fmt.Fprintf(writer, "    %s Valid: %t, Selector: %s, Domain: %s\n",
				status, dns.BimiRecord.Valid, dns.BimiRecord.Selector, dns.BimiRecord.Domain)
			if dns.BimiRecord.LogoUrl != nil {
				fmt.Fprintf(writer, "      Logo URL: %s\n", *dns.BimiRecord.LogoUrl)
			}
			if dns.BimiRecord.VmcUrl != nil {
				fmt.Fprintf(writer, "      VMC URL: %s\n", *dns.BimiRecord.VmcUrl)
			}
			if dns.BimiRecord.Record != nil {
				fmt.Fprintf(writer, "      %s\n", *dns.BimiRecord.Record)
			}
			if dns.BimiRecord.Error != nil {
				fmt.Fprintf(writer, "      ERROR: %s\n", *dns.BimiRecord.Error)
			}
			if dns.BimiRecord.Checks != nil {
				printBIMIChecks(writer, *dns.BimiRecord.Checks)
			}
			if dns.BimiRecord.Vmc != nil {
				printVMCSummary(writer, dns.BimiRecord.Vmc)
			}
		}

		// PTR Records
		if dns.PtrRecords != nil && len(*dns.PtrRecords) > 0 {
			fmt.Fprintln(writer, "\n  PTR (Reverse DNS) Records:")
			for _, ptr := range *dns.PtrRecords {
				fmt.Fprintf(writer, "    %s\n", ptr)
			}
		}

		// Where the sending address comes from
		if dns.SenderOrigin != nil {
			fmt.Fprintf(writer, "\n  Sender IP Origin: %s\n", describeOrigin(dns.SenderOrigin))
		}

		// DNS Errors
		if dns.Errors != nil && len(*dns.Errors) > 0 {
			fmt.Fprintln(writer, "\n  DNS Errors:")
			for _, err := range *dns.Errors {
				fmt.Fprintf(writer, "    ! %s\n", err)
			}
		}
	}

	// Authentication Results
	if report.Authentication != nil {
		fmt.Fprintln(writer, "\n"+strings.Repeat("-", 70))
		fmt.Fprintln(writer, "AUTHENTICATION RESULTS")
		fmt.Fprintln(writer, strings.Repeat("-", 70))

		auth := report.Authentication

		// SPF
		if auth.Spf != nil {
			fmt.Fprintf(writer, "\n  SPF: %s", strings.ToUpper(string(auth.Spf.Result)))
			if auth.Spf.Domain != nil {
				fmt.Fprintf(writer, " (domain: %s)", *auth.Spf.Domain)
			}
			if auth.Spf.Details != nil {
				fmt.Fprintf(writer, "\n    Details: %s", *auth.Spf.Details)
			}
			fmt.Fprintln(writer)
		}

		// SPF for the HELO identity, when the receiver checked it too
		if auth.SpfHelo != nil {
			fmt.Fprintf(writer, "\n  SPF (HELO): %s", strings.ToUpper(string(auth.SpfHelo.Result)))
			if auth.SpfHelo.Domain != nil {
				fmt.Fprintf(writer, " (domain: %s)", *auth.SpfHelo.Domain)
			}
			if auth.SpfHelo.Details != nil {
				fmt.Fprintf(writer, "\n    Details: %s", *auth.SpfHelo.Details)
			}
			fmt.Fprintln(writer)
		}

		// DKIM
		if auth.Dkim != nil && len(*auth.Dkim) > 0 {
			fmt.Fprintln(writer, "\n  DKIM:")
			for i, dkim := range *auth.Dkim {
				fmt.Fprintf(writer, "    [%d] %s", i+1, strings.ToUpper(string(dkim.Result)))
				if dkim.Domain != nil {
					fmt.Fprintf(writer, " (domain: %s", *dkim.Domain)
					if dkim.Selector != nil {
						fmt.Fprintf(writer, ", selector: %s", *dkim.Selector)
					}
					fmt.Fprintf(writer, ")")
				}
				if dkim.Details != nil {
					fmt.Fprintf(writer, "\n      Details: %s", *dkim.Details)
				}
				fmt.Fprintln(writer)
			}
		}

		// DKIM2 (IETF draft): one verdict for the whole chain
		if auth.Dkim2 != nil {
			fmt.Fprintf(writer, "\n  DKIM2 (draft): %s", strings.ToUpper(string(auth.Dkim2.Result)))
			if auth.Dkim2.Domain != nil {
				fmt.Fprintf(writer, " (domain: %s", *auth.Dkim2.Domain)
				if auth.Dkim2.Instance != nil {
					fmt.Fprintf(writer, ", signature i=%d", *auth.Dkim2.Instance)
				}
				fmt.Fprintf(writer, ")")
			}
			if auth.Dkim2.Comment != nil {
				fmt.Fprintf(writer, "\n      Comment: %s", *auth.Dkim2.Comment)
			}
			fmt.Fprintln(writer)
		}

		// DMARC
		if auth.Dmarc != nil {
			fmt.Fprintf(writer, "\n  DMARC: %s", strings.ToUpper(string(auth.Dmarc.Result)))
			if auth.Dmarc.Domain != nil {
				fmt.Fprintf(writer, " (domain: %s)", *auth.Dmarc.Domain)
			}
			if auth.Dmarc.Details != nil {
				fmt.Fprintf(writer, "\n    Details: %s", *auth.Dmarc.Details)
			}
			fmt.Fprintln(writer)
		}

		// ARC
		if auth.Arc != nil {
			fmt.Fprintf(writer, "\n  ARC: %s", strings.ToUpper(string(auth.Arc.Result)))
			if auth.Arc.ChainLength != nil {
				fmt.Fprintf(writer, " (chain length: %d)", *auth.Arc.ChainLength)
			}
			if auth.Arc.ChainValid != nil {
				fmt.Fprintf(writer, " [valid: %t]", *auth.Arc.ChainValid)
			}
			if auth.Arc.Details != nil {
				fmt.Fprintf(writer, "\n    Details: %s", *auth.Arc.Details)
			}
			fmt.Fprintln(writer)
		}

		// BIMI
		if auth.Bimi != nil {
			fmt.Fprintf(writer, "\n  BIMI: %s", strings.ToUpper(string(auth.Bimi.Result)))
			if auth.Bimi.Domain != nil {
				fmt.Fprintf(writer, " (domain: %s)", *auth.Bimi.Domain)
			}
			if auth.Bimi.Details != nil {
				fmt.Fprintf(writer, "\n    Details: %s", *auth.Bimi.Details)
			}
			fmt.Fprintln(writer)
		}

		// IP Reverse
		if auth.Iprev != nil {
			fmt.Fprintf(writer, "\n  IP Reverse DNS: %s", strings.ToUpper(string(auth.Iprev.Result)))
			if auth.Iprev.Ip != nil {
				fmt.Fprintf(writer, " (ip: %s", *auth.Iprev.Ip)
				if auth.Iprev.Hostname != nil {
					fmt.Fprintf(writer, " -> %s", *auth.Iprev.Hostname)
				}
				fmt.Fprintf(writer, ")")
			}
			if auth.Iprev.Details != nil {
				fmt.Fprintf(writer, "\n    Details: %s", *auth.Iprev.Details)
			}
			fmt.Fprintln(writer)
		}
	}

	// Blacklist Results
	if report.Blacklists != nil && len(*report.Blacklists) > 0 {
		fmt.Fprintln(writer, "\n"+strings.Repeat("-", 70))
		fmt.Fprintln(writer, "BLACKLIST CHECKS")
		fmt.Fprintln(writer, strings.Repeat("-", 70))

		totalChecks := 0
		totalListed := 0
		for ip, checks := range *report.Blacklists {
			totalChecks += len(checks)
			fmt.Fprintf(writer, "\n  IP Address: %s\n", ip)
			for _, check := range checks {
				status := "✓"
				if check.Listed {
					status = "✗"
					totalListed++
				}
				fmt.Fprintf(writer, "    %s %s", status, check.Rbl)
				if check.Listed {
					fmt.Fprintf(writer, " - LISTED")
					if check.Response != nil {
						fmt.Fprintf(writer, " (%s)", *check.Response)
					}
				} else {
					fmt.Fprintf(writer, " - OK")
				}
				fmt.Fprintln(writer)
				if check.Error != nil {
					fmt.Fprintf(writer, "      ERROR: %s\n", *check.Error)
				}
			}
		}
		fmt.Fprintf(writer, "\n  Summary: %d/%d blacklists triggered\n", totalListed, totalChecks)
	}

	// Header Analysis
	if report.HeaderAnalysis != nil {
		fmt.Fprintln(writer, "\n"+strings.Repeat("-", 70))
		fmt.Fprintln(writer, "HEADER ANALYSIS")
		fmt.Fprintln(writer, strings.Repeat("-", 70))

		header := report.HeaderAnalysis

		// Domain Alignment
		if header.DomainAlignment != nil {
			fmt.Fprintln(writer, "\n  Domain Alignment:")
			align := header.DomainAlignment
			if align.FromDomain != nil {
				fmt.Fprintf(writer, "    From Domain: %s", *align.FromDomain)
				if align.FromOrgDomain != nil {
					fmt.Fprintf(writer, " (org: %s)", *align.FromOrgDomain)
				}
				fmt.Fprintln(writer)
			}
			if align.ReturnPathDomain != nil {
				fmt.Fprintf(writer, "    Return-Path Domain: %s", *align.ReturnPathDomain)
				if align.ReturnPathOrgDomain != nil {
					fmt.Fprintf(writer, " (org: %s)", *align.ReturnPathOrgDomain)
				}
				fmt.Fprintln(writer)
			}
			if align.Aligned != nil {
				fmt.Fprintf(writer, "    Strict Alignment: %t\n", *align.Aligned)
			}
			if align.RelaxedAligned != nil {
				fmt.Fprintf(writer, "    Relaxed Alignment: %t\n", *align.RelaxedAligned)
			}
			if header.Issues != nil && header.Issues.DomainAlignment != nil && len(*header.Issues.DomainAlignment) > 0 {
				fmt.Fprintln(writer, "    Issues:")
				for _, issue := range *header.Issues.DomainAlignment {
					fmt.Fprintf(writer, "      - [%s] %s\n", strings.ToUpper(string(issue.Severity)), issue.Message)
				}
			}
		}

		// Required/Important Headers
		if header.Headers != nil {
			fmt.Fprintln(writer, "\n  Standard Headers:")
			importantHeaders := []string{"from", "to", "subject", "date", "message-id", "dkim-signature"}
			for _, hdrName := range importantHeaders {
				if hdr, ok := (*header.Headers)[hdrName]; ok {
					status := "✗"
					if hdr.Present {
						status = "✓"
					}
					fmt.Fprintf(writer, "    %s %s: ", status, strings.ToUpper(hdrName))
					if hdr.Present {
						if hdr.Valid != nil && !*hdr.Valid {
							fmt.Fprintf(writer, "INVALID")
						} else {
							fmt.Fprintf(writer, "OK")
						}
						if hdr.Importance != nil {
							fmt.Fprintf(writer, " [%s]", *hdr.Importance)
						}
					} else {
						fmt.Fprintf(writer, "MISSING")
					}
					fmt.Fprintln(writer)
				}
			}
		}

		// Header Issues
		if header.Issues != nil && header.Issues.Headers != nil && len(*header.Issues.Headers) > 0 {
			fmt.Fprintln(writer, "\n  Header Issues:")
			for _, issue := range *header.Issues.Headers {
				header := ""
				if issue.Location != nil {
					header = *issue.Location
				}
				fmt.Fprintf(writer, "    [%s] %s: %s\n",
					strings.ToUpper(string(issue.Severity)), header, issue.Message)
				if issue.Advice != nil {
					fmt.Fprintf(writer, "      Advice: %s\n", *issue.Advice)
				}
			}
		}

		// Received Chain
		if header.ReceivedChain != nil && len(*header.ReceivedChain) > 0 {
			fmt.Fprintln(writer, "\n  Email Path (Received Chain):")
			for i, hop := range *header.ReceivedChain {
				fmt.Fprintf(writer, "    [%d] ", i+1)
				if hop.From != nil {
					fmt.Fprintf(writer, "%s", *hop.From)
					if hop.Ip != nil {
						fmt.Fprintf(writer, " (%s)", *hop.Ip)
					}
				}
				if hop.By != nil {
					fmt.Fprintf(writer, " -> %s", *hop.By)
				}
				fmt.Fprintln(writer)
				if hop.Timestamp != nil {
					fmt.Fprintf(writer, "        Time: %s\n", hop.Timestamp.Format("2006-01-02 15:04:05 MST"))
				}
			}
		}
	}

	// SpamAssassin Results
	if report.Spamassassin != nil {
		fmt.Fprintln(writer, "\n"+strings.Repeat("-", 70))
		fmt.Fprintln(writer, "SPAMASSASSIN ANALYSIS")
		fmt.Fprintln(writer, strings.Repeat("-", 70))

		sa := report.Spamassassin
		fmt.Fprintf(writer, "\n  Score: %.2f", sa.Score)
		if sa.RequiredScore > 0 {
			fmt.Fprintf(writer, " / %.2f", sa.RequiredScore)
		}
		if sa.IsSpam {
			fmt.Fprintf(writer, " (SPAM)")
		} else {
			fmt.Fprintf(writer, " (HAM)")
		}
		fmt.Fprintln(writer)

		if sa.Version != nil {
			fmt.Fprintf(writer, "  Version: %s\n", *sa.Version)
		}

		if len(sa.TestDetails) > 0 {
			fmt.Fprintln(writer, "\n  Triggered Tests:")
			for _, test := range sa.TestDetails {
				scoreStr := "+"
				if test.Score < 0 {
					scoreStr = ""
				}
				fmt.Fprintf(writer, "    [%s%.2f] %s", scoreStr, test.Score, test.Name)
				if test.Description != nil {
					fmt.Fprintf(writer, "\n            %s", *test.Description)
				}
				fmt.Fprintln(writer)
			}
		}
	}

	// Verdicts stamped before this instance saw the message
	if report.UpstreamSpamVerdicts != nil && len(*report.UpstreamSpamVerdicts) > 0 {
		fmt.Fprintln(writer, "\n"+strings.Repeat("-", 70))
		fmt.Fprintln(writer, "UPSTREAM SPAM VERDICTS")
		fmt.Fprintln(writer, strings.Repeat("-", 70))
		fmt.Fprintln(writer)

		for _, verdict := range *report.UpstreamSpamVerdicts {
			fmt.Fprintf(writer, "  %s: %s", verdict.Name, verdict.Verdict)
			if verdict.IsSpam {
				fmt.Fprintf(writer, " (SPAM)")
			}
			if verdict.DeliverabilityGrade != nil {
				fmt.Fprintf(writer, ", caps the spam grade at %s", *verdict.DeliverabilityGrade)
			}
			fmt.Fprintln(writer)
		}
	}

	// Content Analysis
	if report.ContentAnalysis != nil {
		fmt.Fprintln(writer, "\n"+strings.Repeat("-", 70))
		fmt.Fprintln(writer, "CONTENT ANALYSIS")
		fmt.Fprintln(writer, strings.Repeat("-", 70))

		content := report.ContentAnalysis

		// Basic content info
		fmt.Fprintln(writer, "\n  Content Structure:")
		if content.HasPlaintext != nil {
			fmt.Fprintf(writer, "    Has Plaintext: %t\n", *content.HasPlaintext)
		}
		if content.HasHtml != nil {
			fmt.Fprintf(writer, "    Has HTML: %t\n", *content.HasHtml)
		}
		if content.TextToImageRatio != nil {
			fmt.Fprintf(writer, "    Text-to-Image Ratio: %.2f\n", *content.TextToImageRatio)
		}

		// Unsubscribe
		if content.HasUnsubscribeLink != nil {
			fmt.Fprintf(writer, "    Has Unsubscribe Link: %t\n", *content.HasUnsubscribeLink)
			if *content.HasUnsubscribeLink && content.UnsubscribeMethods != nil && len(*content.UnsubscribeMethods) > 0 {
				fmt.Fprintf(writer, "    Unsubscribe Methods: ")
				for i, method := range *content.UnsubscribeMethods {
					if i > 0 {
						fmt.Fprintf(writer, ", ")
					}
					fmt.Fprintf(writer, "%s", method)
				}
				fmt.Fprintln(writer)
			}
		}

		// Links
		if content.Links != nil && len(*content.Links) > 0 {
			fmt.Fprintf(writer, "\n  Links (%d total):\n", len(*content.Links))
			for _, link := range *content.Links {
				status := ""
				switch link.Status {
				case model.LinkCheckStatusValid:
					status = "✓"
				case model.LinkCheckStatusBroken:
					status = "✗"
				case model.LinkCheckStatusSuspicious:
					status = "⚠"
				case model.LinkCheckStatusRedirected:
					status = "→"
				case model.LinkCheckStatusTimeout:
					status = "⏱"
				}
				fmt.Fprintf(writer, "    %s [%s] %s", status, link.Status, link.Url)
				if link.HttpCode != nil {
					fmt.Fprintf(writer, " (HTTP %d)", *link.HttpCode)
				}
				fmt.Fprintln(writer)
				if link.RedirectChain != nil && len(*link.RedirectChain) > 0 {
					fmt.Fprintln(writer, "      Redirect chain:")
					for _, url := range *link.RedirectChain {
						fmt.Fprintf(writer, "        -> %s\n", url)
					}
					if link.FinalUrl != nil {
						fmt.Fprintf(writer, "      Ends at: %s\n", *link.FinalUrl)
					}
				}
			}
		}

		// Images
		if content.Images != nil && len(*content.Images) > 0 {
			fmt.Fprintf(writer, "\n  Images (%d total):\n", len(*content.Images))
			missingAlt := 0
			trackingPixels := 0
			var broken []model.ImageCheck
			for _, img := range *content.Images {
				if !img.HasAlt {
					missingAlt++
				}
				if img.IsTrackingPixel != nil && *img.IsTrackingPixel {
					trackingPixels++
				}
				if img.IsBroken != nil && *img.IsBroken {
					broken = append(broken, img)
				}
			}
			fmt.Fprintf(writer, "    Images with ALT text: %d/%d\n",
				len(*content.Images)-missingAlt, len(*content.Images))
			if trackingPixels > 0 {
				fmt.Fprintf(writer, "    Tracking pixels detected: %d\n", trackingPixels)
			}
			for _, img := range broken {
				fmt.Fprint(writer, "    ✗ Source does not load")
				if img.HttpCode != nil {
					fmt.Fprintf(writer, " (HTTP %d)", *img.HttpCode)
				}
				if img.Src != nil {
					fmt.Fprintf(writer, ": %s", *img.Src)
				}
				fmt.Fprintln(writer)
			}
		}

		// Content issues, those of the links and images included
		if issues := contentanalyzer.Issues(content); len(issues) > 0 {
			fmt.Fprintln(writer, "\n  Content Issues:")
			for _, issue := range issues {
				// The category is printed beside the type: it says which reading
				// of the message the finding answers, which the list by check no
				// longer shows.
				fmt.Fprintf(writer, "    [%s] %s/%s: %s\n",
					strings.ToUpper(string(issue.Severity)), issue.Category, issue.Type, issue.Message)
				// Say when a finding comes from the spam filter rather than
				// from happyDeliver's own reading, and name the symbol so the
				// reader can look it up.
				if issue.Source != nil && *issue.Source == reading.SourceRspamd {
					if issue.Symbol != nil {
						fmt.Fprintf(writer, "      Reported by: rspamd (%s)\n", *issue.Symbol)
					} else {
						fmt.Fprintln(writer, "      Reported by: rspamd")
					}
				}
				// When another observer saw the same defect, say so: it is
				// the difference between a guess and a corroborated finding.
				if issue.CorroboratedBy != nil && len(*issue.CorroboratedBy) > 0 {
					fmt.Fprintf(writer, "      Also reported by: %s\n", strings.Join(*issue.CorroboratedBy, ", "))
				}
				if issue.Location != nil {
					fmt.Fprintf(writer, "      Location: %s\n", *issue.Location)
				}
				if issue.Advice != nil {
					fmt.Fprintf(writer, "      Advice: %s\n", *issue.Advice)
				}
			}
		}
	}

	// Attachment Analysis
	if report.AttachmentAnalysis != nil && (report.AttachmentAnalysis.HasAttachments || report.AttachmentAnalysis.Issues != nil) {
		fmt.Fprintln(writer, "\n"+strings.Repeat("-", 70))
		fmt.Fprintln(writer, "ATTACHMENT ANALYSIS")
		fmt.Fprintln(writer, strings.Repeat("-", 70))

		attachments := report.AttachmentAnalysis

		// What the spam filter said of the files without naming one.
		if attachments.Issues != nil && len(*attachments.Issues) > 0 {
			fmt.Fprintln(writer, "\n  Issues:")
			for _, issue := range *attachments.Issues {
				fmt.Fprintf(writer, "    [%s] %s: %s\n",
					strings.ToUpper(string(issue.Severity)), issue.Type, issue.Message)
				if issue.Advice != nil {
					fmt.Fprintf(writer, "      Advice: %s\n", *issue.Advice)
				}
			}
		}

		if attachments.Attachments != nil {
			for i, att := range *attachments.Attachments {
				name := "(unnamed)"
				if att.Filename != nil {
					name = *att.Filename
				}
				fmt.Fprintf(writer, "\n  [%d] %s (%d bytes)", i+1, name, att.Size)
				if att.Inline != nil && *att.Inline {
					fmt.Fprintf(writer, " [inline]")
				}
				fmt.Fprintln(writer)
				if att.DeclaredContentType != nil {
					fmt.Fprintf(writer, "      Declared type: %s\n", *att.DeclaredContentType)
				}
				if att.DetectedContentType != nil {
					fmt.Fprintf(writer, "      Detected type: %s\n", *att.DetectedContentType)
				}
				fmt.Fprintf(writer, "      SHA-256: %s\n", att.Sha256)

				// Every scanner the instance runs is printed, whatever it
				// answered.
				if att.Scans != nil {
					for _, scan := range *att.Scans {
						fmt.Fprintf(writer, "      %s: %s", scan.Scanner, scan.Status)
						if scan.Verdict != nil {
							fmt.Fprintf(writer, " (%s)", *scan.Verdict)
						}
						if scan.EnginesFlagged != nil && scan.EnginesTotal != nil {
							fmt.Fprintf(writer, " (%d/%d engines)", *scan.EnginesFlagged, *scan.EnginesTotal)
						}
						if scan.Detail != nil {
							fmt.Fprintf(writer, " - %s", *scan.Detail)
						}
						if scan.Link != nil {
							fmt.Fprintf(writer, "\n        %s", *scan.Link)
						}
						fmt.Fprintln(writer)
					}
				}

				if att.Issues != nil && len(*att.Issues) > 0 {
					fmt.Fprintln(writer, "      Issues:")
					for _, issue := range *att.Issues {
						fmt.Fprintf(writer, "        [%s] %s: %s\n",
							strings.ToUpper(string(issue.Severity)), issue.Type, issue.Message)
						if issue.Location != nil {
							fmt.Fprintf(writer, "          Location: %s\n", *issue.Location)
						}
						if issue.Advice != nil {
							fmt.Fprintf(writer, "          Advice: %s\n", *issue.Advice)
						}
					}
				}
			}
		}
	}

	// Footer
	fmt.Fprintln(writer, "\n"+strings.Repeat("=", 70))
	fmt.Fprintf(writer, "Report generated by HappyDeliver - https://happydeliver.org\n")
	fmt.Fprintln(writer, strings.Repeat("=", 70))

	return nil
}

// printBIMIChecks renders the per-criterion verdicts of a BIMI record, each
// with the messages explaining it.
func printBIMIChecks(writer io.Writer, checks []model.BIMICheck) {
	for _, check := range checks {
		mark := "✓"
		switch check.Status {
		case model.BIMICheckStatusFail:
			mark = "✗"
		case model.BIMICheckStatusWarning:
			mark = "!"
		case model.BIMICheckStatusSkipped:
			mark = "-"
		}
		fmt.Fprintf(writer, "      %s %s: %s\n", mark, check.Description, check.Status)
		if check.Messages == nil {
			continue
		}
		for _, msg := range *check.Messages {
			if msg.Severity == model.BIMICheckMessageSeverityWarning {
				fmt.Fprintf(writer, "          [warning] %s\n", msg.Text)
			} else {
				fmt.Fprintf(writer, "          %s\n", msg.Text)
			}
		}
	}
}

// printVMCSummary renders the identity a Verified Mark Certificate carries;
// the criteria it was judged on are among the checks above.
func printVMCSummary(writer io.Writer, vmc *model.VMCInfo) {
	if vmc.Subject != nil {
		fmt.Fprintf(writer, "      VMC Subject: %s\n", *vmc.Subject)
	}
	if vmc.Issuer != nil {
		fmt.Fprintf(writer, "      VMC Issuer: %s\n", *vmc.Issuer)
	}
	if vmc.NotAfter != nil {
		fmt.Fprintf(writer, "      VMC Expires: %s\n", vmc.NotAfter.Format("2006-01-02"))
	}
}

// printDomainInfo writes what is known of a sender domain under its name:
// the kind of provider it is, and its registration.
func printDomainInfo(writer io.Writer, info *model.SenderDomainInfo) {
	if info == nil {
		return
	}

	switch {
	case info.Disposable:
		fmt.Fprintf(writer, "  ! %s is a disposable (throwaway) address provider\n", info.Domain)
	case info.FreeProvider:
		fmt.Fprintf(writer, "  ~ %s is a free mailbox provider\n", info.Domain)
	}

	if info.Error != nil {
		fmt.Fprintf(writer, "  Registration of %s: %s\n", info.Domain, *info.Error)
		return
	}

	var parts []string
	if info.CreationDate != nil {
		registered := "registered " + info.CreationDate.Format("2006-01-02")
		if info.AgeDays != nil {
			registered += fmt.Sprintf(" (%d days ago)", *info.AgeDays)
		}
		parts = append(parts, registered)
	}
	if info.Registrar != nil {
		parts = append(parts, "through "+*info.Registrar)
	}
	if info.ExpirationDate != nil {
		parts = append(parts, "expires "+info.ExpirationDate.Format("2006-01-02"))
	}
	if info.RegistrantCountry != nil {
		parts = append(parts, "registrant in "+*info.RegistrantCountry)
	}
	if len(parts) > 0 {
		fmt.Fprintf(writer, "  Registration of %s: %s\n", info.Domain, strings.Join(parts, ", "))
	}
	if info.Status != nil && len(*info.Status) > 0 {
		fmt.Fprintf(writer, "  Status: %s\n", strings.Join(*info.Status, ", "))
	}
	if info.Lapsing {
		fmt.Fprintf(writer, "  ! The registration of %s is lapsing: mail to and from it is about to stop working\n", info.Domain)
	}
}

// describeOrigin writes an origin on one line: "AS64496 EXAMPLE-AS (FR,
// 192.0.2.0/24, via cymru)", with whatever the source did not know left
// out.
func describeOrigin(origin *model.IPOrigin) string {
	var head string
	if origin.Asn != nil {
		head = fmt.Sprintf("AS%d", *origin.Asn)
		if origin.AsName != nil {
			head += " " + *origin.AsName
		}
	}

	var details []string
	if origin.Country != nil {
		country := *origin.Country
		if origin.CountryName != nil {
			country += " " + *origin.CountryName
		}
		// The country need not come from whoever answered the rest, and it
		// does not mean the same thing depending on who did.
		if origin.CountrySource != nil && *origin.CountrySource != origin.Source {
			country += " via " + string(*origin.CountrySource)
		}
		details = append(details, country)
	}
	if origin.Prefix != nil {
		details = append(details, *origin.Prefix)
	}
	if origin.Registry != nil {
		details = append(details, *origin.Registry)
	}
	details = append(details, "via "+string(origin.Source))

	if head == "" {
		return strings.Join(details, ", ")
	}
	return head + " (" + strings.Join(details, ", ") + ")"
}
