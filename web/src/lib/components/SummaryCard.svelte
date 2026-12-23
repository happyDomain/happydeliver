<script lang="ts">
    import { resolve } from "$app/paths";

    import { ageLevel, analysisLag, formatDuration } from "#lib/age.js";
    import type { Report } from "#lib/api/types.gen.js";
    import { hasNoAuthenticationResults, isUploadedMessage } from "#lib/authentication.js";
    import { hasNoSpamResults } from "#lib/spam.js";
    import GradeDisplay from "./GradeDisplay.svelte";

    interface TextSegment {
        text: string;
        highlight?: {
            color?: "good" | "warning" | "danger";
            bold?: boolean;
            emphasis?: boolean;
            monospace?: boolean;
        };
        link?: string;
    }

    interface Props {
        children?: import("svelte").Snippet;
        report: Report;
    }

    let { children, report }: Props = $props();

    const authenticationUnavailable = $derived(hasNoAuthenticationResults(report.authentication));
    const spamUnavailable = $derived(hasNoSpamResults(report));
    const uploaded = $derived(isUploadedMessage(report.source));

    function buildSummary(): TextSegment[] {
        const segments: TextSegment[] = [];

        // Email sender information
        const mailFrom = report.header_analysis?.headers?.from?.value || "an unknown sender";
        const hasDkim =
            report.dns_results?.dkim_records && report.dns_results?.dkim_records?.length > 0;
        // Without any DKIM verdict (typically an uploaded file whose Authentication-Results
        // header is missing), the signature is neither valid nor invalid: say nothing about
        // it here, the "unknown authentication status" clause below explains the situation.
        const dkimVerdicts = report.authentication?.dkim;
        const dkimChecked = !!dkimVerdicts && dkimVerdicts.length > 0;
        const dkimPassed = dkimChecked && dkimVerdicts.some((d) => d.result === "pass");

        segments.push({ text: "Received a " });
        segments.push({
            text: hasDkim ? "DKIM-signed" : "non-DKIM-signed",
            highlight: {
                color: hasDkim ? (dkimPassed ? "good" : "warning") : "danger",
                bold: true,
            },
            link: hasDkim && dkimPassed ? "#authentication-dkim" : "#dns-details",
        });
        segments.push({ text: " email" });
        if (hasDkim && dkimChecked && !dkimPassed) {
            segments.push({ text: " with " });
            segments.push({
                text: "an invalid signature",
                highlight: { color: "danger", bold: true },
                link: "#authentication-dkim",
            });
        }
        segments.push({ text: " from " });
        segments.push({
            text: mailFrom,
            highlight: { emphasis: true },
        });

        // Server information and hops. Only the hops from the inbound one down
        // are the sender's; the ones above belong to the recipient.
        const receivedChain = report.header_analysis?.received_chain;
        if (receivedChain && receivedChain.length > 0) {
            const entryIndex = Math.max(
                receivedChain.findIndex((hop) => hop.inbound),
                0,
            );
            const entryHop = receivedChain[entryIndex];
            const serverName =
                report.dns_results?.helo_hostname ||
                entryHop.from ||
                entryHop.ip ||
                "an unknown server";
            const hopCount = receivedChain.length - entryIndex;
            segments.push({ text: ", sent by " });
            segments.push({
                text: serverName,
                highlight: { monospace: true },
                link: "#header-details",
            });
            segments.push({ text: " after " });
            segments.push({
                text: `${hopCount - 1} hop${hopCount - 1 !== 1 ? "s" : ""}`,
                link: "#email-path",
            });
        }

        // Authentication status
        const spfResult = report.authentication?.spf?.result;
        const dmarcResult = report.authentication?.dmarc?.result;

        segments.push({ text: " which is " });
        if (authenticationUnavailable) {
            // No Authentication-Results header at all: don't blame the sender.
            segments.push({
                text: "of unknown authentication status",
                highlight: { color: "warning", bold: true },
                link: "#authentication-details",
            });
            segments.push({
                text: uploaded
                    ? " (the uploaded file carries no SPF, DKIM nor DMARC verdict)"
                    : " (this server did not verify SPF, DKIM nor DMARC)",
            });
        } else if (spfResult === "pass" || dmarcResult === "pass") {
            segments.push({
                text: "authenticated",
                highlight: { color: "good", bold: true },
                link: "#authentication-details",
            });
            segments.push({ text: " to send email on behalf of " });
            segments.push({
                text: report.header_analysis?.domain_alignment?.from_domain || "unknown domain",
                highlight: { monospace: true },
            });
        } else if (spfResult && spfResult !== "none") {
            segments.push({
                text: "not authenticated",
                highlight: { color: "danger", bold: true },
                link: "#authentication-spf",
            });
            segments.push({ text: " (failed authentication checks)" });
        } else {
            segments.push({
                text: "not authenticated",
                highlight: { color: "warning", bold: true },
                link: "#authentication-details",
            });
            segments.push({ text: " (lacks proper authentication)" });
        }

        // SPF specific issues
        if (spfResult && spfResult !== "pass") {
            // The "none" case reads as its own sentence, not as a "SPF check ..." clause.
            segments.push({ text: spfResult === "none" ? ". " : ". SPF check " });
            if (spfResult === "fail") {
                segments.push({
                    text: "failed",
                    highlight: { color: "danger", bold: true },
                    link: "#authentication-spf",
                });
                segments.push({
                    text: ", the sending server is not authorized to send mail for this domain",
                });
            } else if (spfResult === "softfail") {
                segments.push({
                    text: "soft-failed",
                    highlight: { color: "warning", bold: true },
                    link: "#authentication-spf",
                });
                segments.push({ text: ", the sending server may not be authorized" });
            } else if (spfResult === "temperror" || spfResult === "permerror") {
                segments.push({
                    text: "encountered an error",
                    highlight: { color: "danger", bold: true },
                    link: "#authentication-spf",
                });
                segments.push({ text: ", check your SPF record configuration" });
            } else if (spfResult === "none") {
                segments.push({ text: "Your domain has " });
                segments.push({
                    text: "no SPF record",
                    highlight: { color: "danger", bold: true },
                    link: "#dns-spf",
                });
                segments.push({
                    text: ", you should add one to specify which servers can send email on your behalf",
                });
            }
        }

        // SPF DNS record check
        const spfRecords = report.dns_results?.spf_records;
        if (spfRecords && spfRecords.length > 0) {
            const invalidSpfRecords = spfRecords.filter((r) => !r.valid && r.record);
            if (invalidSpfRecords.length > 0) {
                segments.push({ text: ". Your SPF record" });
                if (invalidSpfRecords.length > 1) {
                    segments.push({ text: "s are " });
                } else {
                    segments.push({ text: " is " });
                }
                segments.push({
                    text: "invalid",
                    highlight: { color: "danger", bold: true },
                    link: "#dns-spf",
                });
            }
        }

        // IP Reverse DNS (iprev) check
        const iprevResult = report.authentication?.iprev;
        if (iprevResult) {
            segments.push({ text: ". Its reverse IP " });
            if (iprevResult.result === "pass") {
                segments.push({ text: "looks " });
                segments.push({
                    text: "good",
                    highlight: { color: "good", bold: true },
                    link: "#dns-ptr",
                });
            } else if (iprevResult.result === "fail") {
                segments.push({
                    text: "failed",
                    highlight: { color: "danger", bold: true },
                    link: "#dns-ptr",
                });
                segments.push({ text: " to pass the test" });
            } else {
                segments.push({ text: "returned " });
                segments.push({
                    text: iprevResult.result,
                    highlight: { color: "warning", bold: true },
                    link: "#dns-ptr",
                });
            }
        }

        // Blacklist status
        const blacklists = report.blacklists;
        if (blacklists && Object.keys(blacklists).length > 0) {
            const allChecks = Object.values(blacklists).flat();
            const listedCount = allChecks.filter((check) => check.listed).length;

            segments.push({ text: ". Your server is " });
            if (listedCount > 0) {
                segments.push({
                    text: `blacklisted on ${listedCount} list${listedCount !== 1 ? "s" : ""}`,
                    highlight: { color: "danger", bold: true },
                    link: "#rbl-details",
                });
            } else {
                segments.push({
                    text: "not blacklisted",
                    highlight: { color: "good", bold: true },
                    link: "#rbl-details",
                });
            }
        }

        // Domain alignment, as the header analysis charged it under the DMARC policy
        const domainAlignment = report.header_analysis?.domain_alignment;
        const alignmentIssues = report.header_analysis?.issues?.domain_alignment ?? [];
        if (domainAlignment) {
            segments.push({ text: ". Domain alignment is " });
            if (!alignmentIssues.some((i) => i.type === "domain_misaligned")) {
                segments.push({
                    text: "good",
                    highlight: { color: "good", bold: true },
                    link: "#domain-alignment",
                });
                if (alignmentIssues.some((i) => i.type === "domain_relaxed_aligned")) {
                    segments.push({ text: " using organizational domain" });
                }
            } else {
                segments.push({
                    text: "misaligned",
                    highlight: { color: "danger", bold: true },
                    link: "#domain-alignment",
                });
                segments.push({ text: ": " });
                segments.push({ text: "Return-Path", highlight: { monospace: true } });
                segments.push({ text: " is set to an address of " });
                segments.push({
                    text:
                        report.header_analysis?.domain_alignment?.return_path_domain ||
                        "unknown domain",
                    highlight: { monospace: true },
                });
                segments.push({ text: ", you should " });
                segments.push({
                    text: "update it",
                    highlight: { bold: true },
                    link: "#domain-alignment",
                });
            }
        }

        // DKIM DNS record check
        const dkimRecords = report.dns_results?.dkim_records;
        if (dkimRecords && Object.keys(dkimRecords).length > 0) {
            const invalidDkimKeys = Object.entries(dkimRecords)
                .filter(([, record]) => !record.valid && record.record)
                .map(([key]) => key);

            if (invalidDkimKeys.length > 0) {
                segments.push({ text: ". Your DKIM record" });
                if (invalidDkimKeys.length > 1) {
                    segments.push({ text: "s are " });
                } else {
                    segments.push({ text: " is " });
                }
                segments.push({
                    text: "invalid",
                    highlight: { color: "danger", bold: true },
                    link: "#dns-dkim",
                });
            }
        }

        // DMARC policy check
        const dmarcRecord = report.dns_results?.dmarc_record;
        if (dmarcRecord) {
            if (!dmarcRecord.record) {
                segments.push({ text: ". You " });
                segments.push({
                    text: "don't have",
                    highlight: { color: "danger", bold: true },
                    link: "#dns-dmarc",
                });
                segments.push({ text: " a DMARC record, " });
                segments.push({
                    text: "consider adding at least a record with the '",
                    highlight: { bold: true },
                });
                segments.push({ text: "none", highlight: { monospace: true, bold: true } });
                segments.push({ text: "' policy", highlight: { bold: true } });
            } else if (!dmarcRecord.valid) {
                segments.push({ text: ". Your DMARC record is " });
                segments.push({
                    text: "invalid",
                    highlight: { color: "danger", bold: true },
                    link: "#dns-dmarc",
                });
            } else if (dmarcRecord.policy === "none") {
                segments.push({ text: ". Your DMARC policy is " });
                segments.push({
                    text: "set to 'none'",
                    highlight: { color: "warning", bold: true },
                    link: "#dns-dmarc",
                });
                segments.push({ text: ", which provides monitoring but no protection" });
            } else if (dmarcRecord.policy === "quarantine" || dmarcRecord.policy === "reject") {
                segments.push({ text: ". Your DMARC policy is '" });
                segments.push({
                    text: dmarcRecord.policy,
                    highlight: { color: "good", bold: true, monospace: true },
                    link: "#dns-dmarc",
                });
                segments.push({ text: "'" });
                if (dmarcRecord.policy === "reject") {
                    segments.push({ text: ", which is great" });
                } else {
                    segments.push({ text: ", consider switching to '" });
                    segments.push({ text: "reject", highlight: { monospace: true, bold: true } });
                    segments.push({ text: "'" });
                }
            }
        } else if (dmarcResult === "fail") {
            segments.push({ text: ". DMARC check " });
            segments.push({
                text: "failed",
                highlight: { color: "danger", bold: true },
                link: "#authentication-dmarc",
            });
        }

        // BIMI
        const bimiResult = report.authentication?.bimi;
        if (
            dmarcRecord &&
            dmarcRecord.valid &&
            dmarcRecord.policy != "none" &&
            (!bimiResult || bimiResult.result !== "skipped")
        ) {
            const bimiRecord = report.dns_results?.bimi_record;
            if (bimiRecord?.valid) {
                segments.push({ text: ". Your domain includes " });
                segments.push({
                    text: "BIMI",
                    highlight: { color: "good", bold: true },
                    link: "#dns-bimi",
                });
                // Without a verdict, a record with neither logo nor certificate is a declination
                const declined = bimiResult
                    ? bimiResult.details?.indexOf("declined") == 0
                    : !bimiRecord.logo_url && !bimiRecord.vmc_url;
                if (declined) {
                    segments.push({ text: " declined to participate" });
                } else if (bimiResult?.result === "fail") {
                    segments.push({ text: " but " });
                    segments.push({
                        text: "has issues",
                        highlight: { color: "danger", bold: true },
                        link: "#authentication-bimi",
                    });
                } else {
                    segments.push({ text: " for brand indicator display" });
                }
            } else if (
                (bimiRecord && !bimiRecord.record) ||
                (bimiResult?.details && bimiResult.details.indexOf("(No BIMI records found)") >= 0)
            ) {
                segments.push({ text: ". Your domain has no " });
                segments.push({
                    text: "BIMI record",
                    highlight: { color: "warning", bold: true },
                    link: "#dns-bimi",
                });
                segments.push({ text: ", you could " });
                segments.push({
                    text: "add a record to decline participation",
                    highlight: { bold: true },
                });
            } else if (bimiResult || bimiRecord?.record) {
                segments.push({ text: ". Your domain has " });
                segments.push({
                    text: "BIMI configured with issues",
                    highlight: { color: "warning", bold: true },
                    link: "#dns-bimi",
                });
            }
        }

        // ARC
        const arcResult = report.authentication?.arc;
        if (arcResult && arcResult.result !== "none") {
            segments.push({ text: ". " });
            segments.push({
                text: "ARC chain validation",
                link: "#authentication-arc",
            });
            segments.push({ text: " " });
            if (arcResult.chain_valid) {
                segments.push({ text: "passed", highlight: { color: "good", bold: true } });

                segments.push({
                    text: ` with ${arcResult.chain_length} set${arcResult.chain_length !== 1 ? "s" : ""}, indicating proper email forwarding`,
                });
            } else {
                segments.push({
                    text: "failed",
                    highlight: { color: "danger", bold: true },
                });
                segments.push({ text: ", which may indicate issues with email forwarding" });
            }
        }

        // Newsletter/marketing headers check
        const headers = report.header_analysis?.headers;
        const listUnsubscribe = headers?.["list-unsubscribe"];
        const listUnsubscribePost = headers?.["list-unsubscribe-post"];
        const hasNewsletterHeaders =
            (listUnsubscribe?.importance === "newsletter" && listUnsubscribe?.present) ||
            (listUnsubscribePost?.importance === "newsletter" && listUnsubscribePost?.present);

        if (
            !hasNewsletterHeaders &&
            (listUnsubscribe?.importance === "newsletter" ||
                listUnsubscribePost?.importance === "newsletter")
        ) {
            segments.push({ text: ". This email is " });
            segments.push({
                text: "missing unsubscribe headers",
                highlight: { color: "warning", bold: true },
                link: "#header-details",
            });
            segments.push({ text: " and is " });
            segments.push({
                text: "not suitable for marketing campaigns",
                highlight: { bold: true },
            });
        }

        // One-click unsubscribe check
        const unsubscribeMethods = report.content_analysis?.unsubscribe_methods;
        if (
            unsubscribeMethods &&
            unsubscribeMethods.length > 0 &&
            !unsubscribeMethods.includes("one-click")
        ) {
            segments.push({ text: ". This email could benefit from " });
            segments.push({
                text: "one-click unsubscribe",
                highlight: { color: "warning", bold: true },
                link: "#content-details",
            });
        }

        // Content/spam assessment
        const spamAssassin = report.spamassassin;
        const contentScore = report.summary?.content_score || 0;
        const spamScore = report.summary?.spam_score || 0;

        segments.push({ text: ". " });
        if (spamAssassin?.is_spam) {
            segments.push({ text: "Content is " });
            segments.push({
                text: "flagged as spam",
                highlight: { color: "danger", bold: true },
                link: "#spam-details",
            });
            segments.push({ text: " and needs review" });
        } else if (report.message_signature?.content_unreadable) {
            segments.push({ text: "Content is " });
            segments.push({
                text: "encrypted",
                highlight: { bold: true },
                link: "#signature-details",
            });
            segments.push({ text: " and could not be analyzed" });
        } else if (contentScore < 50) {
            segments.push({ text: "Content quality " });
            segments.push({
                text: "needs improvement",
                highlight: { color: "warning", bold: true },
                link: "#content-details",
            });
        } else if (contentScore >= 100 && (spamUnavailable || spamScore >= 100)) {
            segments.push({ text: "Content " });
            segments.push({
                text: "looks great",
                highlight: { color: "good", bold: true },
                link: "#content-details",
            });
        } else if (!spamUnavailable && spamScore < 50) {
            segments.push({ text: "Your " });
            segments.push({
                text: "spam score",
                highlight: { color: "danger", bold: true },
                link: "#spam-details",
            });
            segments.push({ text: " is low" });
            if (report.spamassassin?.tests?.includes("EMPTY_MESSAGE")) {
                segments.push({
                    text: " (you sent an empty message, which can cause this issue, retry with some real content)",
                    highlight: { bold: true },
                });
            }
        } else if (!spamUnavailable && spamScore < 90) {
            segments.push({ text: "Pay attention to your " });
            segments.push({
                text: "spam score",
                highlight: { color: "warning", bold: true },
                link: "#spam-details",
            });
            if (report.spamassassin?.tests?.includes("EMPTY_MESSAGE")) {
                segments.push({
                    text: " (you sent an empty message, which can cause this issue, retry with some real content)",
                    highlight: { bold: true },
                });
            }
        } else if (contentScore >= 80) {
            segments.push({ text: "Content " });
            segments.push({
                text: "looks good",
                highlight: { color: "good", bold: true },
                link: "#content-details",
            });
        } else {
            segments.push({ text: "Content " });
            segments.push({
                text: "should be reviewed",
                highlight: { color: "warning", bold: true },
                link: "#content-details",
            });
        }

        segments.push({ text: "." });

        return segments;
    }

    function getColorClass(color?: "good" | "warning" | "danger"): string {
        switch (color) {
            case "good":
                return "text-success";
            case "warning":
                return "text-warning";
            case "danger":
                return "text-danger";
            default:
                return "";
        }
    }

    function formatAge(ms: number): string {
        // Pinned to English: this phrase is embedded in a hardcoded English sentence.
        const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
        const minutes = Math.round(ms / 60000);
        if (minutes < 60) {
            return rtf.format(-minutes, "minute");
        }
        const hours = Math.round(minutes / 60);
        if (hours < 24) {
            return rtf.format(-hours, "hour");
        }
        return rtf.format(-Math.round(hours / 24), "day");
    }

    function formatTimestamp(dateStr: string): string {
        return new Date(dateStr).toLocaleDateString(undefined, {
            year: "numeric",
            month: "short",
            day: "numeric",
            hour: "2-digit",
            minute: "2-digit",
        });
    }

    const reportAge = $derived(Date.now() - new Date(report.created_at).getTime());
    const knownAge = $derived(!Number.isNaN(reportAge));

    const staleness = $derived(knownAge ? ageLevel(reportAge) : null);

    const lag = $derived(analysisLag(report));
    const lagLevel = $derived(lag === null ? null : ageLevel(lag));

    const summarySegments = $derived(buildSummary());
</script>

<div class="card border-0 mb-4">
    <div class="card-body p-4">
        <h5 class="card-title mb-3">
            <i class="bi bi-card-text me-2"></i>
            Summary
        </h5>
        {#if authenticationUnavailable && !uploaded}
            <div class="alert alert-warning py-2 px-3 mb-3 small" id="authentication-unavailable">
                <i class="bi bi-exclamation-triangle-fill me-2"></i>
                <strong>Authentication could not be checked: this is a server-side issue.</strong>
                <span class="d-block mt-1">
                    This HappyDeliver instance did not add an <code>Authentication-Results</code>
                    header to the received message, so SPF, DKIM and DMARC results are unknown and reported
                    as <strong>N/A</strong> instead of a grade. Nothing in the summary below
                    reflects a problem with your email on this point; the
                    <strong>administrator of this instance</strong> should configure the receiving
                    mail server to verify authentication (or fix the
                    <code>--receiver-hostname</code> setting).
                </span>
            </div>
        {/if}
        {#if isUploadedMessage(report.source)}
            <div class="alert alert-info mb-3 small" role="alert">
                {#if report.parent_id}
                    <i class="bi bi-paperclip me-2"></i>
                    <strong>This message was attached to another one.</strong>
                {:else}
                    <i class="bi bi-file-earmark-arrow-up me-2"></i>
                    <strong>This report comes from an uploaded file.</strong>
                {/if}
                <p class="mb-0 mt-1">
                    The message was not delivered to this instance, so everything the receiving mail
                    server normally measures (SPF, DKIM, DMARC, ARC, BIMI, reverse DNS, transport
                    encryption, and the spam filters' verdicts) is only reported <strong>
                        if the file already carried it.
                    </strong>
                    {#if report.authserv_id}
                        Authentication results were read from
                        <span class="font-monospace">{report.authserv_id}</span>, the server that
                        originally received it.
                    {/if}
                    Anything missing reflects that message's own path, not a misconfiguration of this
                    instance.
                    <a href={resolve("test/")}>Send the message to a test address</a>
                    to have it checked here instead.
                </p>
            </div>
        {/if}

        {#if staleness}
            <div class="alert alert-{staleness} py-2 px-3 mb-3 small">
                <i class="bi bi-clock-history me-2"></i>
                This report was generated <strong>{formatAge(reportAge)}</strong> and may no longer reflect
                your current configuration. Send another email to the same test address to re-run the
                checks.
            </div>
        {/if}
        {#if lag !== null && lagLevel}
            <div class="alert alert-{lagLevel} py-2 px-3 mb-3 small">
                <i class="bi bi-hourglass-split me-2"></i>
                This report was generated <strong>{formatDuration(lag)}</strong> after the message was
                received. The authentication results date from its reception, while the DNS records, the
                blacklists and the logo are those of the report: they may disagree.
            </div>
        {/if}
        <p
            class="card-text text-muted"
            class:mb-0={!children && !knownAge}
            style="line-height: 1.8;"
        >
            {#each summarySegments as segment, i (i)}
                {#if segment.link}
                    <!-- eslint-disable svelte/no-navigation-without-resolve -- always an in-page anchor fragment -->
                    <a
                        href={segment.link}
                        class="summary-link {segment.highlight
                            ? getColorClass(segment.highlight.color)
                            : ''} {segment.highlight?.bold ? 'fw-semibold' : ''} {segment.highlight
                            ?.emphasis
                            ? 'fst-italic'
                            : ''} {segment.highlight?.monospace ? 'font-monospace' : ''}"
                    >
                        {segment.text}
                    </a>
                    <!-- eslint-enable svelte/no-navigation-without-resolve -->
                {:else if segment.highlight}
                    <span
                        class="{getColorClass(segment.highlight.color)} {segment.highlight.bold
                            ? 'fw-semibold'
                            : ''} {segment.highlight?.emphasis ? 'fst-italic' : ''} {segment
                            .highlight?.monospace
                            ? 'font-monospace'
                            : ''}"
                    >
                        {segment.text}
                    </span>
                {:else}
                    {segment.text}
                {/if}
            {/each}
            {#if !report.grade}
                Authentication could not be fully checked, so your email
                <a href="#authentication-details" class="summary-link fw-semibold text-warning"
                    >received no overall grade</a
                >: the other checks alone cannot tell how it will be received. Check the details
                below 🔽
            {:else}
                Overall, your email received a grade <GradeDisplay
                    grade={report.grade}
                    score={report.score}
                    size="inline"
                />{#if report.grade == "A" || report.grade == "A+"}, well done 🎉{:else if report.grade == "C" || report.grade == "D"}:
                    you should try to increase your score to ensure inbox delivery.{:else if report.grade == "E"}:
                    you could have delivery issues with common providers.{:else if report.grade == "F"}:
                    it will most likely be rejected by most providers.{:else}!{/if} Check the details
                below 🔽
            {/if}
        </p>
        {#if knownAge}
            <p class="text-muted small fst-italic" class:mb-0={!children}>
                <i class="bi bi-clock-history me-1"></i>
                <!-- The alert above already states the age: don't repeat it here. -->
                Report generated {staleness ? "" : formatAge(reportAge) + ", "}on {formatTimestamp(
                    report.created_at,
                )}.
            </p>
        {/if}
        {@render children?.()}
    </div>
</div>

<style>
    .summary-link {
        text-decoration: none;
        transition: opacity 0.2s ease;
    }

    .summary-link:hover {
        opacity: 0.8;
        text-decoration: underline;
    }
</style>
