<script lang="ts">
    import { page } from "$app/state";
    import { resolve } from "$app/paths";
    import { onDestroy, onMount, tick } from "svelte";
    import TileLoader from "#lib/components/TileLoader.svelte";

    import { getReport, getTest, reanalyzeReport } from "#lib/api/index.js";
    import type { AttachedReport, Report, Test } from "#lib/api/types.gen.js";
    import { adviceAnchorsBySymbol, reverseDnsAdviceAnchors } from "#lib/issues.js";
    import { revealHash, revealOnNavigation } from "#lib/reveal.js";
    import { sectionStatuses, type SectionKey } from "#lib/sections.js";
    import {
        AuthenticationCard,
        BlacklistCard,
        AttachmentAnalysisCard,
        ContentAnalysisCard,
        DnsRecordsCard,
        DomainReputationCard,
        EmailPathCard,
        ErrorDisplay,
        HeaderAnalysisCard,
        PendingState,
        ScoreCard,
        SpamFiltersCard,
        SummaryCard,
        TinySurvey,
    } from "#lib/components/index.js";
    import { apiMessage } from "#lib/errors.js";
    import { FIRST_CHECK_DELAY, nextCheckDelay } from "#lib/polling.js";

    let testId = $derived(page.params.test);
    let test = $state<Test | null>(null);
    let report = $state<Report | null>(null);
    let loading = $state(true);
    let error = $state<string | null>(null);
    let errorStatus = $state<number>(500);
    let reanalyzing = $state(false);
    let pollInterval: ReturnType<typeof setInterval> | null = null;
    let reportRetryTimeout: ReturnType<typeof setTimeout> | null = null;
    let nextfetch = $state(FIRST_CHECK_DELAY);
    let nbfetch = $state(0);
    let menuOpen = $state(false);
    let fetching = $state(false);
    let reportRateLimited = $state(false);

    // How each section reads once folded: a section with something to fix opens, one that
    // only passed stays a single line.
    const statuses = $derived(report ? sectionStatuses(report) : {});

    // A section with no status was not graded (attachments, when there are none): nothing
    // in it calls for attention.
    function opens(section: SectionKey): boolean {
        return statuses[section]?.needsAttention ?? false;
    }

    // The way to the reports of the attached messages must not hide in a section that is
    // folded because the files themselves are fine.
    const attachesMessages = $derived(
        report?.attachment_analysis?.attachments?.some(
            (a) => a.attached_report || a.attached_report_missing,
        ) ?? false,
    );

    // Links into folded sections unfold them; so does a link someone shared, once the
    // report it points into has rendered.
    onMount(() => revealOnNavigation());

    // The report is fetched before the page stops loading, so it is only in the DOM once
    // both are settled.
    let revealedFor: string | null = null;
    $effect(() => {
        if (!report || loading || revealedFor === report.id || !window.location.hash) return;
        revealedFor = report.id;
        tick().then(() => revealHash(window.location.hash)?.scrollIntoView());
    });

    function showError(status: number | undefined, apiError: unknown, defaultMessage: string) {
        errorStatus = status ?? 500;
        error =
            (apiError instanceof Error ? apiError.message : apiMessage(apiError)) ?? defaultMessage;
    }

    function isRateLimited(apiError: unknown): boolean {
        return (
            !!apiError &&
            typeof apiError === "object" &&
            "error" in apiError &&
            apiError.error === "rate_limit_exceeded"
        );
    }

    // The test the page is on, null once it is left. A response is dropped when it is no longer
    // the one it was asked for: the reports of a message and of those it attaches link to each
    // other, so the page often moves on with a request in flight.
    let currentTestId: string | null = null;

    async function fetchReport() {
        const id = currentTestId;
        if (!id) return;

        try {
            const reportResponse = await getReport({ path: { id } });
            if (id !== currentTestId) return;
            if (reportResponse.data) {
                reportRateLimited = false;
                report = reportResponse.data;
                stopPolling();
            } else if (reportResponse.error) {
                if (isRateLimited(reportResponse.error)) {
                    reportRateLimited = true;
                    reportRetryTimeout = setTimeout(fetchReport, 2000);
                } else {
                    showError(
                        reportResponse.response?.status,
                        reportResponse.error,
                        "Failed to fetch report",
                    );
                    stopPolling();
                }
            }
        } catch (err) {
            if (id !== currentTestId) return;
            showError(500, err, "Failed to fetch report");
            stopPolling();
        }
    }

    // The test a check is in flight for. Another one sent meanwhile could be answered first,
    // and the late answer would then bring the page back to an earlier status.
    let checking: string | null = null;

    async function fetchTest() {
        const id = currentTestId;
        if (!id || checking === id) return;
        checking = id;

        if (nbfetch > 0) {
            nextfetch = Math.max(nextfetch, nextCheckDelay(test?.status, nbfetch));
        }
        nbfetch += 1;

        // Clear any previous errors
        error = null;

        // Set fetching state and ensure minimum 500ms display time
        fetching = true;
        const startTime = Date.now();

        try {
            const testResponse = await getTest({ path: { id } });
            // Nothing follows analyzed: an answer still coming after it is outdated
            if (id !== currentTestId || test?.status === "analyzed") return;
            if (testResponse.data) {
                test = testResponse.data;
                if (test.status === "received") {
                    nextfetch = nextCheckDelay(test.status, nbfetch);
                }

                if (test.status === "analyzed" && !reportRetryTimeout) {
                    await fetchReport();
                    if (id !== currentTestId) return;
                }
            } else if (test && isRateLimited(testResponse.error)) {
                // Left to the next check
            } else if (testResponse.error) {
                showError(
                    testResponse.response?.status,
                    testResponse.error,
                    "Failed to fetch test",
                );
                loading = false;
                stopPolling();
                return;
            }
            loading = false;
        } catch (err) {
            if (id !== currentTestId) return;
            showError(500, err, "Failed to fetch test");
            loading = false;
            stopPolling();
        } finally {
            if (checking === id) checking = null;

            // Ensure fetching state is displayed for at least 500ms
            const elapsed = Date.now() - startTime;
            if (elapsed < 500) {
                setTimeout(() => {
                    fetching = false;
                }, 500 - elapsed);
            } else {
                fetching = false;
            }
        }
    }

    function startPolling() {
        pollInterval = setInterval(() => {
            nextfetch = Math.max(0, nextfetch - 1);

            if (nextfetch <= 0) {
                if (!document.hidden) {
                    fetchTest();
                } else {
                    nextfetch = 1;
                }
            }
        }, 1000);
    }

    function stopPolling() {
        if (pollInterval) {
            clearInterval(pollInterval);
            pollInterval = null;
        }
        if (reportRetryTimeout) {
            clearTimeout(reportRetryTimeout);
            reportRetryTimeout = null;
        }
    }

    function testChange(newTestId: string) {
        if (currentTestId !== newTestId) {
            stopPolling();
            currentTestId = newTestId;
            test = null;
            report = null;
            revealedFor = null;
            loading = true;
            error = null;
            reportRateLimited = false;
            reanalyzing = false;
            menuOpen = false;
            nextfetch = FIRST_CHECK_DELAY;
            nbfetch = 0;
            fetchTest();
            startPolling();
        }
    }

    $effect(() => {
        const newTestId = page.params.test;
        if (newTestId) {
            testChange(newTestId);
        }
    });

    onDestroy(() => {
        currentTestId = null;
        stopPolling();
    });

    async function handleReanalyze() {
        const id = currentTestId;
        if (!id || reanalyzing) return;

        menuOpen = false;
        reanalyzing = true;
        error = null;

        try {
            const response = await reanalyzeReport({ path: { id } });
            if (id !== currentTestId) return;
            if (response.data) {
                report = response.data;
            } else if (response.error) {
                showError(response.response?.status, response.error, "Failed to reanalyze report");
            }
        } catch (err) {
            if (id !== currentTestId) return;
            showError(500, err, "Failed to reanalyze report");
        } finally {
            if (id === currentTestId) reanalyzing = false;
        }
    }

    // The same message can be attached more than once: each copy gets the link.
    function handleAttachedAnalyzed(sha256: string, attached: AttachedReport) {
        for (const check of report?.attachment_analysis?.attachments ?? []) {
            if (check.sha256 === sha256) {
                check.attached_report = attached;
                check.attached_report_missing = undefined;
            }
        }
    }

    // The server analyzes the attached messages once the report is out. Only their outcome is
    // taken from the report fetched again, for the rest of the page to stay as it is.
    const attachedPending = $derived(
        report?.attachment_analysis?.attachments?.some(
            (a) => a.attached_report_missing === "pending",
        ) ?? false,
    );

    async function refreshAttached() {
        const id = currentTestId;
        if (!id || document.hidden) return;

        // A failure is left to the next round
        const response = await getReport({ path: { id } }).catch(() => null);
        if (!response?.data || id !== currentTestId) return;

        const fresh = response.data.attachment_analysis?.attachments ?? [];
        for (const check of report?.attachment_analysis?.attachments ?? []) {
            if (check.attached_report_missing !== "pending") continue;
            const now = fresh.find((a) => a.sha256 === check.sha256);
            check.attached_report = now?.attached_report;
            check.attached_report_missing = now?.attached_report_missing;
        }
    }

    $effect(() => {
        if (!attachedPending) return;
        const interval = setInterval(refreshAttached, 5000);
        return () => clearInterval(interval);
    });

    function handleExportJSON() {
        const dataStr = JSON.stringify(report, null, 2);
        const dataBlob = new Blob([dataStr], { type: "application/json" });
        const url = URL.createObjectURL(dataBlob);
        const link = document.createElement("a");
        link.href = url;
        link.download = `report-${testId}.json`;
        link.click();
        URL.revokeObjectURL(url);
        menuOpen = false;
    }
</script>

<svelte:head>
    <title>
        {report
            ? `Test${report.dns_results ? ` of ${report.dns_results.from_domain}` : ""} ${report.test_id?.slice(0, 7) || ""}`
            : test
              ? `Test ${test.id.slice(0, 7)}`
              : "Loading..."} - HappyDeliver
    </title>
</svelte:head>

<div class="container py-5">
    {#if loading}
        <div class="text-center py-5">
            <TileLoader />
            <p class="mt-3 text-muted">Loading test...</p>
        </div>
    {:else if error}
        <ErrorDisplay status={errorStatus} message={error} showActions={false} />
    {:else if test && test.status !== "analyzed"}
        <!-- Pending State -->
        <PendingState
            {nextfetch}
            {nbfetch}
            {test}
            {fetching}
            on:force-inbox-check={() => fetchTest()}
        />
    {:else if reportRateLimited}
        <div class="text-center py-5">
            <TileLoader />
            <p class="mt-3 text-muted">Rate limited, retrying in a moment...</p>
        </div>
    {:else if report}
        <!-- Results State -->
        <!-- Keyed, as an attached message links its report to its parent's and back: sections
             unfolded in the one must not stay so in the other. -->
        {#key report.test_id}
            <div class="fade-in">
                <!-- Score Header -->
                <div class="row mb-4" id="score">
                    <div class="col-12">
                        <div class="position-relative">
                            {#if report.parent_id}
                                <div
                                    class="position-absolute py-2 px-3"
                                    style="z-index: 2; left: 0"
                                >
                                    <a
                                        href={resolve("/test/[test]", { test: report.parent_id })}
                                        class="btn btn-outline-secondary corner-button"
                                        aria-label="Back to the message this one is attached to"
                                        title="Back to the message this one is attached to"
                                    >
                                        <i class="bi bi-arrow-left" aria-hidden="true"></i>
                                        <span class="d-none d-md-inline ms-1">Parent message</span>
                                    </a>
                                </div>
                            {/if}
                            <div class="position-absolute py-2 px-3" style="z-index: 2; right: 0">
                                <div class="dropdown">
                                    <button
                                        class="btn btn-outline-secondary corner-button"
                                        type="button"
                                        onclick={() => (menuOpen = !menuOpen)}
                                        aria-label="Menu"
                                    >
                                        <i class="bi bi-three-dots-vertical"></i>
                                    </button>
                                    {#if menuOpen}
                                        <div
                                            class="dropdown-menu dropdown-menu-end show"
                                            data-bs-popper="static"
                                        >
                                            <button
                                                class="dropdown-item"
                                                onclick={handleExportJSON}
                                            >
                                                <i class="bi bi-download me-2"></i>
                                                Export JSON Report
                                            </button>
                                            <button
                                                class="dropdown-item"
                                                onclick={handleReanalyze}
                                                disabled={reanalyzing}
                                            >
                                                <i class="bi bi-arrow-clockwise me-2"></i>
                                                Reanalyze with Latest Version
                                            </button>
                                            <hr class="dropdown-divider" />
                                            <!-- eslint-disable svelte/no-navigation-without-resolve -- API endpoint, not a SvelteKit route -->
                                            <a
                                                class="dropdown-item"
                                                href={`/api/report/${testId}/raw.eml`}
                                                target="_blank"
                                                onclick={() => (menuOpen = false)}
                                            >
                                                <i class="bi bi-file-earmark-text me-2"></i>
                                                View Raw Email
                                            </a>
                                            <!-- eslint-enable svelte/no-navigation-without-resolve -->
                                        </div>
                                    {/if}
                                </div>
                            </div>
                        </div>
                        <ScoreCard
                            grade={report.grade}
                            score={report.score}
                            summary={report.summary}
                            authentication={report.authentication}
                            source={report.source}
                            spamFilters={report}
                            blacklists={report}
                            {statuses}
                            pending={reanalyzing}
                        />
                    </div>
                </div>

                <!-- Summary -->
                <div class="row mb-4">
                    <div class="col-12">
                        <SummaryCard {report}>
                            <div class="d-flex justify-content-end me-lg-5">
                                <TinySurvey
                                    class="bg-primary-subtle rounded-4 p-3 text-center"
                                    source={report.id}
                                />
                            </div>
                        </SummaryCard>
                    </div>
                </div>

                <!-- Received Chain -->
                {#if report.header_analysis?.received_chain && report.header_analysis.received_chain.length > 0}
                    <div class="row mb-4" id="received-chain">
                        <div class="col-12">
                            <EmailPathCard
                                receivedChain={report.header_analysis.received_chain}
                                issues={report.header_analysis.issues?.received_chain}
                            />
                        </div>
                    </div>
                {/if}

                <!-- DNS Records -->
                {#if report.dns_results}
                    <div class="row mb-4" id="dns">
                        <div class="col-12">
                            <DnsRecordsCard
                                alignmentIssues={report.header_analysis?.issues?.domain_alignment}
                                dnsResults={report.dns_results}
                                dnsGrade={report.summary?.dns_grade}
                                dnsScore={report.summary?.dns_score}
                                status={statuses.dns}
                                open={opens("dns")}
                            />
                        </div>
                    </div>
                {/if}

                <!-- Authentication Results -->
                {#if report.authentication}
                    <div class="row mb-4" id="authentication">
                        <div class="col-12">
                            <AuthenticationCard
                                authentication={report.authentication}
                                authenticationGrade={report.summary?.authentication_grade}
                                authenticationScore={report.summary?.authentication_score}
                                dnsResults={report.dns_results}
                                alignment={report.header_analysis?.domain_alignment}
                                inboundHop={report.header_analysis?.received_chain?.find(
                                    (hop) => hop.inbound,
                                )}
                                source={report.source}
                                authservId={report.authserv_id}
                                status={statuses.authentication}
                                open={opens("authentication")}
                            />
                        </div>
                    </div>
                {/if}

                <!-- Blacklist Checks -->
                {#if report.blacklists && Object.keys(report.blacklists).length > 0}
                    <div class="row mb-4" id="blacklist">
                        <div class="col-12">
                            <BlacklistCard
                                blacklists={report.blacklists}
                                whitelists={report.whitelists}
                                blacklistGrade={report.summary?.blacklist_grade}
                                blacklistScore={report.summary?.blacklist_score}
                                issues={report.blacklist_issues}
                                status={statuses.blacklist}
                                open={opens("blacklist")}
                            />
                        </div>
                    </div>
                {/if}

                <!-- Domain Reputation -->
                {#if report.domain_reputation}
                    <div class="row mb-4" id="domain-reputation">
                        <div class="col-12">
                            <DomainReputationCard
                                blacklist={report.domain_reputation}
                                domain={report.dns_results?.from_domain ?? ""}
                                class=""
                            />
                        </div>
                    </div>
                {/if}

                <!-- Header Analysis -->
                {#if report.header_analysis}
                    <div class="row mb-4" id="header">
                        <div class="col-12">
                            <HeaderAnalysisCard
                                authentication={report.authentication}
                                dmarcRecord={report.dns_results?.dmarc_record}
                                headerAnalysis={report.header_analysis}
                                headerGrade={report.summary?.header_grade}
                                headerScore={report.summary?.header_score}
                                status={statuses.headers}
                                open={opens("headers")}
                            />
                        </div>
                    </div>
                {/if}

                <!-- Spam filter analysis -->
                {#if report.spamassassin || report.rspamd || report.upstream_spam_verdicts?.length}
                    <div class="row mb-4" id="spam">
                        <div class="col-12">
                            <SpamFiltersCard
                                spamassassin={report.spamassassin}
                                rspamd={report.rspamd}
                                upstreamSpamVerdicts={report.upstream_spam_verdicts}
                                spamGrade={report.summary?.spam_grade}
                                spamScore={report.summary?.spam_score}
                                adviceAnchors={adviceAnchorsBySymbol(
                                    report.content_analysis,
                                    report.attachment_analysis,
                                    report.header_analysis,
                                    report.dns_results,
                                )}
                                spamassassinAdviceAnchors={reverseDnsAdviceAnchors(
                                    report.header_analysis,
                                    report.dns_results,
                                )}
                                status={statuses.spam}
                                open={opens("spam")}
                            />
                        </div>
                    </div>
                {/if}

                <!-- Content Analysis -->
                {#if report.content_analysis}
                    <div class="row mb-4" id="content">
                        <div class="col-12">
                            <ContentAnalysisCard
                                contentAnalysis={report.content_analysis}
                                contentGrade={report.summary?.content_grade}
                                contentScore={report.summary?.content_score}
                                status={statuses.content}
                                open={opens("content")}
                            />
                        </div>
                    </div>
                {/if}

                <!-- Attachment Analysis -->
                {#if report.attachment_analysis}
                    <div class="row mb-4" id="attachments">
                        <div class="col-12">
                            <AttachmentAnalysisCard
                                attachmentAnalysis={report.attachment_analysis}
                                testId={report.test_id}
                                onanalyzed={handleAttachedAnalyzed}
                                attachmentsGrade={report.summary?.attachments_grade}
                                attachmentsScore={report.summary?.attachments_score}
                                status={statuses.attachments}
                                open={opens("attachments") || attachesMessages}
                            />
                        </div>
                    </div>
                {/if}

                <!-- Action Buttons -->
                <div class="row">
                    <div class="col-12 text-center">
                        <a href={resolve("test/")} class="btn btn-primary btn-lg">
                            <i class="bi bi-arrow-repeat me-2"></i>
                            Test Another Email
                        </a>
                    </div>
                </div>
            </div>
        {/key}
    {/if}
</div>

<style>
    /* The icon font sits its glyphs on the text baseline, which leaves them off the middle of
       a button holding nothing else. */
    .corner-button {
        display: inline-flex;
        align-items: center;
        min-height: calc(1.5em + 2 * var(--bs-btn-padding-y) + 2 * var(--bs-btn-border-width));
    }

    .corner-button > i {
        line-height: 1;
    }

    .corner-button > i::before {
        display: block;
    }
</style>
