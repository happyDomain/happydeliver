<script lang="ts">
    import { resolve } from "$app/paths";
    import { analyzeAttachedMessage } from "#lib/api/index.js";
    import type { AttachedReport, AttachmentCheck, ScanResult } from "#lib/api/types.gen.js";
    import { apiMessage } from "#lib/errors.js";
    import { compareBySeverity } from "#lib/issues.js";
    import { getScoreColorClass } from "#lib/score.js";
    import { sectionStatus } from "#lib/sections.js";
    import AttachmentIssues from "./AttachmentIssues.svelte";
    import { severityStatus, statusIcons } from "./CheckCard.svelte";
    import GradeDisplay from "./GradeDisplay.svelte";

    interface Props {
        attachment: AttachmentCheck;
        /** Anchor of the attachment. */
        id: string;
        /** Test ID of the report the attachment belongs to. */
        testId: string;
        /** Called with the report an attached message got on request. */
        onanalyzed: (report: AttachedReport) => void;
    }

    let { attachment, id, testId, onanalyzed }: Props = $props();

    // What was found in the file. Finding nothing is not a pass: no check here can tell that a
    // file is harmless, so it gets neither a tick nor a word that says so.
    const gravest = $derived([...(attachment.issues ?? [])].sort(compareBySeverity)[0]);
    const icon = $derived(statusIcons[gravest ? severityStatus[gravest.severity] : "neutral"]);
    const found = $derived(
        gravest ? sectionStatus(attachment.issues ?? []).label : "Nothing reported",
    );

    const report = $derived(attachment.attached_report);
    const name = $derived(attachment.filename || "(unnamed attachment)");

    let analyzing = $state(false);
    let error = $state<string | null>(null);

    // Asked from here, or still to be done by the server on its own.
    const busy = $derived(analyzing || attachment.attached_report_missing === "pending");

    const reasons: Record<NonNullable<AttachmentCheck["attached_report_missing"]>, string> = {
        pending: "This message is being analyzed: its report will show up here.",
        limit: "Not analyzed automatically: too many messages are attached to this one.",
        error: "This message could not be analyzed.",
        not_requested: "This message has not been analyzed on its own.",
    };

    async function analyze() {
        if (analyzing) return;
        analyzing = true;
        error = null;

        const failure = "Failed to analyze this message";
        try {
            const response = await analyzeAttachedMessage({
                path: { id: testId, sha256: attachment.sha256 },
            });
            if (response.data) {
                onanalyzed(response.data);
            } else {
                error = apiMessage(response.error) ?? failure;
            }
        } catch (err) {
            error = err instanceof Error ? err.message : failure;
        } finally {
            analyzing = false;
        }
    }

    function formatSize(size: number): string {
        if (size < 1024) return `${size} B`;
        if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
        return `${(size / (1024 * 1024)).toFixed(1)} MB`;
    }

    function scannerBadgeClass(status: string): string {
        switch (status) {
            case "clean":
                return "bg-success";
            case "malicious":
                return "bg-danger";
            case "suspicious":
                return "bg-warning";
            case "pending":
                return "bg-info";
            default:
                // unknown, skipped, error
                return "bg-secondary";
        }
    }

    /**
     * Name of a scanner as a sentence calls it. A scanner nobody wrote a label for is shown
     * under the name it answers with: the report is meant to carry engines this build has
     * never heard of.
     */
    const scannerLabels: Record<string, string> = {
        clamav: "ClamAV",
        virustotal: "VirusTotal",
    };

    function scannerLabel(scanner: string): string {
        return scannerLabels[scanner] ?? scanner;
    }

    /**
     * What a scanner says beyond its status: the name it gave what it recognised, or how many
     * of the engines it speaks for flagged the file.
     */
    function scanEvidence(scan: ScanResult): string {
        if (scan.verdict) return ` — ${scan.verdict}`;
        if (scan.engines_flagged !== undefined && scan.engines_total !== undefined) {
            return ` (${scan.engines_flagged}/${scan.engines_total})`;
        }
        return "";
    }

    /**
     * Where an attachment's own report is published, when one of the scanners publishes one.
     */
    function scanLink(scans?: ScanResult[]): string | undefined {
        return scans?.find((scan) => scan.link)?.link;
    }
</script>

<div class="list-group-item d-flex gap-3" {id}>
    <i class="bi {icon} fs-5 lh-sm flex-shrink-0" aria-hidden="true"></i>
    <div class="flex-grow-1" style="min-width: 0">
        <!-- What identifies the file is only of use once something is wrong with it: what was
             found, the scanners included, stays out of the fold. -->
        <details open={!!gravest}>
            <summary class="d-flex align-items-center gap-3 user-select-none">
                <span
                    class="flex-grow-1 d-flex flex-wrap align-items-center column-gap-3"
                    style="min-width: 0"
                >
                    <h5 class="mb-0 text-break">{name}</h5>
                    {#if attachment.inline}
                        <span class="badge bg-light border">inline</span>
                    {/if}
                    <span class="small text-muted">{formatSize(attachment.size)} · {found}</span>
                    {#if report}
                        <a
                            class="message-action ms-auto"
                            href={resolve("/test/[test]", { test: report.id })}
                        >
                            <small>View report</small>
                            <span class="visually-hidden">of {name}</span>
                            {#if report.score === undefined}
                                <GradeDisplay grade="N/A" size="small" />
                            {:else}
                                {#if report.grade}
                                    <span class="badge bg-{getScoreColorClass(report.score)}">
                                        {report.score}%
                                    </span>
                                {/if}
                                <GradeDisplay
                                    grade={report.grade}
                                    score={report.score}
                                    size="small"
                                />
                            {/if}
                        </a>
                    {:else if attachment.attached_report_missing}
                        <button
                            type="button"
                            class="message-action ms-auto"
                            onclick={analyze}
                            disabled={busy}
                            aria-busy={busy}
                        >
                            {#if busy}
                                <span class="spinner-border spinner-border-sm" aria-hidden="true"
                                ></span>
                                <small>Analyzing…</small>
                            {:else}
                                <i class="bi bi-search" aria-hidden="true"></i>
                                <small>Analyze this message</small>
                            {/if}
                        </button>
                    {/if}
                </span>
                <i class="bi bi-chevron-down disclosure" aria-hidden="true"></i>
            </summary>

            <div class="row mt-2">
                <div class="col-md-6">
                    {#if attachment.declared_content_type}
                        <div class="small">
                            <strong>Declared type:</strong>
                            <span class="ms-1">{attachment.declared_content_type}</span>
                        </div>
                    {/if}
                    {#if attachment.detected_content_type}
                        <div class="small">
                            <strong>Detected type:</strong>
                            <span class="ms-1">{attachment.detected_content_type}</span>
                        </div>
                    {/if}
                </div>
                <div class="col-md-6">
                    <!-- On one line whatever the width: cut, it is still copied whole. -->
                    <div class="small d-flex gap-2">
                        <strong class="text-nowrap">SHA-256:</strong>
                        {#if scanLink(attachment.scans)}
                            <!-- eslint-disable svelte/no-navigation-without-resolve -- external URL, not a SvelteKit route -->
                            <a
                                href={scanLink(attachment.scans)}
                                target="_blank"
                                rel="noopener noreferrer"
                                class="font-monospace text-truncate"
                                title={attachment.sha256}>{attachment.sha256}</a
                            >
                            <!-- eslint-enable svelte/no-navigation-without-resolve -->
                        {:else}
                            <span class="font-monospace text-truncate" title={attachment.sha256}
                                >{attachment.sha256}</span
                            >
                        {/if}
                    </div>
                </div>
            </div>
        </details>

        {#if attachment.scans?.length}
            <div class="mt-2">
                <!-- Every scanner the report carries is shown, whatever it answered: what a reader
                 must be able to tell apart is a file nobody looked at and one nothing was
                 found in. A scanner the instance does not run is simply not in the report. -->
                {#each attachment.scans as scan (scan.scanner)}
                    <span class="me-2">
                        <strong class="small">{scannerLabel(scan.scanner)}:</strong>
                        <span
                            class="badge {scannerBadgeClass(scan.status)}"
                            title={scan.detail ?? ""}
                        >
                            {scan.status}{scanEvidence(scan)}
                        </span>
                    </span>
                {/each}
            </div>
        {/if}

        {#if attachment.issues && attachment.issues.length > 0}
            <AttachmentIssues issues={attachment.issues} filename={attachment.filename} />
        {/if}

        {#if error && !report}
            <p class="small text-danger mt-1 mb-0" role="alert">{error}</p>
        {:else if report && report.score === undefined}
            <p class="small text-muted mt-1 mb-0">
                Not graded: this file does not carry the authentication results a grade needs.
            </p>
        {:else if !report && !analyzing && attachment.attached_report_missing}
            <p class="small text-muted mt-1 mb-0">
                {reasons[attachment.attached_report_missing]}
            </p>
        {/if}
    </div>
</div>

<style>
    summary {
        list-style: none;
        cursor: pointer;
    }

    summary::-webkit-details-marker {
        display: none;
    }

    .disclosure {
        color: var(--hd-fg-3);
        transition: transform 0.2s ease;
    }

    details[open] > summary .disclosure {
        transform: rotate(180deg);
    }

    .message-action {
        display: inline-flex;
        align-items: center;
        gap: 0.5rem;
        padding: 0;
        border: 0;
        background: none;
        color: var(--bs-link-color);
        font-weight: 600;
        text-decoration: none;
    }

    .message-action:not(:disabled):hover small {
        text-decoration: underline;
    }

    /* The grade must not make the row of a message taller than that of a file. */
    .message-action :global(.fs-4) {
        line-height: 1;
    }
</style>
