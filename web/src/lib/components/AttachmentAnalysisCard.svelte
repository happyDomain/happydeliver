<script lang="ts">
    import { resolve } from "$app/paths";
    import type { AttachmentAnalysis, Issue, ScanResult } from "#lib/api/types.gen.js";
    import {
        attachmentAnchor,
        categoryLabel,
        groupIssuesByCategory,
        issueLabel,
        issueObserver,
    } from "#lib/issues.js";
    import { issueDocLinks } from "#lib/docs.js";
    import type { SectionStatus } from "#lib/sections.js";
    import GradeDisplay from "./GradeDisplay.svelte";
    import IssueAlert from "./IssueAlert.svelte";
    import ReportSection from "./ReportSection.svelte";

    interface Props {
        attachmentAnalysis: AttachmentAnalysis;
        attachmentsGrade?: string;
        attachmentsScore?: number;
        status?: SectionStatus;
        open?: boolean;
    }

    let {
        attachmentAnalysis,
        attachmentsGrade,
        attachmentsScore,
        status,
        open = true,
    }: Props = $props();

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

<ReportSection
    id={attachmentAnchor()}
    title="Attachment Analysis"
    icon="paperclip"
    grade={attachmentsGrade || undefined}
    score={attachmentsGrade ? attachmentsScore : undefined}
    status={status ??
        (attachmentAnalysis.has_attachments
            ? undefined
            : { label: "No attachments", tone: "muted", needsAttention: false })}
    {open}
>
    {#if attachmentAnalysis.issues && attachmentAnalysis.issues.length > 0}
        <!-- What the spam filter said of the files without naming one of them. -->
        <div class="card-body border-bottom">
            <p class="text-muted small mb-0">
                The spam filter reported the following about the files this message carries, without
                saying which one.
            </p>
            {@render issueList(attachmentAnalysis.issues)}
        </div>
    {/if}
    {#if !attachmentAnalysis.has_attachments && !attachmentAnalysis.issues?.length}
        <div class="card-body">
            <p class="text-muted mb-0">
                <i class="bi bi-check-circle text-success me-2"></i>
                This email contains no attachments.
            </p>
        </div>
    {:else if attachmentAnalysis.has_attachments}
        <div class="list-group list-group-flush">
            {#each attachmentAnalysis.attachments || [] as attachment, index (attachment.sha256 + index)}
                <div class="list-group-item" id={attachmentAnchor(index)}>
                    <div class="d-flex justify-content-between align-items-start flex-wrap">
                        <h5 class="mb-1">
                            <i class="bi bi-file-earmark me-1"></i>
                            {attachment.filename || "(unnamed attachment)"}
                            {#if attachment.inline}
                                <span class="badge bg-light border ms-1">inline</span>
                            {/if}
                        </h5>
                        <span class="text-muted small">{formatSize(attachment.size)}</span>
                    </div>

                    {#if attachment.attached_report}
                        <!-- An attached message was analyzed on its own, as if it had been
                             uploaded: its report is one link away. -->
                        <div class="d-flex align-items-center flex-wrap gap-2 mt-2">
                            <a
                                href={resolve("/test/[test]", {
                                    test: attachment.attached_report.id,
                                })}
                                class="btn btn-sm btn-outline-primary"
                            >
                                <i class="bi bi-envelope-paper me-1"></i>
                                View this message's report
                            </a>
                            {#if attachment.attached_report.grade || attachment.attached_report.score !== undefined}
                                <span class="small text-muted">Scored</span>
                                <GradeDisplay
                                    grade={attachment.attached_report.grade}
                                    score={attachment.attached_report.score}
                                    size="inline"
                                />
                                {#if attachment.attached_report.grade && attachment.attached_report.score !== undefined}
                                    <span class="small text-muted">
                                        ({attachment.attached_report.score}%)
                                    </span>
                                {/if}
                            {/if}
                        </div>
                    {/if}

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
                            <div class="small">
                                <strong>SHA-256:</strong>
                                {#if scanLink(attachment.scans)}
                                    <!-- eslint-disable svelte/no-navigation-without-resolve -- external URL, not a SvelteKit route -->
                                    <a
                                        href={scanLink(attachment.scans)}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        class="font-monospace text-break ms-1"
                                    >
                                        {attachment.sha256}
                                    </a>
                                    <!-- eslint-enable svelte/no-navigation-without-resolve -->
                                {:else}
                                    <span class="font-monospace text-break ms-1">
                                        {attachment.sha256}
                                    </span>
                                {/if}
                            </div>
                        </div>
                    </div>

                    <div class="mt-2">
                        <!-- Every scanner the report carries is shown, whatever it answered:
                             what a reader must be able to tell apart is a file nobody looked
                             at and one nothing was found in. A scanner the instance does not
                             run is simply not in the report. -->
                        {#each attachment.scans || [] as scan (scan.scanner)}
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

                    {#if attachment.issues && attachment.issues.length > 0}
                        {@render issueList(attachment.issues)}
                    {/if}
                </div>
            {/each}
        </div>
    {/if}
</ReportSection>

{#snippet issueList(issues: Issue[])}
    <div class="mt-3">
        {#each groupIssuesByCategory(issues) as group (group.category ?? "")}
            <!-- A report from before the analysis recorded a reading has
                     no heading to show: its findings are listed as they
                     always were. -->
            {#if group.category}
                <h6 class="text-muted text-uppercase small mt-3 mb-2">
                    {categoryLabel(group.category)}
                    <span class="badge bg-secondary ms-1">
                        {group.issues.length}
                    </span>
                </h6>
            {/if}
            {#each group.issues as placed (placed.index)}
                <IssueAlert
                    title={issueLabel(placed.issue.type)}
                    severity={placed.issue.severity}
                    message={placed.issue.message}
                    location={placed.issue.location}
                    advice={placed.issue.advice}
                    observer={issueObserver(placed.issue)}
                    corroboratedBy={placed.issue.corroborated_by}
                    docs={issueDocLinks(placed.issue.type)}
                    penalty={placed.issue.penalty}
                />
            {/each}
        {/each}
    </div>
{/snippet}
