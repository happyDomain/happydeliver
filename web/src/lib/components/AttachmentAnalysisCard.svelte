<script lang="ts">
    import type { AttachedReport, AttachmentAnalysis } from "#lib/api/types.gen.js";
    import { attachmentAnchor } from "#lib/issues.js";
    import type { SectionStatus } from "#lib/sections.js";
    import AttachmentIssues from "./AttachmentIssues.svelte";
    import AttachmentItem from "./AttachmentItem.svelte";
    import ReportSection from "./ReportSection.svelte";

    interface Props {
        attachmentAnalysis: AttachmentAnalysis;
        /** Test ID of the report the attachments belong to. */
        testId: string;
        /** Called when an attached message got a report on request. */
        onanalyzed: (sha256: string, report: AttachedReport) => void;
        attachmentsGrade?: string;
        attachmentsScore?: number;
        status?: SectionStatus;
        open?: boolean;
    }

    let {
        attachmentAnalysis,
        testId,
        onanalyzed,
        attachmentsGrade,
        attachmentsScore,
        status,
        open = true,
    }: Props = $props();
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
            <AttachmentIssues issues={attachmentAnalysis.issues} />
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
                <AttachmentItem
                    {attachment}
                    {testId}
                    id={attachmentAnchor(index)}
                    onanalyzed={(report) => onanalyzed(attachment.sha256, report)}
                />
            {/each}
        </div>
    {/if}
</ReportSection>
