<script lang="ts">
    import type { MessageSignature, MessageSignatureAnalysis } from "#lib/api/types.gen.js";
    import { docs } from "#lib/docs.js";
    import { formatNames, messageSignatureStatus, structureNames } from "#lib/signature.js";
    import CheckCard from "./CheckCard.svelte";
    import CheckList from "./CheckList.svelte";
    import FactRow from "./FactRow.svelte";
    import ReportSection from "./ReportSection.svelte";

    interface Props {
        analysis: MessageSignatureAnalysis;
    }

    let { analysis }: Props = $props();

    const status = $derived(messageSignatureStatus(analysis));

    function title(s: MessageSignature): string {
        const name = `${formatNames[s.format]} signature`;
        return s.structure === "attached_file" ? `${name} of ${s.file ?? "a file"}` : name;
    }
</script>

<!-- Without a grade: signing is a service to the readers who check signatures, and nothing the
     receiving servers look at. -->
<ReportSection
    id="signature-details"
    title="Message signature"
    icon="pen"
    {status}
    open={status.needsAttention || analysis.content_unreadable}
>
    <div class="card-body">
        <CheckList title="Content of the message">
            {#if analysis.encryption}
                <CheckCard
                    title="{formatNames[analysis.encryption]} encryption"
                    status="info"
                    summary="Only the recipients can read the content"
                    issues={analysis.issues}
                    docs={[analysis.encryption === "pgp" ? docs.pgpMime : docs.smime]}
                    open={analysis.content_unreadable}
                />
            {/if}
            {#each analysis.signatures as signature, i (i)}
                <CheckCard
                    title={title(signature)}
                    status="neutral"
                    summary="Found, not verified"
                    issues={signature.issues}
                    docs={[signature.format === "pgp" ? docs.pgpMime : docs.smime]}
                >
                    <dl class="check-facts mt-1">
                        <FactRow label="Placement" value={structureNames[signature.structure]} />
                    </dl>
                </CheckCard>
            {/each}
        </CheckList>
    </div>
</ReportSection>
