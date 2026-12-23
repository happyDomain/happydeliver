<script lang="ts">
    import type { MessageSignature, MessageSignatureAnalysis } from "#lib/api/types.gen.js";
    import { docs } from "#lib/docs.js";
    import {
        formatNames,
        keySourceNames,
        lookupNames,
        lookupStatusNames,
        messageSignatureStatus,
        publicationVerdict,
        signatureVerdict,
        structureNames,
    } from "#lib/signature.js";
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

    const date = (value: string) => new Date(value).toLocaleString();
    const day = (value: string) => new Date(value).toLocaleDateString();

    /** In groups of four, as the tools to compare it with show it. */
    const groups = (fingerprint: string) => fingerprint.replace(/(.{4})(?=.)/g, "$1 ");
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
                {@const signer = signature.signer}
                <CheckCard
                    title={title(signature)}
                    {...signatureVerdict(signature)}
                    issues={signature.issues}
                    docs={[signature.format === "pgp" ? docs.pgpMime : docs.smime]}
                    open={signature.status === "invalid"}
                >
                    {#if signature.status === "invalid"}
                        <p class="mb-2">
                            See <a href="#content-details">what to look for</a> in the content analysis,
                            whose grade this lowers.
                        </p>
                    {/if}
                    <dl class="check-facts mt-1">
                        {#if signer}
                            <FactRow
                                label="Signer"
                                value={[signer.name, signer.addresses.join(", ")]
                                    .filter(Boolean)
                                    .join(" · ") || undefined}
                            />
                        {/if}
                        {#if signature.signed_at}
                            <FactRow label="Signed on" value={date(signature.signed_at)} />
                        {/if}
                        {#if signer?.issuer}
                            <FactRow
                                label="Issued by"
                                value={signer.issuer}
                                ok={signer.trusted}
                                okLabel={signer.trusted ? "recognized" : "not recognized"}
                            />
                        {/if}
                        {#if signer?.not_before && signer.not_after}
                            <FactRow
                                label="Validity"
                                value="{day(signer.not_before)} to {day(signer.not_after)}"
                            />
                        {/if}
                        {#if signer}
                            <FactRow
                                label="Key found in"
                                value={keySourceNames[signer.key_source]}
                            />
                            <FactRow label="Fingerprint" value={groups(signer.fingerprint)} mono />
                        {:else if signature.key_id}
                            <FactRow label="Key" value={groups(signature.key_id)} mono />
                        {/if}
                        {#if signer || signature.hash}
                            <FactRow
                                label="Algorithm"
                                value={[signer?.algorithm, signature.hash]
                                    .filter(Boolean)
                                    .join(", ")}
                            />
                        {/if}
                        <FactRow label="Placement" value={structureNames[signature.structure]} />
                    </dl>
                </CheckCard>
            {/each}
            {#if analysis.key_publication}
                {@const publication = analysis.key_publication}
                <CheckCard
                    title="Publication of the key"
                    {...publicationVerdict(publication)}
                    issues={publication.issues}
                    docs={[docs.wkd, docs.openpgpkey]}
                >
                    <dl class="check-facts mt-1">
                        <FactRow label="Address" value={publication.address} />
                        {#each publication.lookups as lookup (lookup.source)}
                            <FactRow label={lookupNames[lookup.source]}>
                                {lookupStatusNames[lookup.status]}
                                <span class="d-block small font-monospace text-break"
                                    >{lookup.location}</span
                                >
                            </FactRow>
                        {/each}
                    </dl>
                </CheckCard>
            {/if}
        </CheckList>
    </div>
</ReportSection>
