<script module lang="ts">
    /** The filter this card shows, as the backend names it. */
    export const filter = "sophosemail";
</script>

<script lang="ts">
    import {
        type SophosEmailDetails,
        sophosEmailClassDecides,
        sophosEmailSpamClass,
        sophosSites,
        sophosSteps,
    } from "#lib/sophos.js";
    import CheckCard from "../CheckCard.svelte";
    import FactRow from "../FactRow.svelte";
    import SophosRules from "../SophosRules.svelte";
    import SpamEngine from "../SpamEngine.svelte";
    import VerdictFacts from "../VerdictFacts.svelte";
    import type { UpstreamSpamVerdictCardProps } from "./index.js";

    let { verdict }: UpstreamSpamVerdictCardProps = $props();

    const sophos = $derived((verdict.details ?? {}) as SophosEmailDetails);

    const counted = $derived(verdict.deliverability_grade !== undefined);
</script>

<SpamEngine
    id="sophosemail-details"
    name="Sophos Email"
    subject={sophos.region}
    score={sophos.probability}
    digits={0}
    steps={sophos.probability !== undefined && !sophosEmailClassDecides(sophos.spam)
        ? sophosSteps
        : []}
    base="Not spam"
    verdict={verdict.verdict}
    isSpam={verdict.is_spam}
    deliverabilityScore={verdict.deliverability_score}
    deliverabilityGrade={verdict.deliverability_grade}
    site={sophosSites.email}
    about="Sophos Email reckons, in percent, how likely the message is to be spam from the rules it triggers, and puts it in a class, under thresholds each customer sets: the class is the verdict. It filtered the message before this instance saw it: a verdict against the message lowers the spam grade, a favourable one leaves the grade to the other filters. Impersonation, checked against the receiving organisation's own VIPs, is shown without counting."
>
    <SophosRules hits={sophos.hits} {counted} isSpam={verdict.is_spam} />
    <CheckCard
        title="Sophos's verdict"
        status={verdict.is_spam ? "fail" : "pass"}
        summary={sophos.spam ? `Classed ${sophos.spam}` : verdict.verdict}
        tag={sophos.engine ? `SASI ${sophos.engine}` : undefined}
        open={counted}
    >
        <div class="card-body">
            <VerdictFacts title="Reported by Sophos Email">
                {#if sophos.spam}
                    <FactRow
                        label="Class"
                        value={sophos.spam}
                        mono
                        ok={!sophosEmailSpamClass(sophos.spam)}
                        okLabel={sophosEmailSpamClass(sophos.spam) ? "spam" : "not spam"}
                    />
                {/if}
                {#if sophos.probability !== undefined}
                    <FactRow label="Spam probability" value="{sophos.probability.toFixed(1)}%" />
                {/if}
                {#if sophos.impersonation !== undefined}
                    <FactRow
                        label="Impersonation"
                        value={sophos.impersonation ? "found" : "none found"}
                        ok={!sophos.impersonation}
                        okLabel={sophos.impersonation ? "impersonation" : "none"}
                    />
                {/if}
                {#if sophos.region}
                    <FactRow label="Region" value={sophos.region} mono />
                {/if}
                {#if sophos.engine}
                    <FactRow label="Engine" value={sophos.engine} mono />
                {/if}
                {#if sophos.data}
                    <FactRow label="Rules data" value={sophos.data} mono />
                {/if}
                {#if sophos.sender_history}
                    <FactRow label="Sender history" value={sophos.sender_history} mono />
                {/if}
            </VerdictFacts>
        </div>
    </CheckCard>
</SpamEngine>
