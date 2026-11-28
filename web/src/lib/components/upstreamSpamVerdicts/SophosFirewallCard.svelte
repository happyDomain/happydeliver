<script module lang="ts">
    /** The filter this card shows, as the backend names it. */
    export const filter = "sophosfirewall";
</script>

<script lang="ts">
    import { type SophosFirewallDetails, sophosSites, sophosSteps } from "#lib/sophos.js";
    import CheckCard from "../CheckCard.svelte";
    import FactRow from "../FactRow.svelte";
    import SophosRules from "../SophosRules.svelte";
    import SpamEngine from "../SpamEngine.svelte";
    import VerdictFacts from "../VerdictFacts.svelte";
    import type { UpstreamSpamVerdictCardProps } from "./index.js";

    let { verdict }: UpstreamSpamVerdictCardProps = $props();

    const sophos = $derived((verdict.details ?? {}) as SophosFirewallDetails);

    const counted = $derived(verdict.deliverability_grade !== undefined);

    const direction = $derived(
        sophos.direction === "outbound"
            ? "leaving the sender's network"
            : sophos.direction === "inbound"
              ? "entering the recipient's network"
              : undefined,
    );
</script>

<SpamEngine
    id="sophosfirewall-details"
    name="Sophos Firewall"
    subject={direction}
    score={sophos.probability}
    digits={0}
    steps={sophosSteps}
    base="Not spam"
    verdict={verdict.verdict}
    isSpam={verdict.is_spam}
    deliverabilityScore={verdict.deliverability_score}
    deliverabilityGrade={verdict.deliverability_grade}
    site={sophosSites.firewall}
    about="Sophos's engine reckons, in percent, how likely the message is to be spam from the rules it triggers; the firewall quarantines it from 50%. It scanned the message before this instance saw it: a verdict against the message lowers the spam grade, a favourable one leaves the grade to the other filters."
>
    <SophosRules hits={sophos.hits} {counted} isSpam={verdict.is_spam} />
    <CheckCard
        title="Scan"
        status="info"
        summary={direction ? `Scanned ${direction}` : "Scanned by Sophos Firewall"}
        tag={sophos.engine ? `SASI ${sophos.engine}` : undefined}
    >
        <div class="card-body">
            <VerdictFacts title="Reported by Sophos Firewall">
                {#if direction}
                    <FactRow label="Scanned while" value={direction} />
                {/if}
                <FactRow label="Spam probability" value="{sophos.probability}%" />
                {#if sophos.engine}
                    <FactRow label="Engine" value={sophos.engine} mono />
                {/if}
                {#if sophos.data}
                    <FactRow label="Rules data" value={sophos.data} mono />
                {/if}
                {#if sophos.mail_type}
                    <FactRow label="Mail type" value={sophos.mail_type} mono />
                {/if}
                {#if sophos.rcode}
                    <FactRow label="Return code" value={sophos.rcode} mono />
                {/if}
            </VerdictFacts>
            {#if sophos.mail_type?.toLowerCase() === "bulk"}
                <p class="check-about">
                    Sophos recognised mass mailing, as newsletters. It does not hold it as spam, but
                    each firewall chooses what to do with it, from tagging the subject "[BULK]" to
                    quarantining it: this does not lower the grade here.
                </p>
            {/if}
            {#if sophos.direction === "outbound"}
                <p class="check-about">
                    The sender's own firewall scanned this message on its way out: it is the
                    sender's network, not the recipient's, that judged it.
                </p>
            {/if}
        </div>
    </CheckCard>
</SpamEngine>
