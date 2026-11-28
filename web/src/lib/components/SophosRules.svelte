<script lang="ts">
    import { formatRuleScore } from "#lib/spam.js";
    import { type SophosHit, sophosRules } from "#lib/sophos.js";
    import CheckCard from "./CheckCard.svelte";
    import SpamRuleList from "./SpamRuleList.svelte";

    interface Props {
        hits?: SophosHit[];
        /** Whether the verdict counts against the message. */
        counted: boolean;
        isSpam: boolean;
    }

    let { hits, counted, isSpam }: Props = $props();

    const rules = $derived(sophosRules(hits));

    const raising = $derived(
        rules.weighted.filter(([, r]) => r.score > 0).sort(([, a], [, b]) => b.score - a.score),
    );

    // The rules follow the verdict's status: a few hundredths don't call for action when the
    // verdict costs nothing.
    const status = $derived(isSpam ? "fail" : counted ? "warn" : "pass");

    const summary = $derived(
        raising.length
            ? `Against the message: ${raising
                  .slice(0, 3)
                  .map(([name, r]) => `${name} ${formatRuleScore(r.score, 2)}`)
                  .join(", ")}${raising.length > 3 ? ` and ${raising.length - 3} more` : ""}`
            : "Nothing weighed against the message",
    );

    const total = $derived(rules.weighted.length + rules.unweighted.length + rules.internal);
</script>

{#if total > 0}
    <CheckCard
        title="Rules"
        {status}
        {summary}
        tag="{total} rule{total > 1 ? 's' : ''}"
        open={status !== "pass"}
    >
        <div class="card-body">
            {#if rules.weighted.length > 0}
                <SpamRuleList rules={rules.weighted} digits={2} />
            {/if}
            {#if rules.unweighted.length > 0}
                <p class="check-about mt-2 mb-1">
                    Matched without weight, describing the message rather than judging it:
                </p>
                <div>
                    {#each rules.unweighted as name, i (i)}
                        <span class="badge text-bg-light font-monospace me-1 mb-1">{name}</span>
                    {/each}
                </div>
            {/if}
            {#if rules.internal > 0}
                <p class="check-about mt-2 mb-0">
                    And {rules.internal} of the engine's own sub-rules, named after two underscores, which
                    weigh nothing.
                </p>
            {/if}
        </div>
    </CheckCard>
{/if}
