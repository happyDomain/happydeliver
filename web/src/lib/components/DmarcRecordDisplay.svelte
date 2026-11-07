<script lang="ts">
    import type { DmarcRecord, Issue } from "#lib/api/types.gen.js";
    import { docs } from "#lib/docs.js";
    import CheckCard from "./CheckCard.svelte";

    interface Props {
        dmarcRecord?: DmarcRecord;
        fromDomain?: string;
        /** What the analyser found to change about the record. */
        issues?: Issue[];
        /** Forces the card open or folded; by default it opens when something is wrong. */
        open?: boolean;
    }

    let { dmarcRecord, fromDomain, issues, open }: Props = $props();

    // Where the record was found; a report made before policy_source existed
    // only tells by comparing the domains, a single label meaning a PSD
    const isFallback = $derived(
        dmarcRecord?.policy_source
            ? dmarcRecord.policy_source !== "author"
            : !!dmarcRecord?.domain && !!fromDomain && dmarcRecord.domain !== fromDomain,
    );
    const isPsdFallback = $derived(
        dmarcRecord?.policy_source
            ? dmarcRecord.policy_source === "psd"
            : isFallback && !dmarcRecord?.domain?.includes("."),
    );

    // A name holding several records has them all discarded, not only the first,
    // which is the one the record field gives
    const records = $derived.by(() => {
        const discarded = dmarcRecord?.valid
            ? undefined
            : dmarcRecord?.tree_walk?.find(
                  (step) => step.outcome === "discarded" && step.domain === dmarcRecord.domain,
              );
        if (discarded?.records?.length) return discarded.records;
        return dmarcRecord?.record ? [dmarcRecord.record] : [];
    });

    const outcomeMeaning: Record<string, string> = {
        none: "no record",
        record: "a record",
        invalid: "an invalid record, discarded",
        discarded: "several records, all discarded",
        error: "no answer",
    };

    const verificationMeaning: Record<string, string> = {
        internal: "within the organizational domain",
        authorized: "authorized by its host",
        unauthorized: "not authorized by its host: receivers send it no report",
        undetermined: "not known to be authorized by its host",
    };

    const policyMeaning: Record<string, string> = {
        reject: "failing mail is rejected",
        quarantine: "failing mail goes to spam",
        none: "monitoring only, failing mail is delivered",
    };

    const alignmentMeaning: Record<string, string> = {
        relaxed: "subdomains of the From domain match",
        strict: "only the exact From domain matches",
    };
</script>

{#snippet policy(value: string | undefined)}
    <code>{value}</code>
    {#if value && policyMeaning[value]}
        <span class="text-body-secondary">, {policyMeaning[value]}</span>
    {/if}
{/snippet}

{#if dmarcRecord}
    <CheckCard
        id="dns-dmarc"
        title="Domain-based Message Authentication"
        tag="DMARC"
        status={dmarcRecord.valid ? "pass" : "fail"}
        summary={(records.length > 1 ? dmarcRecord.error : dmarcRecord.record) ??
            dmarcRecord.error ??
            "No DMARC record"}
        summaryFoldedOnly={!!dmarcRecord.record}
        docs={[docs.dmarc, docs.dmarcPolicy, docs.dmarcbis, docs.dmarcV1]}
        {issues}
        {open}
    >
        <div class="card-body">
            <dl class="check-facts">
                {#if records.length > 0}
                    <dt>{records.length > 1 ? "Records" : "Record"}</dt>
                    <dd>
                        {#each records as record, i (i)}
                            <div><code>{record}</code></div>
                        {/each}
                    </dd>
                {/if}
                {#if isFallback}
                    <dt>Found at</dt>
                    <dd>
                        <span class="font-monospace">{dmarcRecord.domain}</span>
                        <div class="small text-body-secondary">
                            {fromDomain} has no record of its own: this one is inherited from {isPsdFallback
                                ? "the Public Suffix Domain"
                                : "the organizational domain"} through the DNS Tree Walk.
                        </div>
                    </dd>
                {/if}
                {#if dmarcRecord.organizational_domain}
                    <dt>Organizational domain</dt>
                    <dd><span class="font-monospace">{dmarcRecord.organizational_domain}</span></dd>
                {/if}
                {#if dmarcRecord.applied_policy && (isFallback || dmarcRecord.applied_tag !== "p")}
                    <dt>Applies to {fromDomain ?? "the domain"}</dt>
                    <dd>
                        <code>{dmarcRecord.applied_tag}={dmarcRecord.applied_policy}</code>
                        <span class="text-body-secondary"
                            >, {policyMeaning[dmarcRecord.applied_policy] ?? ""}</span
                        >
                        {#if dmarcRecord.applied_policy_if_nonexistent}
                            <div class="small text-body-secondary">
                                or <code>np={dmarcRecord.applied_policy_if_nonexistent}</code> should
                                the domain not exist, which nothing here tells.
                            </div>
                        {/if}
                    </dd>
                {/if}
                {#if dmarcRecord.policy}
                    <dt>Policy</dt>
                    <dd>{@render policy(dmarcRecord.policy)}</dd>
                    <dt>Subdomains</dt>
                    <dd>
                        {#if dmarcRecord.subdomain_policy}
                            {@render policy(dmarcRecord.subdomain_policy)}
                        {:else}
                            <span class="text-body-secondary">same as the domain</span>
                        {/if}
                    </dd>
                {/if}
                {#if dmarcRecord.nonexistent_subdomain_policy}
                    <dt>Non-existent subdomains</dt>
                    <dd>
                        {@render policy(dmarcRecord.nonexistent_subdomain_policy)}
                        <span class="small text-body-secondary">(np=, RFC 9989)</span>
                    </dd>
                {/if}
                {#if dmarcRecord.test_mode}
                    <dt>Test mode</dt>
                    <dd>
                        <code>t=y</code>
                        <span class="text-body-secondary"
                            >, receivers apply the policy one level softer</span
                        >
                    </dd>
                {/if}
                {#if dmarcRecord.percentage !== undefined}
                    <dt>Applies to</dt>
                    <dd>
                        {dmarcRecord.percentage}% of failing mail
                        <span class="small text-body-secondary"
                            >(pct=, removed by RFC 9989, still applied by receivers following RFC
                            7489)</span
                        >
                    </dd>
                {/if}
                {#if dmarcRecord.psd === "y" || dmarcRecord.psd === "n"}
                    <dt>Public suffix</dt>
                    <dd>
                        <code>psd={dmarcRecord.psd}</code>
                        <span class="text-body-secondary">
                            {dmarcRecord.psd === "y"
                                ? ", applies to subdomains without a record of their own"
                                : ", this is an organizational domain boundary"}
                        </span>
                    </dd>
                {/if}
                {#if dmarcRecord.spf_alignment}
                    <dt>SPF alignment</dt>
                    <dd>
                        {dmarcRecord.spf_alignment}
                        <span class="text-body-secondary"
                            >, {alignmentMeaning[dmarcRecord.spf_alignment] ?? ""}</span
                        >
                    </dd>
                {/if}
                {#if dmarcRecord.dkim_alignment}
                    <dt>DKIM alignment</dt>
                    <dd>
                        {dmarcRecord.dkim_alignment}
                        <span class="text-body-secondary"
                            >, {alignmentMeaning[dmarcRecord.dkim_alignment] ?? ""}</span
                        >
                    </dd>
                {/if}
                {#if dmarcRecord.failure_options}
                    <dt>Failure reports</dt>
                    <dd><code>fo={dmarcRecord.failure_options.join(":")}</code></dd>
                {/if}
                {#if dmarcRecord.report_uris?.length}
                    <dt>Reports to</dt>
                    <dd>
                        <ul class="list-unstyled mb-0">
                            {#each dmarcRecord.report_uris as uri, i (i)}
                                <li>
                                    <code>{uri.tag}</code>
                                    <span class="font-monospace">{uri.uri}</span>
                                    <span
                                        class="small"
                                        class:text-danger={!uri.valid ||
                                            uri.verification === "unauthorized"}
                                        class:text-body-secondary={uri.valid &&
                                            uri.verification !== "unauthorized"}
                                    >
                                        {#if !uri.valid}
                                            , not a valid URI
                                        {:else if !uri.usable}
                                            , not one every receiver supports
                                        {:else if uri.verification}
                                            , {verificationMeaning[uri.verification] ??
                                                uri.verification}
                                        {/if}
                                    </span>
                                    {#if uri.override?.length}
                                        <div class="small text-body-secondary">
                                            redirected to <span class="font-monospace"
                                                >{uri.override.join(", ")}</span
                                            >
                                        </div>
                                    {/if}
                                </li>
                            {/each}
                        </ul>
                    </dd>
                {:else if dmarcRecord.record}
                    <dt>Reports</dt>
                    <dd>
                        {#if dmarcRecord.report_authorizations && dmarcRecord.report_authorizations.length > 0}
                            <ul class="list-unstyled mb-0">
                                {#each dmarcRecord.report_authorizations as dest, i (i)}
                                    <li>
                                        <span class="badge text-bg-light border me-1"
                                            >{dest.tag === "rua" ? "aggregate" : "failure"}</span
                                        >
                                        <code>{dest.uri}</code>
                                        {#if !dest.valid}
                                            <span class="small text-danger ms-1"
                                                >{dest.error ?? "invalid"}</span
                                            >
                                        {:else if dest.external && dest.authorized}
                                            <span class="small text-success ms-1"
                                                ><i class="bi bi-check-circle me-1"></i>external,
                                                authorized</span
                                            >
                                        {:else if dest.external && dest.authorized === undefined}
                                            <span class="small text-body-secondary ms-1"
                                                ><i class="bi bi-question-circle me-1"></i>external,
                                                authorization could not be looked up</span
                                            >
                                        {:else if dest.external}
                                            <span class="small text-warning ms-1"
                                                ><i class="bi bi-exclamation-triangle me-1"
                                                ></i>external, not authorized: no
                                                <code
                                                    >{dmarcRecord.domain}._report._dmarc.{dest.domain}</code
                                                > record</span
                                            >
                                        {/if}
                                    </li>
                                {/each}
                            </ul>
                        {:else}
                            <span class="text-body-secondary"
                                >none requested (no <code>rua=</code> nor <code>ruf=</code>)</span
                            >
                        {/if}
                    </dd>
                {/if}
                {#if dmarcRecord.unknown_tags?.length}
                    <dt>Ignored tags</dt>
                    <dd>
                        {#each dmarcRecord.unknown_tags as tag, i (i)}
                            {#if i > 0},&#32;{/if}<code>{tag.name}={tag.value}</code
                            >{#if tag.resembles}
                                <span class="small text-body-secondary">
                                    (not {tag.resembles}=)</span
                                >{/if}
                        {/each}
                    </dd>
                {/if}
                {#if dmarcRecord.tree_walk && dmarcRecord.tree_walk.length > 1}
                    <dt>Tree walk</dt>
                    <dd>
                        <ol class="small mb-0 ps-3">
                            {#each dmarcRecord.tree_walk as step, i (i)}
                                <li>
                                    <span class="font-monospace">_dmarc.{step.domain}</span>:
                                    {outcomeMeaning[step.outcome] ?? step.outcome}
                                </li>
                            {/each}
                        </ol>
                    </dd>
                {/if}
                {#if dmarcRecord.error}
                    <dt>Error</dt>
                    <dd class="text-danger">{dmarcRecord.error}</dd>
                {/if}
            </dl>
            <p class="check-about">
                DMARC tells receivers what to do with mail whose From domain is not vouched for by
                an aligned SPF or DKIM result, and where to send reports about it.
            </p>
        </div>
    </CheckCard>
{/if}
