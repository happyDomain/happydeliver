<script lang="ts">
    import type { Issue } from "#lib/api/types.gen.js";
    import { docs } from "#lib/docs.js";
    import CheckCard from "./CheckCard.svelte";

    interface Props {
        heloHostname?: string;
        ptrRecords?: string[];
        heloPtrMatch?: boolean;
        heloResolved?: boolean;
        heloForwardRecords?: string[];
        senderIp?: string;
        issues?: Issue[];
    }

    let {
        heloHostname,
        ptrRecords,
        heloPtrMatch,
        heloResolved,
        heloForwardRecords,
        senderIp,
        issues,
    }: Props = $props();

    const normalize = (host: string) => host.replace(/\.$/, "").trim().toLowerCase();

    // Local comparison, identical to the per-record marks below, so the summary can never
    // contradict them.
    const localMatch = $derived(
        !!heloHostname &&
            !!ptrRecords &&
            ptrRecords.some((ptr) => normalize(heloHostname) === normalize(ptr)),
    );

    // Prefer the backend verdict when it is present; otherwise fall back to the
    // local comparison (e.g. for results produced before helo_ptr_match existed).
    const isMatch = $derived(heloPtrMatch ?? localMatch);
    const hasPtr = $derived(!!ptrRecords && ptrRecords.length > 0);

    const unresolvable = $derived(heloResolved === false);

    // An address literal ([192.0.2.1]) names an address, not a host: the backend compares it
    // with the sending IP, and says so with an issue when they differ.
    const literal = $derived(!!heloHostname && /^\[.+\]$/.test(heloHostname));
    const literalMismatch = $derived(
        !!issues?.some((i) => i.type === "helo_literal_mismatch" || i.type === "helo_ptr_mismatch"),
    );
</script>

{#if heloHostname}
    <!-- Without a PTR record there is nothing to compare: the reverse DNS check says why. -->
    <CheckCard
        id="dns-helo-ptr"
        title="HELO / PTR Consistency"
        tag="HELO"
        status={literal
            ? literalMismatch
                ? "warn"
                : "pass"
            : unresolvable
              ? "fail"
              : !hasPtr
                ? "neutral"
                : isMatch
                  ? "pass"
                  : "warn"}
        summary={literal
            ? literalMismatch
                ? `${heloHostname} is not the sending IP`
                : `${heloHostname}, the sending IP`
            : unresolvable
              ? `${heloHostname} does not resolve`
              : !hasPtr
                ? `${heloHostname}, no PTR to compare with`
                : isMatch
                  ? heloHostname
                  : `${heloHostname} differs from the reverse DNS`}
        docs={[docs.ehlo, docs.ehloResolvable]}
        {issues}
    >
        <div class="card-body">
            <dl class="check-facts">
                <dt>Announced HELO</dt>
                <dd><span class="font-monospace">{heloHostname}</span></dd>
                {#if unresolvable}
                    <dt>Resolves to</dt>
                    <dd><span class="small text-danger">no A or AAAA record</span></dd>
                {:else if heloForwardRecords && heloForwardRecords.length > 0}
                    <dt>Resolves to</dt>
                    <dd>
                        {#each heloForwardRecords as addr, i (i)}
                            <div>
                                <span class="font-monospace">{addr}</span>
                                {#if addr === senderIp}
                                    <span class="small text-success ms-1">sending IP</span>
                                {/if}
                            </div>
                        {/each}
                    </dd>
                {/if}
                {#if literal}
                    <dt>Sending IP</dt>
                    <dd>
                        <span class="font-monospace">{senderIp}</span>
                        {#if literalMismatch}
                            <span class="small text-body-secondary ms-1">different</span>
                        {:else}
                            <span class="small text-success ms-1">same</span>
                        {/if}
                    </dd>
                {:else if hasPtr}
                    <dt>PTR</dt>
                    <dd>
                        {#each ptrRecords! as ptr, i (i)}
                            <div>
                                <span class="font-monospace">{ptr.replace(/\.$/, "")}</span>
                                {#if normalize(heloHostname) === normalize(ptr)}
                                    <span class="small text-success ms-1">same</span>
                                {:else}
                                    <span class="small text-body-secondary ms-1">different</span>
                                {/if}
                            </div>
                        {/each}
                    </dd>
                {/if}
            </dl>
            <p class="check-about">
                The HELO (or EHLO) hostname is the name the sending server announces when it
                connects. RFC 5321 requires it to be a name that resolves, and many receivers check
                that it matches the reverse DNS of the sending IP and resolves back to it; a
                mismatch is a common spam signal.
            </p>
        </div>
    </CheckCard>
{/if}
