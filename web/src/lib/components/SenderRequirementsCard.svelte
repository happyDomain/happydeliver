<script lang="ts">
    import { resolve } from "$app/paths";
    import type { Snippet } from "svelte";

    import type { DnsResults } from "#lib/api/types.gen.js";
    import {
        requirementSources,
        senderRequirements,
        type Requirement,
        type RequirementScope,
    } from "#lib/requirements.js";
    import DocLinks from "./DocLinks.svelte";

    interface Props {
        dnsResults: DnsResults;
        children?: Snippet;
    }

    let { dnsResults, children }: Props = $props();

    const requirements = $derived(senderRequirements(dnsResults));
    const ofScope = (scope: RequirementScope) => requirements.filter((r) => r.scope === scope);

    const checked = $derived(ofScope("domain").filter((r) => r.state !== "unknown"));
    // The badge says what calls for attention, in the tone of the worst of it.
    const badge = $derived.by(() => {
        const failed = checked.filter((r) => r.state === "fail").length;
        if (failed > 0) return { tone: "danger", label: `${failed} not met` };
        const warned = checked.filter((r) => r.state === "warn").length;
        if (warned > 0) return { tone: "warning", label: `${warned} to improve` };
        return { tone: "success", label: "All met on this domain" };
    });

    const icons: Record<Requirement["state"], string> = {
        pass: "bi-check-circle-fill text-success",
        warn: "bi-exclamation-triangle-fill text-warning",
        fail: "bi-x-circle-fill text-danger",
        unknown: "bi-circle text-secondary",
    };

    const groups: { scope: RequirementScope; title: string; icon: string }[] = [
        { scope: "domain", title: "Checked on this domain", icon: "bi-globe" },
        { scope: "provider", title: "Measured by the providers", icon: "bi-graph-up" },
    ];
</script>

<div class="card border-0 mb-4">
    <div class="card-body p-4">
        <div class="d-flex flex-wrap align-items-center gap-2 mb-2">
            <h5 class="card-title mb-0 flex-grow-1">
                <i class="bi bi-patch-check me-2"></i>
                Sender Requirements
            </h5>
            {#if checked.length > 0}
                <span
                    class="badge rounded-pill border text-{badge.tone}-emphasis bg-{badge.tone}-subtle border-{badge.tone}-subtle"
                    >{badge.label}</span
                >
            {/if}
        </div>
        <p class="text-muted small mb-3">
            What Gmail, Yahoo and Microsoft require of senders; <em>bulk</em>: above 5,000 messages
            a day.
        </p>

        {#if dnsResults.from_domain_info?.disposable}
            <div class="alert alert-warning py-2 px-3 mb-3 small">
                <i class="bi bi-exclamation-triangle-fill me-2"></i>
                <strong>Disposable email provider detected.</strong>
                This domain is a known temporary/disposable email service: providers distrust its mail
                whatever its records say.
            </div>
        {/if}

        {#each groups as group (group.scope)}
            {@const items = ofScope(group.scope)}
            <h6 class="text-body-secondary small text-uppercase fw-semibold mt-3 mb-1">
                <i class="bi {group.icon} me-1" aria-hidden="true"></i>
                {group.title}
            </h6>
            <ul class="list-unstyled mb-0">
                {#each items as req (req.id)}
                    <li class="requirement d-flex gap-2 py-2">
                        <i
                            class="bi {icons[req.state]} flex-shrink-0"
                            aria-label={req.state === "unknown" ? "Not checked here" : req.state}
                        ></i>
                        <div class="flex-grow-1 min-w-0">
                            <div class="d-flex flex-wrap align-items-baseline column-gap-2">
                                {#if req.href}
                                    <!-- eslint-disable svelte/no-navigation-without-resolve -- in-page anchor -->
                                    <a href={req.href} class="requirement-link">{req.title}</a>
                                    <!-- eslint-enable svelte/no-navigation-without-resolve -->
                                {:else}
                                    <span>{req.title}</span>
                                {/if}
                                {#if req.bulkOnly}
                                    <span class="badge text-body-secondary bg-body-secondary"
                                        >bulk</span
                                    >
                                {/if}
                                <span class="ms-auto small text-body-secondary"
                                    >{req.providers.join(" · ")}</span
                                >
                            </div>
                            {#if req.detail}
                                <div
                                    class={[
                                        "small text-break",
                                        req.state === "fail"
                                            ? "text-danger"
                                            : req.state === "warn"
                                              ? "text-warning-emphasis"
                                              : "text-body-secondary",
                                        req.scope === "domain" &&
                                            req.state === "pass" &&
                                            req.id !== "replies" &&
                                            "font-monospace",
                                    ]}
                                >
                                    {req.detail}
                                </div>
                            {/if}
                            {#if req.links}
                                <!-- eslint-disable svelte/no-navigation-without-resolve -- external tools -->
                                <div class="d-flex flex-wrap column-gap-3 small mt-1">
                                    {#each req.links as link (link.url)}
                                        <a href={link.url} target="_blank" rel="noopener noreferrer"
                                            >{link.label}<i
                                                class="bi bi-box-arrow-up-right ms-1"
                                                aria-hidden="true"
                                            ></i></a
                                        >
                                    {/each}
                                </div>
                                <!-- eslint-enable svelte/no-navigation-without-resolve -->
                            {/if}
                        </div>
                    </li>
                {/each}
            </ul>
            {#if group.scope === "domain"}
                <h6 class="text-body-secondary small text-uppercase fw-semibold mt-3 mb-1">
                    <i class="bi bi-envelope me-1" aria-hidden="true"></i>
                    Checked on a message you send
                </h6>
                <p class="small text-muted mb-2">
                    DKIM signature, alignment with the From domain, reverse DNS of the sending IP,
                    TLS, message format and one-click unsubscribe only show in a message.
                </p>
                <a href={resolve("/")} class="btn btn-primary btn-sm mb-1">
                    <i class="bi bi-envelope-plus me-1"></i>
                    Send a Test Email
                </a>
            {/if}
        {/each}

        <DocLinks docs={requirementSources} label="Guidelines:" class="mt-3" />
        {#if children}
            <div class="mt-3">
                {@render children()}
            </div>
        {/if}
    </div>
</div>

<style>
    .requirement + .requirement {
        border-top: 1px solid var(--bs-border-color-translucent);
    }

    .requirement > .bi {
        line-height: 1.5;
    }

    .min-w-0 {
        min-width: 0;
    }

    .requirement-link {
        text-decoration: none;
        color: inherit;
    }

    .requirement-link:hover {
        text-decoration: underline;
    }
</style>
