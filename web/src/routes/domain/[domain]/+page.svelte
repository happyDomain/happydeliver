<script lang="ts">
    import { page } from "$app/state";
    import { resolve } from "$app/paths";
    import { onMount, tick } from "svelte";
    import TileLoader from "#lib/components/TileLoader.svelte";

    import { testDomain, testMailServers } from "#lib/api/index.js";
    import type { DomainTestResponse, MailServersResult } from "#lib/api/types.gen.js";
    import {
        DnsRecordsCard,
        DomainReputationCard,
        ErrorDisplay,
        MailServersCard,
        ScoreCard,
        SenderRequirementsCard,
        TinySurvey,
    } from "#lib/components/index.js";
    import type { ScoreTile } from "#lib/components/ScoreCard.svelte";
    import { apiMessage } from "#lib/errors.js";
    import { revealHash, revealOnNavigation } from "#lib/reveal.js";
    import { lowestGrade } from "#lib/score.js";
    import { domainSectionStatuses } from "#lib/sections.js";
    import { appConfig } from "#lib/stores/config.js";

    let domain = $derived(page.params.domain);
    let loading = $state(true);
    let error = $state<string | null>(null);
    let errorStatus = $state(500);
    let result = $state<DomainTestResponse | null>(null);
    let menuOpen = $state(false);

    let blacklist = $derived(result?.domain_reputation ?? null);

    // The probes of the mail servers take longer than the rest: they are asked
    // for at the same time, and shown when they come.
    const mxProbes = $derived(!!$appConfig.mx_probes_enabled);
    let mailServers = $state<MailServersResult | null>(null);
    let mailServersLoading = $state(false);
    let mailServersError = $state<string | null>(null);

    // How each section reads once folded, as on a report: a section with something to fix
    // opens, one that only passed stays a single line.
    const statuses = $derived(
        result ? domainSectionStatuses(result, mailServers, mailServersLoading) : {},
    );

    // Why the Mail Servers tile has no grade, when it has none: the reason
    // the probes give, rather than a guess at it.
    const mailServersTooltip = $derived.by(() => {
        if (mailServersLoading) return "Probing the mail servers…";
        if (mailServersError) return mailServersError;
        switch (mailServers?.status) {
            case "inconclusive":
                return mailServers.error
                    ? `Inconclusive: ${mailServers.error}`
                    : "Inconclusive: this instance cannot reach port 25";
            case "no_mx":
                return "No server to deliver to: the domain has neither MX nor address";
            case "null_mx":
                return "The domain declares it accepts no mail (null MX)";
        }
        return "Not graded";
    });

    const tiles: ScoreTile[] = $derived.by(() => {
        if (!result) return [];
        const tiles: ScoreTile[] = [
            {
                href: "#dns-details",
                label: "DNS",
                status: statuses.dns,
                grade: result.grade,
                score: result.score,
            },
        ];
        if (mxProbes) {
            tiles.push({
                href: "#mail-servers-details",
                label: "Mail Servers",
                status: statuses.mailServers,
                grade: mailServers?.grade,
                score: mailServers?.score,
                pending: mailServersLoading,
                unavailable: !mailServersLoading && mailServers?.score === undefined,
                tooltipTitle: mailServersTooltip,
            });
        }
        if (blacklist) {
            tiles.push({
                href: "#reputation-details",
                label: "Reputation",
                status: statuses.reputation,
                grade: blacklist.grade,
                score: blacklist.score,
                unavailable: !blacklist.grade,
                tooltipTitle: "No source answered: the reputation could not be graded",
            });
        }
        return tiles;
    });

    // The domain is only as deliverable as its weakest part: the overall grade is the lowest
    // of those graded, sections left without a grade aside.
    const graded = $derived(tiles.filter((t) => !t.unavailable && !t.pending && t.grade));
    const overallGrade = $derived(lowestGrade(graded.map((t) => t.grade)));
    const overallScore = $derived(
        graded.length > 0 ? Math.min(...graded.map((t) => t.score ?? 100)) : undefined,
    );

    async function probeMailServers(name: string) {
        mailServers = null;
        mailServersError = null;
        mailServersLoading = true;
        try {
            const response = await testMailServers({ body: { domain: name } });
            if (name !== domain) return;
            if (response.response?.ok && response.data) {
                mailServers = response.data;
            } else {
                mailServersError =
                    apiMessage(response.error) ?? "The mail servers could not be probed";
            }
        } catch (err) {
            if (name !== domain) return;
            mailServersError =
                err instanceof Error ? err.message : "The mail servers could not be probed";
        } finally {
            if (name === domain) mailServersLoading = false;
        }
    }

    async function analyzeDomain() {
        menuOpen = false;
        loading = true;
        error = null;
        result = null;

        if (!domain) {
            errorStatus = 400;
            error = "Domain parameter is missing";
            loading = false;
            return;
        }

        if (mxProbes) probeMailServers(domain);

        try {
            const response = await testDomain({ body: { domain } });

            if (response.response?.ok && response.data) {
                result = response.data;
            } else {
                errorStatus = response.response?.status ?? 500;
                error = apiMessage(response.error) ?? "Failed to analyze domain";
            }
        } catch (err) {
            errorStatus = 500;
            error = err instanceof Error ? err.message : "Failed to analyze domain";
        } finally {
            loading = false;
        }
    }

    function handleExportJSON() {
        const data = { ...result, mail_servers: mailServers ?? undefined };
        const dataBlob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(dataBlob);
        const link = document.createElement("a");
        link.href = url;
        link.download = `domain-${domain}.json`;
        link.click();
        URL.revokeObjectURL(url);
        menuOpen = false;
    }

    onMount(() => {
        analyzeDomain();
        // Links into folded sections unfold them, as on a report.
        return revealOnNavigation();
    });

    // A link someone shared points into the results, which are only in the DOM once loaded.
    let revealedFor: string | null = null;
    $effect(() => {
        if (!result || loading || revealedFor === result.domain || !window.location.hash) return;
        revealedFor = result.domain;
        tick().then(() => revealHash(window.location.hash)?.scrollIntoView());
    });
</script>

<svelte:head>
    <title>{domain} - Domain Test - HappyDeliver</title>
</svelte:head>

<div class="container py-5">
    {#if loading}
        <div class="text-center py-5">
            <TileLoader />
            <p class="mt-3 mb-1">Analyzing <span class="font-monospace">{domain}</span>…</p>
            <p class="text-muted small">
                Checking DNS records, receiving policies and domain reputation
            </p>
        </div>
    {:else if error}
        <ErrorDisplay status={errorStatus} message={error} showActions={false}>
            {#snippet actions()}
                <button type="button" class="btn btn-primary" onclick={analyzeDomain}>
                    <i class="bi bi-arrow-clockwise me-1"></i>
                    Try Again
                </button>
            {/snippet}
        </ErrorDisplay>
    {:else if result}
        <div class="fade-in">
            <!-- Score Header -->
            <div class="row mb-4" id="score">
                <div class="col-12">
                    <div class="position-relative">
                        <div class="position-absolute py-2 px-3" style="z-index: 2; right: 0">
                            <div class="dropdown">
                                <button
                                    class="btn btn-outline-secondary"
                                    type="button"
                                    onclick={() => (menuOpen = !menuOpen)}
                                    aria-label="Menu"
                                >
                                    <i class="bi bi-three-dots-vertical"></i>
                                </button>
                                {#if menuOpen}
                                    <div
                                        class="dropdown-menu dropdown-menu-end show"
                                        data-bs-popper="static"
                                    >
                                        <button class="dropdown-item" onclick={handleExportJSON}>
                                            <i class="bi bi-download me-2"></i>
                                            Export JSON Report
                                        </button>
                                        <button class="dropdown-item" onclick={analyzeDomain}>
                                            <i class="bi bi-arrow-clockwise me-2"></i>
                                            Run the Test Again
                                        </button>
                                    </div>
                                {/if}
                            </div>
                        </div>
                    </div>
                    <ScoreCard
                        grade={overallGrade}
                        score={overallScore}
                        pending={mailServersLoading}
                        pendingTitle="Probing the mail servers…"
                        subtitle="Overall Domain Score"
                        subject={result.domain}
                        {tiles}
                    />
                </div>
            </div>

            <!-- Sender Requirements, in place of a report's summary -->
            <div class="row mb-4">
                <div class="col-12">
                    <SenderRequirementsCard dnsResults={result.dns_results}>
                        <div class="d-flex justify-content-end me-lg-5">
                            <TinySurvey
                                class="bg-primary-subtle rounded-4 p-3 text-center"
                                source={"domain-" + result.domain}
                            />
                        </div>
                    </SenderRequirementsCard>
                </div>
            </div>

            <!-- DNS Records -->
            <div class="row mb-4" id="dns">
                <div class="col-12">
                    <DnsRecordsCard
                        dnsResults={result.dns_results}
                        dnsScore={result.score}
                        dnsGrade={result.grade}
                        domainOnly={true}
                        mailPolicies={result.mail_policies}
                        status={statuses.dns}
                        open={statuses.dns?.needsAttention ?? true}
                    />
                </div>
            </div>

            <!-- Mail Servers: what a sending server sees -->
            {#if mxProbes}
                <div class="row mb-4" id="mail-servers">
                    <div class="col-12">
                        <MailServersCard
                            result={mailServers}
                            loading={mailServersLoading}
                            error={mailServersError}
                            class=""
                        />
                    </div>
                </div>
            {/if}

            <!-- Domain Reputation -->
            {#if blacklist}
                <div class="row mb-4" id="domain-reputation">
                    <div class="col-12">
                        <DomainReputationCard {blacklist} domain={result.domain} class="" />
                    </div>
                </div>
            {/if}

            <!-- Action Buttons -->
            <div class="row">
                <div class="col-12 text-center">
                    <a href={resolve("domain/")} class="btn btn-primary btn-lg">
                        <i class="bi bi-arrow-repeat me-2"></i>
                        Test Another Domain
                    </a>
                </div>
            </div>
        </div>
    {/if}
</div>
