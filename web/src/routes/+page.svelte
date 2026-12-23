<script lang="ts">
    import { goto } from "$app/navigation";
    import { resolve } from "$app/paths";

    import { createTest as apiCreateTest, listTests, uploadEml } from "#lib/api/index.js";
    import type { TestSummary } from "#lib/api/types.gen.js";
    import { FeatureCard, HowItWorksStep, HistoryTable, PageMeta } from "#lib/components/index.js";
    import { apiMessage } from "#lib/errors.js";
    import { appConfig } from "#lib/stores/config.js";

    let loading = $state(false);
    let error = $state<string | null>(null);
    let recentTests = $state<TestSummary[]>([]);

    let fileInput = $state<HTMLInputElement | null>(null);
    let dragging = $state(false);

    async function loadRecentTests() {
        if (!$appConfig.test_list_enabled) return;
        try {
            const response = await listTests({ query: { offset: 0, limit: 5 } });
            if (response.data) {
                recentTests = response.data.tests;
            }
        } catch {
            // Silently ignore: this is a non-critical section
        }
    }

    $effect(() => {
        loadRecentTests();
    });

    async function createTest() {
        loading = true;
        error = null;

        try {
            const response = await apiCreateTest();
            if (response.data) {
                goto(resolve("/test/[test]", { test: response.data.id }));
                return;
            }
            error = apiMessage(response.error) ?? "Failed to create test";
            loading = false;
        } catch (err) {
            error = err instanceof Error ? err.message : "Failed to create test";
            loading = false;
        }
    }

    async function analyzeFile(file: File) {
        loading = true;
        error = null;

        try {
            const response = await uploadEml({ body: { file } });
            if (response.data) {
                goto(resolve("/test/[test]", { test: response.data.id }));
                return;
            }
            error = apiMessage(response.error) ?? "Failed to analyze this file";
        } catch (err) {
            error = err instanceof Error ? err.message : "Failed to analyze this file";
        }

        loading = false;
    }

    function onFileSelected(event: Event) {
        const input = event.currentTarget as HTMLInputElement;
        const file = input.files?.[0];

        // Reset the input so selecting the same file twice fires a new analysis
        input.value = "";

        if (file) analyzeFile(file);
    }

    function onDrop(event: DragEvent) {
        dragging = false;

        if (!$appConfig.eml_upload_enabled || loading) return;

        const file = event.dataTransfer?.files?.[0];
        if (file) analyzeFile(file);
    }

    function getMaxMessageSizeText(): string {
        const bytes = $appConfig.max_message_size;
        if (!bytes) return "";

        return `${Math.round(bytes / (1024 * 1024))} MB`;
    }

    function getRetentionText(): string {
        // The prerendered page is the same for every instance: it cannot tell.
        if ($appConfig.report_retention === undefined) return "";

        return ` Reports retained for ${getRetentionTimeText()}.`;
    }

    function getRetentionTimeText(): string {
        if (!$appConfig.report_retention) return "ever";

        const seconds = $appConfig.report_retention / 1000000000;
        const days = Math.floor(seconds / 86400);
        const weeks = Math.floor(days / 7);
        const months = Math.floor(days / 30);

        if (months >= 1) {
            return months === 1 ? "1 month" : `${months} months`;
        } else if (weeks >= 1) {
            return weeks === 1 ? "1 week" : `${weeks} weeks`;
        } else if (days >= 1) {
            return days === 1 ? "1 day" : `${days} days`;
        } else {
            const hours = Math.floor(seconds / 3600);
            return hours === 1 ? "1 hour" : `${hours} hours`;
        }
    }

    /* Laid out so that no two neighbouring cards share a colour, on the
       4-column grid as well as the 2-column one: info and primary are the
       same purple in this theme, so the blue comes from the "sky" tone.
       The Mail Servers and EML cards come last, so that hiding them keeps
       the rule. */
    const features = $derived([
        {
            icon: "bi-shield-check",
            title: "Authentication",
            description:
                "SPF, DKIM and DMARC checked on a real message, with detailed results and recommendations.",
            variant: "sky" as const,
            onclick: createTest,
            linkLabel: "Send a test email",
        },
        {
            icon: "bi-globe",
            title: "Domain DNS Check",
            description:
                "MX, SPF, DMARC, BIMI, MTA-STS and TLS-RPT records of any domain, verified without sending a single email.",
            variant: "primary" as const,
            href: resolve("domain/"),
            linkLabel: "Check a domain",
        },
        {
            icon: "bi-building-check",
            title: "BIMI Support",
            description:
                "Brand Indicators for Message Identification: record, logo and Verified Mark Certificate.",
            variant: "success" as const,
            href: resolve("bimi/"),
            linkLabel: "Check a BIMI record",
        },
        {
            icon: "bi-shield-exclamation",
            title: "IP Blacklists",
            description:
                "Check whether an IP is listed in major DNS-based blacklists (RBLs) and whitelists.",
            variant: "danger" as const,
            href: resolve("blacklist/"),
            linkLabel: "Check an IP",
        },
        {
            icon: "bi-patch-check",
            title: "Domain Reputation",
            description:
                "Domain blocklists and phishing feeds, registration age, and disposable domain detection.",
            variant: "secondary" as const,
            href: resolve("domain/"),
            linkLabel: "Check a domain",
        },
        {
            icon: "bi-bug",
            title: "Spam Score",
            description:
                "SpamAssassin analysis of your message with detailed test results and scoring.",
            variant: "warning" as const,
            onclick: createTest,
            linkLabel: "Send a test email",
        },
        {
            icon: "bi-link-45deg",
            title: "ARC & Alignment",
            description:
                "Authenticated Received Chain for forwarded mail, and From, Return-Path and DKIM domains alignment.",
            variant: "sky" as const,
        },
        {
            icon: "bi-file-text",
            title: "Headers & Content",
            description:
                "Required headers, HTML structure, links, images and text alternative reviewed.",
            variant: "primary" as const,
        },
        {
            icon: "bi-pen",
            title: "PGP & S/MIME",
            description:
                "Signed messages verified as your recipients would: intact content, certificate chain, and public key found through WKD or DNS.",
            variant: "success" as const,
            onclick: createTest,
            linkLabel: "Send a test email",
        },
        {
            icon: "bi-hdd-network",
            title: "Sending Server",
            description:
                "Reverse DNS of the sending IP, forward confirmation and HELO consistency.",
            variant: "warning" as const,
        },
        {
            icon: "bi-bar-chart",
            title: "Detailed Scoring",
            description:
                "A to F deliverability grade with breakdown by category and recommendations.",
            variant: "sky" as const,
        },
        {
            icon: "bi-lock",
            title: "Privacy First",
            description: `Self-hosted solution, your data never leaves your infrastructure.${getRetentionText()}`,
            variant: "success" as const,
        },
        ...($appConfig.mx_probes_enabled
            ? [
                  {
                      icon: "bi-hdd-rack",
                      title: "Mail Servers",
                      description:
                          "What a sending server sees delivering to your domain: MX reachability, STARTTLS and certificates, DANE, bounces and postmaster.",
                      variant: "danger" as const,
                      href: resolve("domain/"),
                      linkLabel: "Probe your MX",
                  },
              ]
            : []),
        ...($appConfig.eml_upload_enabled
            ? [
                  {
                      icon: "bi-file-earmark-arrow-up",
                      title: "EML Upload",
                      description:
                          "Analyze a message you already received elsewhere: authentication results are read from the server that handled it.",
                      variant: "secondary" as const,
                      onclick: () => fileInput?.click(),
                      linkLabel: "Analyze an .eml file",
                  },
              ]
            : []),
    ]);

    const steps = $derived([
        {
            step: 1,
            title: "Create Test",
            description: "Click the button to generate a unique test email address.",
        },
        {
            step: 2,
            title: "Send Email",
            description: $appConfig.eml_upload_enabled
                ? "Send a test email from your mail server to the provided address, or upload an .eml file you already received."
                : "Send a test email from your mail server to the provided address.",
        },
        {
            step: 3,
            title: "View Results",
            description: "Get instant detailed analysis with actionable recommendations.",
        },
    ]);
</script>

<PageMeta
    title="HappyDeliver - Test Your Email Deliverability"
    description="Get detailed insights into your email configuration, authentication, spam score, and more. Open-source, self-hosted, and privacy-focused."
/>

<!-- Hero Section -->
<section
    class="hero py-5"
    class:dragging
    id="hero"
    ondragover={(e) => {
        if (!$appConfig.eml_upload_enabled) return;
        e.preventDefault();
        dragging = true;
    }}
    ondragleave={() => (dragging = false)}
    ondrop={(e) => {
        e.preventDefault();
        onDrop(e);
    }}
>
    <div class="container py-5">
        <div class="row align-items-center">
            <div class="col-lg-8 mx-auto text-center fade-in">
                <h1 class="display-3 fw-bold mb-4">Test Your Email Deliverability</h1>
                <p class="lead mb-4 opacity-90" style="text-wrap: balance;">
                    Get detailed insights into your email configuration, authentication, spam score,
                    and more. Open-source, self-hosted, and privacy-focused.
                </p>
                <button
                    class="btn btn-success btn-lg px-5 py-3 cta-button"
                    onclick={createTest}
                    disabled={loading}
                >
                    {#if loading}
                        <span class="spinner-border spinner-border-sm me-2" role="status"></span>
                        Working...
                    {:else}
                        <i class="bi bi-envelope-plus me-2"></i>
                        Start Free Test
                    {/if}
                </button>

                {#if $appConfig.eml_upload_enabled}
                    <div class="mt-4">
                        <p class="mb-2 opacity-90" style="text-wrap: balance;">
                            Already received the message elsewhere?
                        </p>
                        <input
                            type="file"
                            accept=".eml,message/rfc822,text/plain"
                            class="d-none"
                            bind:this={fileInput}
                            onchange={onFileSelected}
                        />
                        <button
                            class="btn btn-secondary btn-lg px-4"
                            onclick={() => fileInput?.click()}
                            disabled={loading}
                        >
                            <i class="bi bi-file-earmark-arrow-up me-2"></i>
                            Analyze an .eml file
                        </button>

                        <p class="small mt-2 mb-0 opacity-90" style="text-wrap: balance;">
                            Drop the raw file here{#if getMaxMessageSizeText()}
                                ({getMaxMessageSizeText()} max)
                            {/if}. Authentication results are then read from the server that
                            actually received it.
                        </p>
                    </div>
                {/if}

                {#if error}
                    <div class="alert alert-danger mt-4 d-inline-block" role="alert">
                        <i class="bi bi-exclamation-triangle me-2"></i>
                        {error}
                    </div>
                {/if}
            </div>
        </div>
    </div>
</section>

<!-- Recently Tested -->
{#if $appConfig.test_list_enabled && recentTests.length > 0}
    <section class="py-5 border-bottom border-3" id="recent">
        <div class="container py-4">
            <div class="row text-center mb-5">
                <div class="col-lg-8 mx-auto">
                    <h2 class="display-5 fw-bold mb-3">Recently Tested</h2>
                    <p class="text-muted">Latest deliverability reports from this instance</p>
                </div>
            </div>

            <div class="row">
                <div class="col-lg-10 mx-auto">
                    <HistoryTable tests={recentTests} />
                    <div class="text-center mt-4">
                        <a href={resolve("history/")} class="btn btn-outline-primary">
                            <i class="bi bi-clock-history me-2"></i>
                            View All Tests
                        </a>
                    </div>
                </div>
            </div>
        </div>
    </section>
{/if}

<!-- Features Section -->
<section class="py-5" id="features">
    <div class="container py-4">
        <div class="row text-center mb-5">
            <div class="col-lg-8 mx-auto">
                <h2 class="display-5 fw-bold mb-3">Comprehensive Email Analysis</h2>
                <p class="text-muted">
                    Your favorite deliverability tester, open-source and self-hostable for complete
                    privacy and control.
                </p>
            </div>
        </div>

        <div class="row g-4 justify-content-center">
            {#each features as feature (feature.title)}
                <div class="col-md-6 col-lg-3">
                    <FeatureCard {...feature} disabled={loading} />
                </div>
            {/each}
        </div>
    </div>
</section>

<!-- How It Works -->
<section class="bg-light py-5" id="steps">
    <div class="container py-4">
        <div class="row text-center mb-5">
            <div class="col-lg-8 mx-auto">
                <h2 class="display-5 fw-bold mb-3">How It Works</h2>
                <p class="text-muted">
                    Simple three-step process to test your email deliverability
                </p>
            </div>
        </div>

        <div class="row g-4">
            {#each steps as stepData (stepData.title)}
                <div class="col-md-4">
                    <HowItWorksStep {...stepData} />
                </div>
            {/each}
        </div>

        <div class="text-center mt-5">
            <button
                class="btn btn-primary btn-lg px-5 py-3"
                onclick={createTest}
                disabled={loading}
            >
                {#if loading}
                    <span class="spinner-border spinner-border-sm me-2" role="status"></span>
                    Creating Test...
                {:else}
                    <i class="bi bi-rocket-takeoff me-2"></i>
                    Get Started Now
                {/if}
            </button>
        </div>
    </div>
</section>

<style>
    /* The hero shows a report in the background, under a light veil tinted
       with the brand purple; the green call to action is the spark on it. */
    .hero {
        position: relative;
        isolation: isolate;
        color: var(--hd-fg-1);
        background-color: var(--hd-bg-default);
    }

    /* The screenshot is slightly blurred so its own text does not compete
       with the headline. */
    .hero::before,
    .hero::after {
        content: "";
        position: absolute;
        inset: 0;
        z-index: -1;
    }

    .hero::before {
        background: url("/img/report.webp") center 25% / cover no-repeat;
        filter: blur(4px);
    }

    .hero::after {
        background: linear-gradient(
            135deg,
            var(--hd-hero-veil-1) 0%,
            var(--hd-hero-veil-2) 55%,
            var(--hd-hero-veil-3) 100%
        );
    }

    :global([data-bs-theme="dark"]) .hero::before {
        filter: blur(4px) invert(1) hue-rotate(180deg);
    }

    :global([data-bs-theme="dark"]) .hero::after {
        background: linear-gradient(
            135deg,
            var(--hd-hero-veil-1) 0%,
            var(--hd-hero-veil-2) 55%,
            var(--hd-hero-veil-3) 100%
        );
    }

    .hero h1 {
        color: inherit;
    }

    .hero h1,
    .hero p {
        text-shadow: 0 0 12px var(--hd-bg-default);
    }

    .hero.dragging {
        outline: 3px dashed var(--hd-accent);
        outline-offset: -1rem;
    }

    .hero .btn-secondary {
        --bs-btn-bg: var(--hd-bg-canvas);
        --bs-btn-hover-bg: var(--hd-bg-hover);
    }

    /* Dark mode section background */
    :global([data-bs-theme="dark"]) #steps {
        background-color: var(--bs-secondary-bg) !important;
    }

    .cta-button {
        position: relative;
        animation: pulse 2s infinite;
        transition: transform 0.2s ease;
    }

    .cta-button:hover:not(:disabled) {
        animation: none;
        transform: scale(1.05);
    }

    .cta-button:disabled {
        animation: none;
    }

    @keyframes pulse {
        0%,
        100% {
            transform: scale(1);
        }
        50% {
            transform: scale(1.08);
        }
    }
</style>
