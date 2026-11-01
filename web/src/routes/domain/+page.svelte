<script lang="ts">
    import { goto } from "$app/navigation";
    import { resolve } from "$app/paths";
    import { appConfig } from "#lib/stores/config.js";

    import { PageMeta } from "#lib/components/index.js";

    let domain = $state("");
    let error = $state<string | null>(null);

    function handleSubmit() {
        error = null;

        if (!domain.trim()) {
            error = "Please enter a domain name";
            return;
        }

        // Basic domain validation
        const domainPattern =
            /^[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]?(\.[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]?)*$/;
        if (!domainPattern.test(domain.trim())) {
            error = "Please enter a valid domain name (e.g., example.com)";
            return;
        }

        // Navigate to the domain test page
        goto(resolve("/domain/[domain]", { domain: domain.trim() }));
    }

    function handleKeyPress(event: KeyboardEvent) {
        if (event.key === "Enter") {
            handleSubmit();
        }
    }
</script>

<PageMeta
    title="Domain Test - HappyDeliver"
    description="Check your domain's email DNS records (MX, SPF, DMARC, BIMI) without sending an email."
/>

<div class="container py-5">
    <div class="row">
        <div class="col-lg-8 mx-auto">
            <!-- Header -->
            <div class="text-center mb-5">
                <h1 class="display-4 fw-bold mb-3">
                    <i class="bi bi-globe me-2"></i>
                    Test Domain Configuration
                </h1>
                <p class="lead text-muted">
                    Check your domain's email DNS records (MX, SPF, DMARC, BIMI) without sending an
                    email.
                </p>
            </div>

            <!-- Input Form -->
            <div class="card card-lift border-0 mb-5">
                <div class="card-body p-5">
                    <h2 class="h5 mb-4">Enter Domain Name</h2>
                    <div class="input-group input-group-lg mb-3">
                        <span class="input-group-text bg-light border-end-0">
                            <i class="bi bi-at"></i>
                        </span>
                        <input
                            type="text"
                            class="form-control border-start-0 border-end-0 shadow-none"
                            placeholder="example.com"
                            bind:value={domain}
                            onkeypress={handleKeyPress}
                            autofocus
                        />
                        <button
                            class="btn btn-primary px-5"
                            onclick={handleSubmit}
                            disabled={!domain.trim()}
                        >
                            <i class="bi bi-search me-2"></i>
                            Analyze
                        </button>
                    </div>

                    {#if error}
                        <div class="alert alert-danger" role="alert">
                            <i class="bi bi-exclamation-triangle me-2"></i>
                            {error}
                        </div>
                    {/if}

                    <small class="text-muted">
                        <i class="bi bi-info-circle me-1"></i>
                        Enter a domain name like "example.com" or "mail.example.org"
                    </small>
                </div>
            </div>

            <!-- Info Section -->
            <div class="row g-4 mb-4">
                <div class="col-md-6">
                    <div class="card card-lift h-100 border-0 bg-light">
                        <div class="card-body">
                            <h3 class="h6 mb-3">
                                <i class="bi bi-check-circle-fill text-success me-2"></i>
                                What's Checked
                            </h3>
                            <ul class="list-unstyled mb-0 small">
                                <li class="mb-2">
                                    <i class="bi bi-arrow-right me-2"></i>MX Records
                                </li>
                                <li class="mb-2">
                                    <i class="bi bi-arrow-right me-2"></i>SPF Records
                                </li>
                                <li class="mb-2">
                                    <i class="bi bi-arrow-right me-2"></i>DMARC Policy
                                </li>
                                <li class="mb-2">
                                    <i class="bi bi-arrow-right me-2"></i>BIMI Support
                                </li>
                                <li class="mb-2">
                                    <i class="bi bi-arrow-right me-2"></i>MTA-STS, TLS-RPT and
                                    DNSSEC
                                </li>
                                {#if $appConfig.mx_probes_enabled}
                                    <li class="mb-2">
                                        <i class="bi bi-arrow-right me-2"></i>Mail Servers: port 25,
                                        STARTTLS, certificates, DANE, bounces
                                    </li>
                                {/if}
                                <li class="mb-2">
                                    <i class="bi bi-arrow-right me-2"></i>Domain Reputation
                                </li>
                                <li class="mb-0">
                                    <i class="bi bi-arrow-right me-2"></i>Disposable Domain Check
                                </li>
                            </ul>
                        </div>
                    </div>
                </div>

                <div class="col-md-6">
                    <div class="card card-lift h-100 border-0 bg-light">
                        <div class="card-body">
                            <h3 class="h6 mb-3">
                                <i class="bi bi-info-circle-fill text-primary me-2"></i>
                                Need More?
                            </h3>
                            <p class="small mb-2">
                                For complete email deliverability analysis including:
                            </p>
                            <ul class="list-unstyled mb-3 small">
                                <li class="mb-1">
                                    <i class="bi bi-arrow-right me-2"></i>DKIM Verification
                                </li>
                                <li class="mb-1">
                                    <i class="bi bi-arrow-right me-2"></i>Content & Header Analysis
                                </li>
                                <li class="mb-1">
                                    <i class="bi bi-arrow-right me-2"></i>Spam Scoring
                                </li>
                                <li class="mb-1">
                                    <i class="bi bi-arrow-right me-2"></i>Blacklist Checks
                                </li>
                            </ul>
                            <a href={resolve("/")} class="btn btn-sm btn-outline-primary">
                                <i class="bi bi-envelope-plus me-1"></i>
                                Send Test Email
                            </a>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<style>
    .input-group-lg .form-control {
        font-size: 1.1rem;
    }
</style>
