<script lang="ts">
    import { createEventDispatcher } from "svelte";

    import type { Test } from "#lib/api/types.gen.js";
    import EmailAddressDisplay from "./EmailAddressDisplay.svelte";

    const dispatch = createEventDispatcher();

    interface Props {
        test: Test;
        nbfetch: number;
        nextfetch: number;
        fetching?: boolean;
    }

    let { test, nbfetch, nextfetch, fetching = false }: Props = $props();

    const display = $derived.by(() => {
        switch (test.status) {
            case "received":
                return {
                    icon: "bi-envelope-check",
                    color: "text-success",
                    title: "Email Received!",
                    text: "We are analyzing it. Some checks, such as the blacklists, can take a few more seconds.",
                };
            case "deferred":
                return {
                    icon: "bi-hourglass-split",
                    color: "text-warning",
                    title: "Your Email Will Be Analyzed Later",
                    text: "Too many emails came from your mail server in a short time, so this one was put off. It should be delivered again automatically within a few minutes: there is no need to send another one.",
                };
            case "failed":
                return {
                    icon: "bi-envelope-exclamation",
                    color: "text-danger",
                    title: "We Could Not Analyze Your Email",
                    text: "Your email was received, but its analysis failed. You can send another one to the same address:",
                };
            default:
                return {
                    icon: "bi-envelope-paper",
                    color: "text-primary",
                    title: "Waiting for Your Email",
                    text: "Send your test email to the address below:",
                };
        }
    });

    let lastForcedCheck = $state(Date.now() - 12345);
    function forceCheck() {
        lastForcedCheck = Date.now();
        dispatch("force-inbox-check");
    }
</script>

{#snippet checkNow()}
    {#if nbfetch > 0}
        <button
            type="button"
            class="btn btn-sm btn-link"
            onclick={forceCheck}
            disabled={nbfetch + Date.now() < lastForcedCheck + 10000}
        >
            <i class="bi bi-mailbox me-1"></i>Check now
        </button>
    {/if}
{/snippet}

<div class="row justify-content-center mt-5">
    <div class="col-lg-8 fade-in">
        <div class="card">
            <div class="card-body p-5 text-center">
                <div class="mb-4" class:pulse={test.status !== "failed"}>
                    <i class="bi {display.icon} display-1 {display.color}"></i>
                </div>

                <div aria-live="polite">
                    <h2 class="fw-bold mb-3">{display.title}</h2>
                    <p class="text-muted mb-4">{display.text}</p>
                </div>

                {#if test.status === "pending" || test.status === "failed"}
                    <div class="mb-4">
                        <EmailAddressDisplay email={test.email} />
                    </div>
                {/if}

                {#if test.status === "pending"}
                    <div class="alert alert-info mb-4" role="alert">
                        <i class="bi bi-lightbulb me-2"></i>
                        {#if nbfetch > 4}
                            <strong>Tip:</strong> Check your mail is not stuck in the sending box.
                        {:else}
                            <strong>Tip:</strong> Send an email that represents your actual use case (newsletters,
                            transactional emails, etc.) for the most accurate results.
                        {/if}
                    </div>
                {/if}

                <div class="d-flex align-items-center justify-content-center gap-2 text-muted">
                    <div class="spinner-border spinner-border-sm" role="status"></div>
                    {#if test.status === "received"}
                        <div>
                            <small>Your report will show up here by itself...</small>
                            {@render checkNow()}
                        </div>
                    {:else if fetching || nextfetch === 0}
                        <small>Looking for new email...</small>
                    {:else if nextfetch}
                        <div>
                            <small>
                                Next inbox check in {nextfetch} second{#if nextfetch > 1}s{/if}...
                            </small>
                            {@render checkNow()}
                        </div>
                    {:else}
                        <small>Checking for email every 3 seconds...</small>
                    {/if}
                </div>
            </div>
        </div>

        <!-- Instructions Card -->
        <div class="card mt-4">
            <div class="card-body">
                <h5 class="fw-bold mb-3">
                    <i class="bi bi-info-circle me-2"></i>What we'll check:
                </h5>
                <div class="row">
                    <div class="col-md-6">
                        <ul class="list-unstyled mb-0">
                            <li class="mb-2">
                                <i class="bi bi-check2 text-success me-2"></i> SPF, DKIM, DMARC, BIMI
                            </li>
                            <li class="mb-2">
                                <i class="bi bi-check2 text-success me-2"></i> DNS Records
                            </li>
                            <li class="mb-2">
                                <i class="bi bi-check2 text-success me-2"></i> SpamAssassin Score
                            </li>
                        </ul>
                    </div>
                    <div class="col-md-6">
                        <ul class="list-unstyled mb-0">
                            <li class="mb-2">
                                <i class="bi bi-check2 text-success me-2"></i> Blacklist Status
                            </li>
                            <li class="mb-2">
                                <i class="bi bi-check2 text-success me-2"></i> Content Quality
                            </li>
                            <li class="mb-2">
                                <i class="bi bi-check2 text-success me-2"></i> Header Validation
                            </li>
                        </ul>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>
