<script lang="ts" module>
    import type { SectionStatus as TileStatus } from "#lib/sections.js";

    /** One section in the strip under the grade, linking to its card. */
    export interface ScoreTile {
        href: string;
        label: string;
        grade?: string;
        score?: number;
        status?: TileStatus;
        /** No result could be graded: shown as N/A, with tooltipTitle saying why. */
        unavailable?: boolean;
        /** The grade is still being worked out. */
        pending?: boolean;
        tooltipTitle?: string;
    }
</script>

<script lang="ts">
    import type { AuthenticationResults, Report, ScoreSummary } from "#lib/api/types.gen.js";
    import {
        hasNoAuthenticationResults,
        noAuthResultsTitle,
        type MessageSource,
    } from "#lib/authentication.js";
    import { hasNoBlacklistResults, noBlacklistResultsTitle } from "#lib/blacklist.js";
    import type { SectionKey, SectionStatus } from "#lib/sections.js";
    import { hasNoSpamResults, noSpamResultsTitle, type SpamFilterResults } from "#lib/spam.js";
    import GradeDisplay from "./GradeDisplay.svelte";
    import ScoreLink from "./ScoreLink.svelte";
    import TileLoader from "./TileLoader.svelte";

    interface Props {
        grade?: string;
        score?: number;
        /** The grade is being worked out: a loader stands in its place. */
        pending?: boolean;
        /** What the loader says it is waiting for. */
        pendingTitle?: string;
        /** What the grade is the grade of. */
        subtitle?: string;
        /** What was tested, shown after the subtitle. */
        subject?: string;
        /** The sections under the grade; by default those of a report's summary. */
        tiles?: ScoreTile[];
        summary?: ScoreSummary;
        authentication?: AuthenticationResults;
        source?: MessageSource;
        spamFilters?: SpamFilterResults;
        blacklists?: Pick<Report, "blacklists">;
        /** What each section has to change, shown under its grade. */
        statuses?: Partial<Record<SectionKey, SectionStatus>>;
    }

    let {
        grade,
        score,
        pending,
        pendingTitle = "Analyzing in progress…",
        subtitle = "Overall Deliverability Score",
        subject,
        tiles,
        summary,
        authentication,
        source,
        spamFilters,
        blacklists,
        statuses = {},
    }: Props = $props();

    // Without an Authentication-Results header there is nothing to grade: the computed F
    // reflects the configuration of whichever server was supposed to produce it, not the
    // sender's.
    let authenticationUnavailable = $derived(hasNoAuthenticationResults(authentication));

    // Some receivers (Gmail, for instance) never run SpamAssassin/rspamd directly, so there is
    // nothing to grade either.
    let spamUnavailable = $derived(hasNoSpamResults(spamFilters));

    // An encrypted body could not be read: the card explaining it stands in for the content's.
    let contentUnreadable = $derived(summary !== undefined && !summary.content_grade);

    // No IP could be extracted from the message to check against DNS blacklists.
    let blacklistUnavailable = $derived(hasNoBlacklistResults(blacklists));

    const shownTiles: ScoreTile[] = $derived(
        tiles ??
            (summary
                ? [
                      {
                          href: "#dns-details",
                          label: "DNS",
                          status: statuses.dns,
                          grade: summary.dns_grade,
                          score: summary.dns_score,
                      },
                      {
                          href: "#authentication-details",
                          label: "Authentication",
                          status: statuses.authentication,
                          grade: summary.authentication_grade || "N/A",
                          score: summary.authentication_score,
                          unavailable: authenticationUnavailable,
                          tooltipTitle: noAuthResultsTitle(source),
                      },
                      {
                          href: "#rbl-details",
                          label: "Blacklists",
                          status: statuses.blacklist,
                          grade: summary.blacklist_grade,
                          score: summary.blacklist_score,
                          unavailable: blacklistUnavailable,
                          tooltipTitle: noBlacklistResultsTitle(),
                      },
                      {
                          href: "#header-details",
                          label: "Headers",
                          status: statuses.headers,
                          grade: summary.header_grade,
                          score: summary.header_score,
                      },
                      {
                          href: "#spam-details",
                          label: "Spam Score",
                          status: statuses.spam,
                          grade: summary.spam_grade,
                          score: summary.spam_score,
                          unavailable: spamUnavailable,
                          tooltipTitle: noSpamResultsTitle(),
                      },
                      {
                          href: contentUnreadable ? "#signature-details" : "#content-details",
                          label: "Content",
                          status: statuses.content,
                          grade: summary.content_grade,
                          score: summary.content_score,
                          unavailable: contentUnreadable,
                          tooltipTitle: "The content is encrypted: it could not be analyzed",
                      },
                      ...(summary.attachments_grade
                          ? [
                                {
                                    href: "#attachment-details",
                                    label: "Attachments",
                                    status: statuses.attachments,
                                    grade: summary.attachments_grade,
                                    score: summary.attachments_score,
                                },
                            ]
                          : []),
                  ]
                : []),
    );

    function getScoreLabel(grade?: string): string {
        switch (grade) {
            case "A+":
                return "Excellent Deliverability";
            case "A":
                return "Good Deliverability";
            case "B":
                return "Fair Deliverability";
            case "C":
                return "Moderate Issues";
            case "D":
                return "Poor Deliverability";
            case "E":
                return "Critical Issues";
            case "F":
                return "Severe Problems";
            case "":
                return "Not Graded";
            default:
                return "Unknown Status";
        }
    }
</script>

<div class="card">
    <div class="card-body p-5 text-center">
        <div class="mb-3">
            {#if pending}
                <TileLoader width="6rem" label={pendingTitle} />
            {:else}
                <!-- N/A when authentication has no grade: it is what receivers decide on first. -->
                <GradeDisplay {grade} {score} size="large" />
            {/if}
        </div>
        <h3 class="fw-bold mb-2">
            {#if pending}
                {pendingTitle}
            {:else}
                {getScoreLabel(grade)}
            {/if}
        </h3>
        <p class="text-muted mb-4">
            {subtitle}{#if subject}&#32;of <span class="font-monospace text-body">{subject}</span
                >{/if}
            {#if summary && !grade && !pending}
                <span class="d-block small">
                    Authentication could not be fully checked, and without it the other checks
                    cannot tell how your email will be received.
                </span>
            {/if}
        </p>

        {#if shownTiles.length > 0}
            <div class="row g-3 text-start">
                {#each shownTiles as tile (tile.href)}
                    <div class="col-6 col-md-4 col-lg">
                        <ScoreLink
                            href={tile.href}
                            label={tile.label}
                            status={tile.status}
                            grade={tile.grade}
                            score={tile.score}
                            unavailable={tile.unavailable}
                            pending={tile.pending}
                            tooltipTitle={tile.tooltipTitle}
                        />
                    </div>
                {/each}
            </div>
        {/if}
    </div>
</div>
