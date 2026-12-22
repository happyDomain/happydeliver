<script lang="ts" module>
    import type { Severity } from "#lib/issues.js";

    /**
     * How a check came out, which sets its icon and whether it starts unfolded.
     * "improve" passed, but has a change to suggest; "neutral" is not graded at all.
     */
    export type CheckStatus = "pass" | "improve" | "warn" | "fail" | "info" | "neutral";

    export const statusIcons: Record<CheckStatus, string> = {
        pass: "bi-check-circle-fill text-success",
        improve: "bi-arrow-up-circle-fill text-warning",
        warn: "bi-exclamation-triangle-fill text-warning",
        fail: "bi-x-circle-fill text-danger",
        info: "bi-info-circle-fill text-info",
        neutral: "bi-circle text-secondary",
    };

    /** The text color of a verdict, after how it reads. */
    export const statusTones: Record<CheckStatus, string> = {
        pass: "text-success",
        improve: "text-warning",
        warn: "text-warning",
        fail: "text-danger",
        info: "text-info",
        neutral: "text-body-secondary",
    };

    /** How a check comes out when this is the gravest of its issues. */
    export const severityStatus: Record<Severity, CheckStatus> = {
        critical: "fail",
        high: "fail",
        medium: "warn",
        low: "improve",
        info: "info",
    };

    const labels: Record<CheckStatus, string> = {
        pass: "Passed",
        improve: "Can be improved",
        warn: "Warning",
        fail: "Failed",
        info: "Information",
        neutral: "Not graded",
    };
</script>

<script lang="ts">
    import { getContext, type Snippet } from "svelte";
    import type { ClassValue } from "svelte/elements";

    import type { Issue } from "#lib/api/types.gen.js";
    import { issueDocLinks, type DocLink } from "#lib/docs.js";
    import { compareBySeverity, groupByChange } from "#lib/issues.js";
    import { checkListKey } from "./CheckList.svelte";
    import DocLinks from "./DocLinks.svelte";
    import IssueNote from "./IssueNote.svelte";

    interface Props {
        id?: string;
        title: string;
        /**
         * How the check came out. When issues are given, they decide instead: this only
         * says whether a check with nothing to report is graded at all.
         */
        status: CheckStatus;
        /** Overrides the status icon, for a check that is about something rather than graded. */
        icon?: string;
        /** One line telling what was found, so a folded check still says it. */
        summary?: string;
        /** Shows the summary only while the check is folded, when its body already says it. */
        summaryFoldedOnly?: boolean;
        /** Short name of the mechanism, on the right of the header: SPF, PTR, MX… */
        tag?: string;
        /** Replaces the tag on the right of the header. */
        aside?: Snippet;
        /** Where the standard describes what this check verifies. */
        docs?: DocLink[];
        /**
         * What the analyser found to change about this check, shown first when unfolded.
         * Given, they are the only source of the status, so an icon that warns always comes
         * with what it warns about.
         */
        issues?: Issue[];
        /**
         * The issues of the rows the check lists, and what a row is, one and many ("link",
         * "links"): each row shows its own, and the check one note per change to make,
         * saying how many rows it is about. They take part in the status as its own do.
         */
        rows?: { issues?: Issue[]; one: string; many: string };
        /** Defaults to unfolded when there is something to act on. */
        open?: boolean;
        class?: ClassValue;
        children?: Snippet;
    }

    let {
        id,
        title,
        status,
        icon,
        summary,
        summaryFoldedOnly = false,
        tag,
        aside,
        docs,
        issues,
        rows,
        open,
        class: className = "mb-3",
        children,
    }: Props = $props();

    // In a CheckList, a row among others; on its own, a card.
    const row = getContext<boolean>(checkListKey) ?? false;

    const graded = $derived(issues !== undefined || rows?.issues !== undefined);
    const sorted = $derived([...(issues ?? []), ...(rows?.issues ?? [])].sort(compareBySeverity));

    // The check's own issues as they are; those of its rows one per change to make: the same
    // defect with the same advice is one change, whichever rows it is found on, and the
    // gravest of them stands for the others.
    const notes = $derived.by(() => {
        const own = (issues ?? []).map((issue) => ({
            issue,
            detail: undefined as string | undefined,
            penalty: undefined as number | undefined,
        }));
        if (!rows) return own.sort((a, b) => compareBySeverity(a.issue, b.issue));

        const folded = groupByChange(rows.issues ?? []).map((alike) => {
            const gravest = [...alike].sort(compareBySeverity)[0];
            return {
                issue: gravest,
                detail:
                    alike.length > 1
                        ? `On ${alike.length} ${rows.many}, marked below.`
                        : `On one ${rows.one}, marked below.`,
                penalty: alike.reduce((sum, issue) => sum + (issue.penalty ?? 0), 0),
            };
        });
        return [...own, ...folded].sort((a, b) => compareBySeverity(a.issue, b.issue));
    });

    const shownStatus = $derived.by<CheckStatus>(() => {
        if (!graded) return status;
        if (sorted.length > 0) return severityStatus[sorted[0].severity];
        return status === "neutral" || status === "info" ? status : "pass";
    });

    // The check's own references, then those of its issues, each once.
    const allDocs = $derived(
        [...(docs ?? []), ...sorted.flatMap((issue) => issueDocLinks(issue.type))].filter(
            (d, i, all) => all.findIndex((other) => other.url === d.url) === i,
        ),
    );

    const startOpen = $derived(open ?? (shownStatus === "fail" || shownStatus === "warn"));
</script>

<details
    class={row ? "check-card check-row" : ["card check-card", className]}
    {id}
    open={startOpen}
>
    <summary
        class={[
            "d-flex align-items-center gap-3 py-2 user-select-none",
            row ? "px-1" : "card-header px-3",
        ]}
    >
        <i
            class="bi {icon ?? statusIcons[shownStatus]} fs-5 flex-shrink-0"
            role="img"
            aria-label={labels[shownStatus]}
            title={labels[shownStatus]}
        ></i>
        <span
            class="flex-grow-1 overflow-hidden d-flex flex-wrap align-items-baseline column-gap-3"
        >
            <h5 class={row ? "fs-6 fw-semibold mb-0" : "mb-0"}>{title}</h5>
            {#if summary}
                <span
                    class={[
                        "small text-body-secondary text-truncate mw-100",
                        summaryFoldedOnly && "check-summary-folded",
                    ]}>{summary}</span
                >
            {/if}
        </span>
        {#if aside}
            {@render aside()}
        {:else if tag}
            <span class={row ? "small text-body-secondary" : "badge bg-secondary"}>{tag}</span>
        {/if}
        <i class="bi bi-chevron-down disclosure" aria-hidden="true"></i>
    </summary>
    {#if notes.length > 0}
        <div class={row ? "check-findings" : "check-findings card-body pb-0"}>
            {#each notes as note, i (i)}
                <IssueNote issue={note.issue} detail={note.detail} penalty={note.penalty} />
            {/each}
        </div>
    {/if}
    {@render children?.()}
    {#if allDocs.length > 0}
        <div class={row ? "check-docs" : "card-footer"}>
            <DocLinks docs={allDocs} />
        </div>
    {/if}
</details>
