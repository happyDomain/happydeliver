<script lang="ts">
    import type { Issue } from "#lib/api/types.gen.js";
    import { issueDocLinks } from "#lib/docs.js";
    import { compareBySeverity } from "#lib/issues.js";
    import DocLinks from "./DocLinks.svelte";
    import IssueNote from "./IssueNote.svelte";

    interface Props {
        issues: Issue[];
        /** Name of the file they were found in, unless the filter did not say which. */
        filename?: string;
    }

    let { issues, filename }: Props = $props();

    const sorted = $derived([...issues].sort(compareBySeverity));

    // The references of all the issues, each once.
    const docs = $derived(
        sorted
            .flatMap((issue) => issueDocLinks(issue.type))
            .filter((d, i, all) => all.findIndex((other) => other.url === d.url) === i),
    );

    // Where in the file it was found, such as the path inside an archive: neither the name
    // of the file nor what the message already says is worth repeating.
    function place({ location, message }: Issue): string | undefined {
        return location && location !== filename && !message.includes(location)
            ? location
            : undefined;
    }
</script>

<div class="attachment-issues mt-3">
    {#each sorted as issue, i (i)}
        <IssueNote {issue} location={place(issue)} />
    {/each}
    <DocLinks {docs} />
</div>

<style>
    /* The notes of a file belong together, closer to each other than to the next file. */
    .attachment-issues :global(.issue-note) {
        margin-bottom: 0.5rem !important;
    }
</style>
