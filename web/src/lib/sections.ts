import type {
    DomainBlacklistResult,
    DomainTestResponse,
    Issue,
    MailServersResult,
    Report,
} from "#lib/api/types.gen.js";
import { hasNoAuthenticationResults } from "#lib/authentication.js";
import { hasNoBlacklistResults } from "#lib/blacklist.js";
import { contentIssues, groupByChange, isActionable } from "#lib/issues.js";
import { hasNoSpamResults, type SpamFilterResults } from "#lib/spam.js";

/**
 * The sections of a report, and what each says before it is opened.
 *
 * What is wrong, where and what it costs is the analyser's to say, as the issues of each
 * check; the report only reads them. Each section is made of the checks of one analysis, and
 * shows them by the keys the API lists them under.
 */

export type SectionKey =
    "dns" | "authentication" | "blacklist" | "headers" | "spam" | "content" | "attachments";

export interface SectionSummary {
    key: SectionKey;
    label: string;
    anchor: string;
    grade?: string;
    score?: number;
    /** No result could be produced: the grade is not the sender's to improve. */
    unavailable: boolean;
}

/**
 * The sections in the order the report shows them, with the anchor the score strip links to.
 * Anchors are part of the page's public surface (links get shared), so they do not change
 * with the layout.
 */
export function sectionSummaries(report: Report): SectionSummary[] {
    const s = report.summary;
    const sections: SectionSummary[] = [
        {
            key: "dns",
            label: "DNS",
            anchor: "dns-details",
            grade: s?.dns_grade,
            score: s?.dns_score,
            unavailable: false,
        },
        {
            key: "authentication",
            label: "Authentication",
            anchor: "authentication-details",
            grade: s?.authentication_grade,
            score: s?.authentication_score,
            unavailable: hasNoAuthenticationResults(report.authentication),
        },
        {
            key: "blacklist",
            label: "Blacklists",
            anchor: "rbl-details",
            grade: s?.blacklist_grade,
            score: s?.blacklist_score,
            unavailable: hasNoBlacklistResults(report),
        },
        {
            key: "headers",
            label: "Headers",
            anchor: "header-details",
            grade: s?.header_grade,
            score: s?.header_score,
            unavailable: false,
        },
        {
            key: "spam",
            label: "Spam filters",
            anchor: "spam-details",
            grade: s?.spam_grade,
            score: s?.spam_score,
            unavailable: hasNoSpamResults(report),
        },
        {
            key: "content",
            label: "Content",
            anchor: "content-details",
            grade: s?.content_grade,
            score: s?.content_score,
            unavailable: report.message_signature?.content_unreadable ?? false,
        },
    ];

    if (s?.attachments_grade) {
        sections.push({
            key: "attachments",
            label: "Attachments",
            anchor: "attachment-details",
            grade: s.attachments_grade,
            score: s.attachments_score,
            unavailable: false,
        });
    }

    return sections;
}

/** Every list of an object of issues by check, in one. */
function flatten(byCheck: Partial<Record<string, Issue[]>> | undefined): Issue[] {
    return Object.values(byCheck ?? {}).flatMap((issues) => issues ?? []);
}

/**
 * Everything the analyser found to change in one section. The spam filters report none:
 * their verdicts are what they found, which spamStatus reads.
 */
export function sectionIssues(report: Report, key: SectionKey): Issue[] {
    switch (key) {
        case "dns":
            return flatten(report.dns_results?.issues);
        case "authentication":
            return flatten(report.authentication?.issues);
        case "blacklist":
            return [
                ...flatten(report.blacklist_issues),
                ...(report.domain_reputation?.issues?.sources ?? []),
            ];
        case "headers":
            // The issues of the path are the Email Path card's to show, which is no section.
            return Object.entries(report.header_analysis?.issues ?? {})
                .filter(([check]) => check !== "received_chain")
                .flatMap(([, issues]) => issues ?? []);
        case "content":
            return contentIssues(report.content_analysis);
        case "attachments":
            return [
                ...(report.attachment_analysis?.issues ?? []),
                ...(report.attachment_analysis?.attachments ?? []).flatMap((a) => a.issues ?? []),
            ];
        case "spam":
            return [];
    }
}

export type StatusTone = "success" | "info" | "warning" | "danger" | "muted";

export interface SectionStatus {
    label: string;
    tone: StatusTone;
    /** Whether the section has something to change: an open section is one to read. */
    needsAttention: boolean;
}

/**
 * How many changes the issues call for: the same defect with the same advice is one change,
 * however many records, links or lists it is found on.
 */
function changes(issues: Issue[]): number {
    return groupByChange(issues).length;
}

/**
 * What a section's header says before it is opened. A section that only passed says so and
 * stays folded; one with something to change says how many and opens.
 */
export function sectionStatus(issues: Issue[], unavailable = false, score?: number): SectionStatus {
    if (unavailable) {
        return { label: "Not checked", tone: "muted", needsAttention: false };
    }

    const actionable = issues.filter(isActionable);
    if (actionable.length > 0) {
        const grave = actionable.some((i) => i.severity === "critical" || i.severity === "high");
        return {
            label: `${changes(actionable)} to fix`,
            tone: grave ? "danger" : "warning",
            needsAttention: true,
        };
    }

    if (issues.length > 0) {
        const n = changes(issues);
        return {
            label: `${n} suggestion${n > 1 ? "s" : ""}`,
            tone: "info",
            needsAttention: false,
        };
    }

    // Points can go to a check that has nothing to suggest about it (a verdict the receiver
    // did not explain): claiming that everything passed would contradict the score next to it.
    if (score !== undefined && score < 100) {
        return { label: "No issue found", tone: "success", needsAttention: false };
    }

    return { label: "All checks passed", tone: "success", needsAttention: false };
}

/**
 * What the spam section says before it is opened, read off the verdicts of the filters as
 * their own cards show them: a filter classifying the message as spam, or one whose score
 * cost points. Nothing to say when both let the message through untouched, which leaves the
 * section to the general rule.
 */
export function spamStatus(report: SpamFilterResults): SectionStatus | undefined {
    const verdicts = [
        report.spamassassin,
        report.rspamd,
        ...(report.upstream_spam_verdicts ?? []),
    ].filter((v) => v !== undefined);

    if (verdicts.some((v) => v.is_spam)) {
        return { label: "Classified as spam", tone: "danger", needsAttention: true };
    }

    const lowest = Math.min(...verdicts.map((v) => v.deliverability_score ?? 100));
    if (lowest < 100) {
        return {
            label: "Spam score raised",
            tone: lowest < 50 ? "danger" : "warning",
            needsAttention: true,
        };
    }

    return undefined;
}

/**
 * How each section of a report reads once folded.
 *
 * A suggestion that costs points opens its section too, but only when no section has
 * anything to fix: next to a real problem it would only distract, while on a report that
 * otherwise passes, it is all that stands between the grade and an A+.
 */
export function sectionStatuses(report: Report): Partial<Record<SectionKey, SectionStatus>> {
    const statuses: Partial<Record<SectionKey, SectionStatus>> = {};
    const costly = new Set<SectionKey>();
    for (const section of sectionSummaries(report)) {
        const issues = sectionIssues(report, section.key);
        statuses[section.key] =
            (section.key === "spam" && !section.unavailable ? spamStatus(report) : undefined) ??
            sectionStatus(issues, section.unavailable, section.score);
        if (!section.unavailable && issues.some((issue) => (issue.penalty ?? 0) > 0)) {
            costly.add(section.key);
        }
    }

    if (!Object.values(statuses).some((status) => status?.needsAttention)) {
        for (const key of costly) {
            statuses[key] = { ...statuses[key]!, needsAttention: true };
        }
    }
    return statuses;
}

/**
 * The sections of a domain test: its records, its mail servers as a sender meets them, and
 * its reputation. Their anchors are those of the cards, which links get shared with.
 */
export type DomainSectionKey = "dns" | "mailServers" | "reputation";

/** Everything the records and the mail policies of a tested domain call for changing. */
export function domainDnsIssues(test: DomainTestResponse): Issue[] {
    return [...flatten(test.dns_results?.issues), ...flatten(test.mail_policies?.issues)];
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/**
 * What the probes of the mail servers say before their section is opened. Nothing while
 * there is neither result nor probe under way.
 */
export function mailServersStatus(
    result: MailServersResult | null | undefined,
    loading = false,
): SectionStatus | undefined {
    if (loading) return { label: "Probing…", tone: "muted", needsAttention: false };
    if (!result) return undefined;
    switch (result.status) {
        case "inconclusive":
            return { label: "Inconclusive", tone: "muted", needsAttention: false };
        case "null_mx":
            return { label: "Accepts no mail (null MX)", tone: "info", needsAttention: false };
        case "no_mx":
            return { label: "No server to deliver to", tone: "danger", needsAttention: true };
    }
    const status = sectionStatus(result.issues ?? [], false, result.score);
    return status.tone === "success"
        ? { ...status, label: "All servers answer correctly" }
        : status;
}

/** What the reputation of a domain says before its section is opened. */
export function domainReputationStatus(blacklist: DomainBlacklistResult): SectionStatus {
    const listed = blacklist.results.filter((r) => r.status === "listed");
    switch (blacklist.verdict) {
        case "listed_critical":
            return {
                label: `Listed on ${plural(listed.filter((r) => r.severity === "crit").length, "critical source")}`,
                tone: "danger",
                needsAttention: true,
            };
        case "listed":
            return {
                label: `Listed on ${plural(listed.length, "source")}`,
                tone: "warning",
                needsAttention: true,
            };
        case "inconclusive":
            return { label: "Inconclusive", tone: "muted", needsAttention: false };
        case "clean":
            return { label: "Not listed", tone: "success", needsAttention: false };
    }
}

/**
 * How each section of a domain test reads once folded, by the same rule as a report: a
 * suggestion that costs points opens its section only when no section has anything to fix.
 */
export function domainSectionStatuses(
    test: DomainTestResponse,
    mailServers?: MailServersResult | null,
    mailServersLoading = false,
): Partial<Record<DomainSectionKey, SectionStatus>> {
    const dnsIssues = domainDnsIssues(test);
    const statuses: Partial<Record<DomainSectionKey, SectionStatus>> = {
        dns: sectionStatus(dnsIssues, false, test.score),
        mailServers: mailServersStatus(mailServers, mailServersLoading),
        reputation: test.domain_reputation
            ? domainReputationStatus(test.domain_reputation)
            : undefined,
    };

    if (!Object.values(statuses).some((status) => status?.needsAttention)) {
        const costly = (issues: Issue[]) => issues.some((issue) => (issue.penalty ?? 0) > 0);
        if (costly(dnsIssues)) statuses.dns = { ...statuses.dns!, needsAttention: true };
        if (
            statuses.mailServers &&
            mailServers?.status === "complete" &&
            costly(mailServers.issues ?? [])
        ) {
            statuses.mailServers = { ...statuses.mailServers, needsAttention: true };
        }
    }
    return statuses;
}
