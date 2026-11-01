import type { DnsResults, Issue } from "#lib/api/types.gen.js";
import { docs, type DocLink } from "#lib/docs.js";

/**
 * What the large mailbox providers require of the domains that send to them.
 *
 * Gmail and Yahoo since February 2024, Microsoft (Outlook.com) since May 2025, publish the
 * same short list: authenticated mail, a DMARC policy, reverse DNS, TLS, one-click
 * unsubscribe and a low complaint rate. Some of it lives in the DNS of the domain and the
 * domain test tells it; some only shows in a message, which the email test checks; the
 * complaint rate only the providers measure.
 */

export type Provider = "Gmail" | "Yahoo" | "Microsoft";

/**
 * Who can tell whether a requirement is met: the records of this domain, or the providers
 * alone. Those only a message shows are left to the email test.
 */
export type RequirementScope = "domain" | "provider";

/** How a requirement came out. "unknown" is one this page cannot judge. */
export type RequirementState = "pass" | "warn" | "fail" | "unknown";

export interface Requirement {
    id: string;
    title: string;
    providers: Provider[];
    /** Only required of bulk senders (more than 5,000 messages a day to Gmail or Microsoft). */
    bulkOnly: boolean;
    scope: RequirementScope;
    state: RequirementState;
    /** What was found, or what checks it. */
    detail?: string;
    /** Where the evidence is on the page. */
    href?: string;
    /** The tools showing it, when this page cannot. */
    links?: DocLink[];
}

const allProviders: Provider[] = ["Gmail", "Yahoo", "Microsoft"];

/** The analyser's own verdicts that make a record unusable rather than improvable. */
const spfBroken = new Set<Issue["type"]>([
    "spf_missing",
    "spf_invalid",
    "spf_include_invalid",
    "spf_too_many_lookups",
    "spf_void_lookups",
]);
const dmarcBroken = new Set<Issue["type"]>(["dmarc_missing", "dmarc_invalid"]);

function spfRequirement(dns: DnsResults): Requirement {
    const requirement: Requirement = {
        id: "spf",
        title: "SPF record published",
        providers: allProviders,
        bulkOnly: false,
        scope: "domain",
        state: "pass",
        href: "#dns-spf",
    };
    const issues = dns.issues?.spf ?? [];
    const broken = issues.find((i) => spfBroken.has(i.type));
    const main = dns.spf_records?.[0];

    if (!main?.record) {
        return { ...requirement, state: "fail", detail: "No SPF record", href: "#dns-details" };
    }
    if (broken) {
        // Receivers evaluate a broken policy as a permerror: as if there were none.
        return { ...requirement, state: "fail", detail: broken.message };
    }
    if (issues.some((i) => i.type === "spf_all_pass")) {
        return {
            ...requirement,
            state: "warn",
            detail: "+all lets any server pass: the record authenticates nothing",
        };
    }
    return { ...requirement, detail: main.record };
}

function dmarcRequirement(dns: DnsResults): Requirement {
    const requirement: Requirement = {
        id: "dmarc",
        title: "DMARC policy published (p=none at least)",
        providers: allProviders,
        bulkOnly: true,
        scope: "domain",
        state: "pass",
        href: "#dns-dmarc",
    };
    const record = dns.dmarc_record;
    const broken = (dns.issues?.dmarc ?? []).find((i) => dmarcBroken.has(i.type));

    if (!record?.record) {
        return { ...requirement, state: "fail", detail: "No DMARC record", href: "#dns-details" };
    }
    if (broken || !record.valid) {
        return {
            ...requirement,
            state: "fail",
            detail: broken?.message ?? record.error ?? "Invalid DMARC record",
        };
    }
    const inherited =
        record.domain && record.domain !== dns.from_domain
            ? `, inherited from ${record.domain}`
            : "";
    return { ...requirement, detail: `p=${record.policy ?? "none"}${inherited}` };
}

function repliesRequirement(dns: DnsResults): Requirement {
    const requirement: Requirement = {
        id: "replies",
        title: "From address can receive replies",
        providers: ["Microsoft"],
        bulkOnly: true,
        scope: "domain",
        state: "unknown",
        href: "#dns-mx-from",
    };
    const reach = dns.return_ok?.from;
    if (!reach) return requirement;

    switch (reach.status) {
        case "pass":
            return { ...requirement, state: "pass", detail: "The domain has mail servers" };
        case "warn":
            return {
                ...requirement,
                state: "warn",
                detail: "No MX: replies only reach the address of the domain (implicit MX)",
            };
        case "fail":
            return { ...requirement, state: "fail", detail: "The domain accepts no mail" };
    }
}

/** The guidelines the requirements come from. */
export const requirementSources: DocLink[] = [
    docs.googleSenders,
    docs.yahooSenders,
    docs.microsoftSenders,
];

/** The requirements the domain tells, then those only the providers measure. */
export function senderRequirements(dns: DnsResults): Requirement[] {
    return [
        spfRequirement(dns),
        dmarcRequirement(dns),
        repliesRequirement(dns),
        {
            id: "complaints",
            title: "Spam complaint rate below 0.3%",
            providers: ["Gmail", "Yahoo"],
            bulkOnly: false,
            scope: "provider",
            state: "unknown",
            detail: "Only the providers measure it, on the mail they receive from you",
            links: [docs.googlePostmasterTools, docs.yahooSenderHub, docs.microsoftSnds],
        },
    ];
}
