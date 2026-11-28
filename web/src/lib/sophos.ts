import type { SpamTestDetail } from "#lib/api/types.gen.js";
import type { DocLink } from "#lib/docs.js";
import type { GaugeStep } from "#lib/components/SpamScoreGauge.svelte";

/** A rule of Sophos's anti-spam engine the message triggered, with the weight it added. */
export interface SophosHit {
    name: string;
    weight: number;
}

/** Details of the Sophos Firewall upstream verdict. */
export interface SophosFirewallDetails {
    direction?: "inbound" | "outbound";
    scan?: string;
    /** SASI's return code, 200 for a message it scanned. */
    rcode?: string;
    /** The kind of mail the engine recognised (X-SASI-MailType), as written: Bulk… */
    mail_type?: string;
    /** In percent. */
    probability: number;
    engine?: string;
    data?: string;
    hits?: SophosHit[];
}

/** Details of the Sophos Email upstream verdict. */
export interface SophosEmailDetails {
    region?: string;
    engine?: string;
    data?: string;
    /** In percent. */
    probability?: number;
    /** As written: NonSpam, Confirmed… */
    spam?: string;
    impersonation?: boolean;
    hits?: SophosHit[];
    /** The raw X-Sophos-SenderHistory header, in fields Sophos does not document. */
    sender_history?: string;
}

/**
 * Whether Sophos Email's class judges the message as spam: Confirmed, or Suspected and its
 * level. Others, as Bulk or a policy match, describe the message without judging it.
 */
export function sophosEmailSpamClass(spam?: string): boolean {
    const cls = spam?.toLowerCase() ?? "";
    return cls === "confirmed" || cls.startsWith("suspected");
}

/**
 * Whether Sophos Email's class settles the verdict on its own, its probability then weighing
 * nothing: Confirmed, Suspected, NonSpam and Bulk. Thresholds being the customer's own, the
 * probability is read against Sophos Firewall's only when the class is missing or unknown.
 */
export function sophosEmailClassDecides(spam?: string): boolean {
    const cls = spam?.toLowerCase() ?? "";
    return sophosEmailSpamClass(spam) || cls === "nonspam" || cls === "bulk";
}

/** Sophos's own documentation of these headers. */
export const sophosSites = {
    firewall: {
        label: "Sophos's anti-spam headers",
        url: "https://support.sophos.com/support/s/article/KBA-000006709",
    },
    email: {
        label: "Reading Sophos Email's headers",
        url: "https://community.sophos.com/sophos-email/f/recommended-reads/138547/sophos-email-how-to-read-email-headers-how-to-submit-a-sample-and-information-to-provide-to-support",
    },
} satisfies Record<string, DocLink>;

/** The probabilities, in percent, from which Sophos quarantines the message. */
export const sophosSteps: GaugeStep[] = [
    { at: 50, label: "Quarantine", zone: "Spam" },
    { at: 90, label: "Quarantine", zone: "Confirmed spam" },
];

/** The rules of a Sophos report, split by what they tell a sender. */
export interface SophosRules {
    /** Those adding or taking weight, as the rule list shows them, in the order reported. */
    weighted: [string, SpamTestDetail][];
    /** Those the message matched without weight: they describe it, they do not judge it. */
    unweighted: string[];
    /** Count of the engine's "__" sub-rules, hidden as they tell a sender nothing. */
    internal: number;
}

/** Splits the rules of a Sophos report into those weighing on the verdict and the others. */
export function sophosRules(hits: SophosHit[] = []): SophosRules {
    const rules: SophosRules = { weighted: [], unweighted: [], internal: 0 };

    for (const hit of hits) {
        if (hit.weight !== 0) {
            rules.weighted.push([hit.name, { name: hit.name, score: hit.weight }]);
        } else if (hit.name.startsWith("__")) {
            rules.internal++;
        } else {
            rules.unweighted.push(hit.name);
        }
    }

    return rules;
}
