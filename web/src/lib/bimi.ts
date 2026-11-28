/**
 * What a receiver's BIMI verdict says, in terms of what to check.
 *
 * The receiver of this instance evaluates BIMI with Mail::BIMI, which explains a verdict other
 * than pass with one of a fixed set of short descriptions ("VMC did not validate", "SVG did
 * not validate"...), written in parentheses in its Authentication-Results. Those name the step
 * that failed but not what it requires, nor where this report checks the same thing: that is
 * what this module adds.
 */
import type { BimiCheck, BimiRecord } from "#lib/api/types.gen.js";

/** Which part of BIMI a receiver's reason is about. */
export type BimiReasonTopic =
    "certificate" | "logo" | "logo_mismatch" | "record" | "dmarc" | "dkim" | "spf" | "lookup";

export interface BimiReason {
    topic: BimiReasonTopic;
    /** What the receiver requires at that step, and so what to look at. */
    hint: string;
    /** The checks of the BIMI record card that test the same thing, by name. */
    checks: string[];
    /** Where in the page that part is checked. */
    link: { href: string; label: string };
}

const recordLink = { href: "#dns-bimi", label: "BIMI record check" };

const topics: Record<BimiReasonTopic, Omit<BimiReason, "topic">> = {
    certificate: {
        hint: "The receiver checks the mark certificate at the a= URL: one certificate of the chain must carry the BIMI usage and the logo, chain up to a mark certificate authority, be within its validity dates, and name in its Subject Alternative Names the domain the BIMI record was found at. Some receivers do not accept a certificate naming only the parent domain.",
        checks: ["vmc"],
        link: recordLink,
    },
    logo: {
        hint: "The receiver fetches the logo at the l= URL over HTTPS and checks it is an SVG Tiny Portable/Secure document, well-formed and small enough (32 KB for Mail::BIMI).",
        checks: ["logo_fetch", "logo_xml", "logo_svg_tiny_ps"],
        link: recordLink,
    },
    logo_mismatch: {
        hint: "The logo published at the l= URL must be the very one embedded in the mark certificate: re-export one from the other, byte for byte.",
        checks: ["vmc"],
        link: recordLink,
    },
    record: {
        hint: "The receiver found no usable BIMI record: check there is exactly one TXT record at the selector, starting with v=BIMI1, with a single l= and a= each, both https URLs.",
        checks: ["record_tags"],
        link: recordLink,
    },
    dmarc: {
        hint: "A receiver only looks at BIMI once DMARC passed for the From domain, under a policy at enforcement (quarantine or reject).",
        checks: ["dmarc_enforcement"],
        link: { href: "#authentication-dmarc", label: "DMARC verdict" },
    },
    dkim: {
        hint: "The receiver requires a passing DKIM signature aligned with the From domain before it evaluates BIMI.",
        checks: [],
        link: { href: "#authentication-dkim", label: "DKIM verdict" },
    },
    spf: {
        hint: 'The receiver refuses BIMI for a domain whose SPF record ends in "+all", which lets any server send for it.',
        checks: [],
        link: { href: "#authentication-spf", label: "SPF verdict" },
    },
    lookup: {
        hint: "The receiver could not complete its lookups (DNS, or the logo and certificate URLs): a temporary error, worth checking those answer reliably and sending another test.",
        checks: [],
        link: recordLink,
    },
};

// The descriptions of Mail::BIMI::Error, lowercased, by topic.
const reasons: Record<string, BimiReasonTopic> = {
    "vmc did not validate": "certificate",
    "could not parse vmc": "certificate",
    "vmc has expired": "certificate",
    "could not fetch vmc": "certificate",
    "vmc is required": "certificate",
    "experimental vmc not accepted here": "certificate",
    "vmc mark type not supported here": "certificate",
    "no authority specified": "certificate",
    "svg did not validate": "logo",
    "invalid xml in svg": "logo",
    "svg document exceeds maximum size": "logo",
    "error unzipping svg": "logo",
    "could not fetch svg": "logo",
    "no location specified": "logo",
    "svg in bimi-location did not match svg in vmc": "logo_mismatch",
    "invalid bimi record": "record",
    "bimi record is invalid": "record",
    "domain is not bimi enabled": "record",
    "no bimi records found": "record",
    "multiple bimi records found": "record",
    "duplicate key in record": "record",
    "empty v tag": "record",
    "invalid v tag": "record",
    "missing v tag": "record",
    "missing l tag": "record",
    "multiple entries for a found": "record",
    "multiple entries for l found": "record",
    "invalid transport in authority": "record",
    "invalid transport in location": "record",
    "dmarc did not pass": "dmarc",
    "no dmarc": "dmarc",
    "dmarc policy is not at enforcement": "dmarc",
    "insufficient authentication, dkim required": "dkim",
    "spf +all detected": "spf",
    "dns query error": "lookup",
    "no data": "lookup",
};

/**
 * What the receiver's own explanation of a BIMI verdict calls for, or undefined for one it
 * does not know: the explanation is then only shown as written.
 */
export function bimiReason(comment: string): BimiReason | undefined {
    const topic = reasons[comment.trim().replace(/\.$/, "").toLowerCase()];
    return topic ? { topic, ...topics[topic] } : undefined;
}

/** The first reason among the receiver's comments that this module knows. */
export function bimiReasonOf(comments: string[]): BimiReason | undefined {
    for (const comment of comments) {
        const reason = bimiReason(comment);
        if (reason) return reason;
    }
    return undefined;
}

/**
 * How this report's own checks of the same part of BIMI came out: "fail" when one failed,
 * "pass" when all ran and none failed, undefined when none of them ran.
 */
export function ownChecksStatus(
    reason: BimiReason,
    record: BimiRecord | undefined,
): "pass" | "fail" | undefined {
    const ran = (record?.checks ?? []).filter(
        (c: BimiCheck) => reason.checks.includes(c.name) && c.status !== "skipped",
    );
    if (ran.length === 0) return undefined;
    return ran.some((c) => c.status === "fail") ? "fail" : "pass";
}
