import type {
    Issue,
    KeyLookup,
    KeyPublication,
    MessageSignature,
    MessageSignatureAnalysis,
    MessageSigner,
} from "#lib/api/types.gen.js";
import type { CheckStatus } from "#lib/components/CheckCard.svelte";
import { sectionStatus, type SectionStatus } from "#lib/sections.js";

/** The OpenPGP and S/MIME envelope of a message, as its card words it. */

export const formatNames: Record<MessageSignature["format"], string> = {
    pgp: "OpenPGP",
    smime: "S/MIME",
};

/** How the signature is attached to what it signs, for a reader who never saw the source. */
export const structureNames: Record<MessageSignature["structure"], string> = {
    multipart_signed: "Separate part (multipart/signed)",
    opaque: "Wrapped around the content (application/pkcs7-mime)",
    inline: "Inside the text (inline PGP)",
    attached_file: "Attached next to the file it signs",
};

export function signatureIssues(analysis: MessageSignatureAnalysis): Issue[] {
    return [
        ...(analysis.issues ?? []),
        ...analysis.signatures.flatMap((s) => s.issues ?? []),
        ...(analysis.key_publication?.issues ?? []),
    ];
}

export const keySourceNames: Record<MessageSigner["key_source"], string> = {
    certificate: "Certificate in the signature",
    attached: "Attached to the message",
    autocrypt: "Autocrypt header of the message",
    wkd: "Web Key Directory of the domain",
    openpgpkey: "DNS of the domain (OPENPGPKEY)",
    keyserver: "Keyserver",
};

export const lookupNames: Record<KeyLookup["source"], string> = {
    wkd: "Web Key Directory",
    openpgpkey: "DNS (OPENPGPKEY)",
    keyserver: "Keyserver",
};

export const lookupStatusNames: Record<KeyLookup["status"], string> = {
    found: "publishes this key",
    other_key: "does not publish this key",
    absent: "nothing published",
    failed: "no usable answer",
};

/** Whether a reader who looks the address up gets the key, in the line of its card. */
export function publicationVerdict(p: KeyPublication): { status: CheckStatus; summary: string } {
    const found = p.lookups.filter((l) => l.status === "found");
    if (found.length > 0) {
        return {
            status: "pass",
            summary: `Found through ${found.map((l) => lookupNames[l.source]).join(", ")}`,
        };
    }
    if (p.lookups.some((l) => l.status === "failed")) {
        return { status: "neutral", summary: "Not found, but not every lookup got an answer" };
    }
    return { status: "neutral", summary: "Not found where mail clients look for it" };
}

/** What became of a signature, in the line of its card. */
export function signatureVerdict(s: MessageSignature): { status: CheckStatus; summary: string } {
    switch (s.status) {
        case "valid":
            return {
                status: "pass",
                summary: s.signer?.name
                    ? `Matches the content, signed as ${s.signer.name}`
                    : "Matches the content",
            };
        case "invalid":
            return { status: "fail", summary: "The content was altered after being signed" };
        case "unverifiable":
            return { status: "neutral", summary: "Could not be verified" };
        case "unsupported":
            return { status: "neutral", summary: "Not supported by this report" };
        case "not_checked":
            return { status: "neutral", summary: "Found, not verified" };
    }
}

/** What the card says before it is opened. */
export function messageSignatureStatus(analysis: MessageSignatureAnalysis): SectionStatus {
    const { signatures } = analysis;
    if (signatures.some((s) => s.status === "invalid")) {
        return { label: "Altered content", tone: "danger", needsAttention: true };
    }
    const status = sectionStatus(signatureIssues(analysis));
    if (status.needsAttention) return status;
    if (signatures.length === 0) {
        return { label: "Encrypted", tone: "muted", needsAttention: false };
    }
    if (signatures.every((s) => s.status === "valid")) {
        return { label: "Valid", tone: "success", needsAttention: false };
    }
    return { label: "Not verified", tone: "muted", needsAttention: false };
}
