import type { Issue, MessageSignature, MessageSignatureAnalysis } from "#lib/api/types.gen.js";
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
    return [...(analysis.issues ?? []), ...analysis.signatures.flatMap((s) => s.issues ?? [])];
}

/** What the card says before it is opened. */
export function messageSignatureStatus(analysis: MessageSignatureAnalysis): SectionStatus {
    const status = sectionStatus(signatureIssues(analysis));
    if (status.needsAttention) return status;
    if (analysis.signatures.length === 0) {
        return { label: "Encrypted", tone: "muted", needsAttention: false };
    }
    return { label: "Not verified", tone: "muted", needsAttention: false };
}
