import { describe, expect, it } from "vitest";

import type { MessageSignatureAnalysis } from "#lib/api/types.gen.js";
import { messageSignatureStatus, publicationVerdict } from "#lib/signature.js";

const signed: MessageSignatureAnalysis = {
    signatures: [{ format: "pgp", structure: "multipart_signed", status: "not_checked" }],
};

describe("messageSignatureStatus", () => {
    it("does not claim anything of a signature nobody checked", () => {
        expect(messageSignatureStatus(signed)).toMatchObject({
            label: "Not verified",
            needsAttention: false,
        });
    });

    it("says that the content was altered, whatever else is wrong", () => {
        const status = messageSignatureStatus({
            signatures: [{ ...signed.signatures[0], status: "invalid" }],
        });
        expect(status).toMatchObject({ label: "Altered content", needsAttention: true });
    });

    it("calls the message valid only when every signature is", () => {
        const valid = { ...signed.signatures[0], status: "valid" as const };
        expect(messageSignatureStatus({ signatures: [valid] }).label).toBe("Valid");
        expect(
            messageSignatureStatus({ signatures: [valid, { ...valid, status: "unsupported" }] })
                .label,
        ).toBe("Not verified");
    });

    it("asks for attention when there is something to fix", () => {
        const status = messageSignatureStatus({
            signatures: [
                {
                    ...signed.signatures[0],
                    issues: [
                        {
                            type: "signature_malformed",
                            category: "deliverability",
                            severity: "medium",
                            message: "",
                        },
                    ],
                },
            ],
        });
        expect(status.needsAttention).toBe(true);
    });

    it("says that a message is encrypted", () => {
        expect(messageSignatureStatus({ signatures: [], encryption: "smime" }).label).toBe(
            "Encrypted",
        );
    });
});

describe("publicationVerdict", () => {
    const lookup = (source: "wkd" | "openpgpkey", status: "found" | "absent" | "failed") => ({
        source,
        status,
        location: "",
    });

    it("needs a single place to publish the key", () => {
        const verdict = publicationVerdict({
            address: "alice@example.com",
            lookups: [lookup("wkd", "found"), lookup("openpgpkey", "failed")],
        });
        expect(verdict.status).toBe("pass");
    });

    it("does not call unpublished what it could not look up", () => {
        const verdict = publicationVerdict({
            address: "alice@example.com",
            lookups: [lookup("wkd", "absent"), lookup("openpgpkey", "failed")],
        });
        expect(verdict.summary).toContain("not every lookup got an answer");
    });
});
