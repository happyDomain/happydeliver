import { describe, expect, it } from "vitest";

import type { MessageSignatureAnalysis } from "#lib/api/types.gen.js";
import { messageSignatureStatus } from "#lib/signature.js";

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
