import { describe, expect, it } from "vitest";

import type { BimiCheck, BimiRecord } from "#lib/api/types.gen.js";
import { bimiReason, bimiReasonOf, ownChecksStatus } from "#lib/bimi.js";

function record(...checks: Pick<BimiCheck, "name" | "status">[]): BimiRecord {
    return {
        selector: "default",
        domain: "mail.example.com",
        valid: true,
        checks: checks.map((c) => ({ ...c, description: c.name })),
    } as BimiRecord;
}

describe("bimiReason", () => {
    it("reads a certificate failure whatever its case", () => {
        expect(bimiReason("VMC did not validate")?.topic).toBe("certificate");
        expect(bimiReason(" vmc has expired. ")?.topic).toBe("certificate");
    });

    it("tells a logo mismatch from a broken logo", () => {
        expect(bimiReason("SVG in bimi-location did not match SVG in VMC")?.topic).toBe(
            "logo_mismatch",
        );
        expect(bimiReason("SVG did not validate")?.topic).toBe("logo");
    });

    it("points the authentication prerequisites at their verdicts", () => {
        expect(bimiReason("DMARC did not pass")?.link.href).toBe("#authentication-dmarc");
        expect(bimiReason("Insufficient authentication, DKIM required")?.link.href).toBe(
            "#authentication-dkim",
        );
        expect(bimiReason("SPF +all detected")?.link.href).toBe("#authentication-spf");
    });

    it("knows nothing of a reason another implementation wrote", () => {
        expect(bimiReason("logo rejected by policy")).toBeUndefined();
    });
});

describe("bimiReasonOf", () => {
    it("skips the comments it does not know", () => {
        expect(bimiReasonOf(["2048-bit key", "Could not fetch SVG"])?.topic).toBe("logo");
        expect(bimiReasonOf([])).toBeUndefined();
    });
});

describe("ownChecksStatus", () => {
    const certificate = bimiReason("VMC did not validate")!;
    const logo = bimiReason("SVG did not validate")!;

    it("passes when the same checks pass here, warnings included", () => {
        expect(ownChecksStatus(certificate, record({ name: "vmc", status: "warning" }))).toBe(
            "pass",
        );
    });

    it("fails when one of them fails here", () => {
        expect(
            ownChecksStatus(
                logo,
                record(
                    { name: "logo_fetch", status: "pass" },
                    { name: "logo_svg_tiny_ps", status: "fail" },
                    { name: "vmc", status: "pass" },
                ),
            ),
        ).toBe("fail");
    });

    it("says nothing when none of them ran", () => {
        expect(ownChecksStatus(certificate, record({ name: "vmc", status: "skipped" }))).toBe(
            undefined,
        );
        expect(ownChecksStatus(certificate, undefined)).toBeUndefined();
        expect(ownChecksStatus(bimiReason("SPF +all detected")!, record())).toBeUndefined();
    });
});
