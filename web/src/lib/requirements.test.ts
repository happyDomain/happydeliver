import { describe, expect, it } from "vitest";

import type { DnsResults, Issue } from "#lib/api/types.gen.js";
import { senderRequirements } from "#lib/requirements.js";

function issue(type: Issue["type"], message = `${type} found`): Issue {
    return { type, category: "deliverability", severity: "high", message, location: "example.com" };
}

/** A domain meeting every requirement it can tell, to be spoiled by each test. */
function dns(fields: Partial<DnsResults> = {}): DnsResults {
    return {
        from_domain: "example.com",
        spf_records: [{ domain: "example.com", record: "v=spf1 mx -all", valid: true }],
        dmarc_record: {
            record: "v=DMARC1; p=reject",
            domain: "example.com",
            policy: "reject",
            valid: true,
        },
        return_ok: { from: { domain: "example.com", status: "pass", has_mx: true } },
        ...fields,
    };
}

const byId = (d: DnsResults) => Object.fromEntries(senderRequirements(d).map((r) => [r.id, r]));

describe("senderRequirements", () => {
    it("meets what the domain tells, and leaves the rest to the providers", () => {
        const reqs = senderRequirements(dns());
        expect(reqs.filter((r) => r.scope === "domain").map((r) => r.state)).toEqual([
            "pass",
            "pass",
            "pass",
        ]);
        expect(reqs.filter((r) => r.scope !== "domain").every((r) => r.state === "unknown")).toBe(
            true,
        );
    });

    it("fails SPF without a record", () => {
        const spf = byId(
            dns({ spf_records: undefined, issues: { spf: [issue("spf_missing")] } }),
        ).spf;
        expect(spf.state).toBe("fail");
    });

    it("fails SPF when receivers would evaluate it as a permerror", () => {
        const spf = byId(
            dns({ issues: { spf: [issue("spf_too_many_lookups", "11 DNS lookups")] } }),
        ).spf;
        expect(spf).toMatchObject({ state: "fail", detail: "11 DNS lookups" });
    });

    it("warns about an SPF record letting anyone pass", () => {
        expect(byId(dns({ issues: { spf: [issue("spf_all_pass")] } })).spf.state).toBe("warn");
    });

    it("meets DMARC with p=none, and says where the record is inherited from", () => {
        const dmarc = byId(
            dns({
                from_domain: "mail.example.com",
                dmarc_record: {
                    record: "v=DMARC1; p=none",
                    domain: "example.com",
                    policy: "none",
                    valid: true,
                },
            }),
        ).dmarc;
        expect(dmarc).toMatchObject({
            state: "pass",
            detail: "p=none, inherited from example.com",
        });
    });

    it("fails DMARC without a record", () => {
        expect(byId(dns({ dmarc_record: undefined })).dmarc.state).toBe("fail");
    });

    it("fails replies on a domain accepting no mail", () => {
        const replies = byId(
            dns({ return_ok: { from: { domain: "example.com", status: "fail" } } }),
        ).replies;
        expect(replies.state).toBe("fail");
    });
});
