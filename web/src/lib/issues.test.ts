import { describe, expect, it } from "vitest";

import type { ContentAnalysis, DnsResults, HeaderAnalysis, Issue } from "#lib/api/types.gen.js";
import {
    adviceAnchorsBySymbol,
    attachmentAnchor,
    compareBySeverity,
    contentAnchor,
    contentIssues,
    groupByChange,
    isActionable,
    reverseDnsAdviceAnchors,
    issueLabel,
    issueObserver,
    listed,
} from "#lib/issues.js";

/** A content issue with only the fields these tests care about. */
function issue(fields: Partial<Issue>): Issue {
    return {
        type: "suspicious_link",
        category: "security",
        severity: "medium",
        message: "something",
        ...fields,
    };
}

describe("adviceAnchorsBySymbol", () => {
    it("points a symbol at the check showing the finding it raised", () => {
        const anchors = adviceAnchorsBySymbol({
            issues: {
                images: [issue({ type: "missing_alt" })],
                markup: [issue({ type: "hidden_text", source: "rspamd", symbol: "ZERO_FONT" })],
            },
        });

        expect(anchors).toEqual({
            ZERO_FONT: { id: contentAnchor("markup"), section: "Content Analysis" },
        });
    });

    it("points a reverse DNS rule at the check explaining it", () => {
        const headers = {
            has_mime_structure: true,
            issues: {
                received_chain: [
                    issue({ type: "ptr_unresolved_at_receipt", corroborated_by: ["RDNS_NONE"] }),
                ],
            },
        } as HeaderAnalysis;
        const dns = {
            issues: {
                fcrdns: [issue({ type: "fcrdns_mismatch", corroborated_by: ["RDNS_DNSFAIL"] })],
            },
        } as unknown as DnsResults;

        expect(adviceAnchorsBySymbol(undefined, undefined, headers, dns)).toEqual({
            RDNS_NONE: { id: "email-path", section: "Email Path" },
            RDNS_DNSFAIL: { id: "dns-fcrdns", section: "DNS" },
        });
        expect(reverseDnsAdviceAnchors(headers, dns)).toEqual({
            RDNS_NONE: { id: "email-path", section: "Email Path" },
            RDNS_DNSFAIL: { id: "dns-fcrdns", section: "DNS" },
        });
    });

    it("points a symbol at our finding when it only corroborated it", () => {
        const anchors = adviceAnchorsBySymbol({
            issues: {
                images: [
                    issue({ type: "excessive_images", corroborated_by: ["R_SUSPICIOUS_IMAGES"] }),
                ],
            },
        });

        expect(anchors).toEqual({
            R_SUSPICIOUS_IMAGES: { id: contentAnchor("images"), section: "Content Analysis" },
        });
    });

    it("points a symbol about one link at the links", () => {
        const anchors = adviceAnchorsBySymbol({
            links: [
                {
                    url: "https://example.com",
                    status: "suspicious",
                    issues: [
                        issue({ corroborated_by: ["REDIRECTOR_URL", "URL_REDIRECTOR_NESTED"] }),
                    ],
                },
            ],
        });

        expect(anchors).toEqual({
            REDIRECTOR_URL: { id: contentAnchor("links"), section: "Content Analysis" },
            URL_REDIRECTOR_NESTED: { id: contentAnchor("links"), section: "Content Analysis" },
        });
    });

    it("points a symbol about one image at the images", () => {
        const anchors = adviceAnchorsBySymbol({
            images: [{ has_alt: true, issues: [issue({ symbol: "R_SUSPICIOUS_IMAGES" })] }],
        });

        expect(anchors).toEqual({
            R_SUSPICIOUS_IMAGES: { id: contentAnchor("images"), section: "Content Analysis" },
        });
    });

    it("names the anchor of a check after it, dashes for underscores", () => {
        expect(contentAnchor("text_alternative")).toBe("content-text-alternative");
    });

    it("points a symbol of a report from before the checks at the section", () => {
        const anchors = adviceAnchorsBySymbol({
            html_issues: [issue({ type: "hidden_text", symbol: "ZERO_FONT" })],
        });

        expect(anchors).toEqual({
            ZERO_FONT: { id: "content-details", section: "Content Analysis" },
        });
    });

    it("points what the filter said of the files at the attachments section", () => {
        const anchors = adviceAnchorsBySymbol(undefined, {
            has_attachments: true,
            issues: [issue({ type: "attachment_risk", symbol: "BOGUS_ENCRYPTED_AND_TEXT" })],
            attachments: [
                {
                    sha256: "0",
                    size: 1,
                    issues: [issue({ type: "type_mismatch", symbol: "MIME_BAD_ATTACHMENT" })],
                },
            ],
        });

        expect(anchors).toEqual({
            BOGUS_ENCRYPTED_AND_TEXT: { id: "attachment-details", section: "Attachment Analysis" },
            MIME_BAD_ATTACHMENT: { id: attachmentAnchor(0), section: "Attachment Analysis" },
        });
    });

    it("names the anchor of an attachment after its place in the list", () => {
        expect(attachmentAnchor(0)).toBe("attachment-1");
        expect(attachmentAnchor()).toBe("attachment-details");
    });

    it("survives a report with no content issues at all", () => {
        expect(adviceAnchorsBySymbol(undefined)).toEqual({});
        expect(adviceAnchorsBySymbol({})).toEqual({});
    });
});

describe("issueLabel", () => {
    it("names a type rather than printing the enum", () => {
        expect(issueLabel("missing_alt")).toBe("Missing alt text");
        expect(issueLabel("homograph_url")).toBe("Look-alike URL");
    });

    it("names what a message carries as well as what it says", () => {
        // One vocabulary, two readings: an attachment finding is labelled by
        // the same table as a body one.
        expect(issueLabel("malware_detected")).toBe("Malware detected");
        expect(issueLabel("double_extension")).toBe("Deceptive double extension");
    });

    it("still reads as something for a type the API added and we have not", () => {
        // Not reachable through the type, but reachable from an older front end
        // talking to a newer server.
        expect(issueLabel("some_new_kind" as Issue["type"])).toBe("some new kind");
    });
});

describe("issueObserver", () => {
    it("says nothing about what happyDeliver read for itself", () => {
        expect(issueObserver({ source: undefined })).toBeUndefined();
        expect(issueObserver({ source: "self" })).toBeUndefined();
    });

    it("names whoever else observed it", () => {
        expect(issueObserver({ source: "rspamd" })).toBe("rspamd");
        expect(issueObserver({ source: "clamav" })).toBe("clamav");
        expect(issueObserver({ source: "virustotal" })).toBe("virustotal");
    });
});

describe("compareBySeverity", () => {
    const sorted = (...severities: string[]) =>
        severities
            .map((severity, i) =>
                issue({ severity: severity as Issue["severity"], message: `${severity}${i}` }),
            )
            .sort(compareBySeverity)
            .map(({ message }) => message);

    it("puts the gravest first, keeping the order of those it does not separate", () => {
        expect(sorted("info", "medium", "critical", "low", "medium", "high")).toEqual([
            "critical2",
            "high5",
            "medium1",
            "medium4",
            "low3",
            "info0",
        ]);
    });

    it("puts a severity it does not know last", () => {
        expect(sorted("brand_new", "info")).toEqual(["info1", "brand_new0"]);
    });
});

describe("groupByChange", () => {
    it("takes the same defect with the same advice as one change", () => {
        const groups = groupByChange([
            issue({ type: "unreachable_link", advice: "Fix it", location: "a" }),
            issue({ type: "missing_alt", advice: "Describe it", location: "img" }),
            issue({ type: "unreachable_link", advice: "Fix it", location: "b" }),
            issue({ type: "unreachable_link", advice: "Other", location: "c" }),
        ]);

        expect(groups.map((g) => g.map((i) => i.location))).toEqual([["a", "b"], ["img"], ["c"]]);
    });
});

describe("contentIssues", () => {
    it("reads the checks, then the links and the images, and a report from before them", () => {
        const all = contentIssues({
            html_issues: [issue({ location: "legacy" })],
            issues: { structure: [issue({ location: "structure" })] },
            links: [
                {
                    url: "https://example.com",
                    status: "valid",
                    issues: [issue({ location: "link" })],
                },
            ],
            images: [{ has_alt: true, issues: [issue({ location: "image" })] }],
        } as ContentAnalysis);

        expect(all.map((i) => i.location)).toEqual(["legacy", "structure", "link", "image"]);
    });
});

describe("isActionable", () => {
    it("calls for a change from medium up, and only suggests one below", () => {
        const actionable = (["critical", "high", "medium", "low", "info"] as const).filter(
            (severity) => isActionable({ severity }),
        );
        expect(actionable).toEqual(["critical", "high", "medium"]);
    });
});

describe("listed", () => {
    it("gives nothing for a check without issues", () => {
        expect(listed([])).toBeUndefined();
        expect(listed(undefined)).toBeUndefined();
        expect(listed([issue({})])).toHaveLength(1);
    });
});

describe("adviceAnchorsBySymbol on header issues", () => {
    it("points a symbol corroborating a header issue at the line of its header", () => {
        const headers = {
            has_mime_structure: true,
            headers: { "message-id": { present: true } },
            issues: {
                headers: [
                    issue({
                        type: "invalid_message_id",
                        location: "Message-ID",
                        corroborated_by: ["INVALID_MSGID"],
                    }),
                    issue({
                        type: "missing_header",
                        location: "X-Unknown",
                        corroborated_by: ["MISSING_X_UNKNOWN"],
                    }),
                ],
            },
        } as HeaderAnalysis;

        expect(adviceAnchorsBySymbol(undefined, undefined, headers)).toEqual({
            INVALID_MSGID: { id: "header-message-id", section: "Header Analysis" },
        });
    });
});
