import type {
    AttachmentAnalysis,
    ContentAnalysis,
    DnsResults,
    HeaderAnalysis,
    Issue,
} from "#lib/api/types.gen.js";

/**
 * Readable name for an issue type.
 *
 * The report used to print the raw enum ("missing_alt", "unreplaced_template"), which reads
 * as a database value rather than as a finding. The label is what a reader sees as the title
 * of the alert, so it names the defect, not the code.
 */
const issueLabels: Record<Issue["type"], string> = {
    broken_html: "Broken HTML",
    missing_plaintext: "No plain text part",
    missing_alt: "Missing alt text",
    excessive_images: "Too many images",
    excessive_links: "Too many links",
    obfuscated_url: "Obfuscated URL",
    suspicious_link: "Suspicious link",
    dangerous_html: "Dangerous HTML",
    unreplaced_template: "Unreplaced merge field",
    truncated_body: "Body cut short",
    unreachable_link: "Unreachable link",
    excessive_redirects: "Too many redirections",
    hidden_text: "Hidden text",
    image_only_content: "Image-only content",
    attachment_risk: "Risky attachment",
    link_reputation: "Link reputation",
    homograph_url: "Look-alike URL",
    client_compat: "Client compatibility",
    text_html_mismatch: "Text and HTML out of sync",
    low_contrast: "Low contrast",
    sender_domain_mismatch: "Links off the sender's domain",
    // What a message carries alongside its body.
    malware_detected: "Malware detected",
    type_mismatch: "Content is not what it claims",
    double_extension: "Deceptive double extension",
    dangerous_extension: "Dangerous file extension",
    macro_detected: "Macros in a document",
    pdf_active_content: "Active content in a PDF",
    executable_content: "Executable attachment",
    script_content: "Script in an attachment",
    password_protected: "Password-protected archive",
    nested_archive: "Nested archive",
    archive_bomb: "Archive bomb",
    scan_error: "Scanner could not answer",
    scan_skipped: "Not fully scanned",
    missing_header: "Missing required header",
    invalid_message_id: "Malformed Message-ID",
    message_id_not_fqdn: "Message-ID without a domain",
    reply_without_references: "Reply without a thread",
    reply_to_missing_noreply: "No-reply sender without a Reply-To",
    duplicate_header: "Header appears more than once",
    invalid_date: "Unreadable Date header",
    invalid_mime_version: "Unexpected MIME-Version",
    invalid_address: "Malformed address header",
    domain_misaligned: "From domain is not aligned with SPF or DKIM",
    domain_relaxed_aligned: "From domain is only loosely aligned",
    return_path_misaligned: "Return-Path is not aligned with the From domain",
    dkim_misaligned: "DKIM is not aligned with the From domain",
    spf_missing: "No SPF record",
    spf_invalid: "Invalid SPF record",
    spf_include_invalid: "Broken SPF include",
    spf_too_many_lookups: "Too many SPF lookups",
    spf_all_pass: "SPF authorizes every server",
    spf_all_neutral: "SPF says nothing about other servers",
    spf_all_softfail: "SPF only soft-fails other servers",
    spf_void_lookups: "SPF lookups return nothing",
    spf_ptr: "SPF uses the ptr mechanism",
    dkim_missing: "Message is not DKIM-signed",
    dkim_invalid: "Invalid DKIM key",
    dkim_sha1: "DKIM signs with SHA-1",
    dkim_key_short: "DKIM key too short",
    dkim_key_weak: "Weak DKIM key",
    mx_missing: "No MX record",
    mx_invalid: "Invalid MX records",
    mx_null: "Domain declares it accepts no mail",
    mx_cname: "MX record points to an alias",
    mx_no_ipv6: "MX hosts have no IPv6 address",
    domain_unreachable: "Domain cannot receive mail",
    helo_spf_missing: "HELO hostname publishes no SPF policy",
    helo_spf_invalid: "SPF policy of the HELO hostname does not validate",
    dmarc_missing: "No DMARC record",
    dmarc_invalid: "DMARC record is invalid",
    dmarc_policy_none: "DMARC policy only monitors (p=none)",
    dmarc_policy_quarantine: "DMARC policy could be stricter",
    dmarc_test_mode: "DMARC test mode is on (t=y)",
    dmarc_pct: "DMARC policy applies to part of the mail",
    dmarc_pct_deprecated: "DMARC record uses the deprecated pct= tag",
    dmarc_pct_ignored: "DMARC record uses pct=, which RFC 9989 removes",
    dmarc_records_discarded: "A DMARC record is discarded",
    dmarc_unknown_tag: "DMARC record holds a tag receivers ignore",
    dmarc_org_domain_divergence: "Organizational domain differs by the Public Suffix List",
    dmarc_sp_weaker: "Subdomains are less protected than the domain",
    dmarc_np_weaker: "Non-existent subdomains are less protected",
    dmarc_report_uri_invalid: "DMARC reporting address is invalid",
    dmarc_report_uri_unsupported: "Some receivers cannot use a DMARC reporting address",
    dmarc_tag_case: "DMARC tag name is not in lower case",
    dmarc_deprecated_tags: "DMARC record uses deprecated tags",
    dmarc_no_rua: "DMARC asks for no aggregate report",
    dmarc_report_unauthorized: "Report destination has not authorized your reports",
    dmarc_inherited: "DMARC policy inherited from the parent domain",
    ptr_missing: "Sending IP has no valid reverse DNS",
    ptr_multiple: "Sending IP has several PTR records",
    fcrdns_mismatch: "Reverse DNS is not forward-confirmed",
    helo_ptr_mismatch: "HELO hostname differs from reverse DNS",
    helo_invalid: "HELO name is not a valid host name",
    ptr_unresolved_at_receipt: "Reverse DNS failed when the message arrived",
    ptr_changed_since_receipt: "Reverse DNS changed since the message arrived",
    helo_unresolvable: "HELO hostname does not resolve",
    helo_forward_mismatch: "HELO hostname does not point to the sending IP",
    helo_literal_mismatch: "HELO address is not the sending IP",
    domain_disposable: "Domain hands out disposable addresses",
    domain_free_provider: "Domain is a free mailbox provider",
    domain_lapsing: "Domain is being deleted",
    domain_expiring: "Domain expires soon",
    domain_young: "Domain was registered recently",
    auth_unavailable: "Authentication could not be evaluated",
    auth_unevaluated: "No verdict reported",
    spf_fail: "SPF fails",
    spf_softfail: "SPF soft-fails",
    spf_neutral: "SPF is neutral about the sending server",
    spf_permerror: "SPF record cannot be evaluated",
    spf_temperror: "SPF lookup failed temporarily",
    spf_helo_fail: "SPF fails for the HELO hostname",
    dkim_fail: "DKIM signature does not verify",
    dkim_temperror: "DKIM key lookup failed temporarily",
    dkim_extra_fail: "One of the DKIM signatures does not verify",
    dmarc_fail: "DMARC fails",
    dmarc_permerror: "DMARC record could not be evaluated",
    dmarc_temperror: "DMARC lookup failed temporarily",
    iprev_fail: "Sending IP has no valid reverse DNS",
    iprev_error: "Reverse DNS could not be checked",
    tls_missing: "Message was not delivered over TLS",
    x_aligned_from_fail: "Envelope sender and From are in different domains",
    x_google_dkim_fail: "Google's internal DKIM signature does not verify",
    arc_fail: "ARC chain does not verify",
    bimi_declined: "BIMI is declined",
    bimi_not_honored: "The receiver did not honor your BIMI record",
    bimi_missing: "No BIMI record",
    bimi_dmarc_not_enforced: "BIMI logo will not be displayed: DMARC is not enforced",
    bimi_invalid: "BIMI record is invalid",
    bimi_unverified: "BIMI is published but does not validate",
    bimi_vmc_missing: "No mark certificate vouches for the BIMI logo",
    bimi_check_warning: "A BIMI check has a reservation",
    rbl_listed: "Sending address is blacklisted",
    rbl_network_listed: "Network of the sending address is listed",
    domain_listed: "Domain is on a blocklist",
    dns_lookup_failed: "A DNS lookup failed",
    mta_sts_missing: "No MTA-STS policy",
    mta_sts_invalid: "MTA-STS record is invalid",
    mta_sts_policy_unreachable: "MTA-STS policy cannot be fetched",
    mta_sts_policy_invalid: "MTA-STS policy is invalid",
    mta_sts_max_age_short: "MTA-STS policy is cached briefly",
    mta_sts_mode_testing: "MTA-STS policy is not enforced",
    mta_sts_mx_mismatch: "MTA-STS policy does not cover every MX",
    tls_rpt_missing: "No TLS-RPT record",
    tls_rpt_invalid: "TLS-RPT record is invalid",
    dnssec_unsigned: "Zone is not signed with DNSSEC",
    dnssec_unvalidated: "DNSSEC could not be validated",
    dnssec_broken: "DNSSEC validation fails",
    smtp_unreachable: "Mail server unreachable",
    smtp_banner_invalid: "Mail server does not greet",
    smtp_ehlo_failed: "Mail server refuses EHLO",
    smtp_starttls_missing: "Mail server does not offer STARTTLS",
    smtp_starttls_failed: "STARTTLS handshake fails",
    smtp_cert_invalid: "Mail server certificate is not trusted",
    smtp_cert_expiring: "Mail server certificate expires soon",
    smtp_ptr_missing: "Mail server has no reverse DNS",
    smtp_fcrdns_mismatch: "Mail server reverse DNS is not forward-confirmed",
    smtp_null_sender_rejected: "Bounces are refused",
    smtp_postmaster_rejected: "postmaster@ is refused",
    smtp_open_relay: "Open relay",
    smtp_auth_plaintext: "Authentication offered in clear",
    smtp_no_ipv6: "Mail servers unreachable over IPv6",
    smtp_dane_mismatch: "Certificate does not match the TLSA records",
    smtp_mta_sts_cert_invalid: "Certificate invalid under the enforced MTA-STS policy",
    smtp_probe_skipped: "Some mail servers were not probed",
    smtp_probe_inconclusive: "Mail servers could not be probed",
};

export function issueLabel(type: Issue["type"]): string {
    // A type the API added and the front end has not caught up with still has to read as
    // something: fall back on the enum with its underscores opened up.
    return issueLabels[type] ?? type.replace(/_/g, " ");
}

/**
 * Readable name for the reading an issue answers.
 *
 * The category is what the report groups by, so this is a section heading rather than a
 * label on an alert: it names what the reader is about to be shown, not the enum the API
 * sent.
 */
const categoryLabels: Record<Issue["category"], string> = {
    security: "Security",
    deliverability: "Deliverability",
    content: "Content",
    rendering: "Rendering",
    accessibility: "Accessibility",
};

export function categoryLabel(category: Issue["category"]): string {
    return categoryLabels[category] ?? String(category).replace(/_/g, " ");
}

/**
 * The order the groups are read in, which is an editorial decision and not the alphabet:
 * what may harm whoever opens the message first, then what keeps it out of the inbox, then
 * what it says, then what it looks like, then the recipients it leaves out.
 *
 * A category absent from this list is not dropped: it is shown after the ones that are, so
 * that a reading the API adds before the front end catches up still reaches a reader.
 */
const categoryOrder: Issue["category"][] = [
    "security",
    "deliverability",
    "content",
    "rendering",
    "accessibility",
];

/**
 * How grave a finding is, as a number, so that the list can be put in that order.
 *
 * The alert's colour says the same thing, but only three ways: critical and high share one
 * red, low and info one blue. The order is what separates them, which is the other half of
 * why the severity is no longer named in a badge of its own.
 */
const severityRank: Record<Issue["severity"], number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
};

export type Severity = Issue["severity"];

/** Anything the report shows in an alert: a content issue, a header one. */
type Severe = { severity: Severity };

/** Severities that call for a change, as opposed to those that suggest one. */
export function isActionable(issue: Severe): boolean {
    return (
        issue.severity === "critical" || issue.severity === "high" || issue.severity === "medium"
    );
}

/**
 * The issues of a check, or nothing when it has none: a check given no issues says how it
 * came out by its own status, as not every verdict calls for a change.
 */
export function listed(issues?: Issue[]): Issue[] | undefined {
    return issues && issues.length > 0 ? issues : undefined;
}

/**
 * Orders findings gravest first, leaving those the severity does not separate in the order
 * they were given. A severity this front end does not know sorts last rather than first, so
 * that a level the API adds cannot quietly take the top of every list.
 */
export function compareBySeverity(a: Severe, b: Severe): number {
    return (
        (severityRank[a.severity] ?? Number.MAX_SAFE_INTEGER) -
        (severityRank[b.severity] ?? Number.MAX_SAFE_INTEGER)
    );
}

/**
 * The issues calling for the same change, together, in the order each first appears: the
 * same defect with the same advice is one change, however many records, links or lists it is
 * found on.
 */
export function groupByChange(issues: Issue[]): Issue[][] {
    const groups = new Map<string, Issue[]>();
    for (const issue of issues) {
        const key = `${issue.type}\n${issue.advice ?? ""}`;
        groups.set(key, [...(groups.get(key) ?? []), issue]);
    }
    return [...groups.values()];
}

/** One issue together with its position in html_issues, which is what its anchor is made of. */
export type PlacedIssue = { issue: Issue; index: number };

/**
 * The issues of one reading, in the order the checks reported them.
 *
 * The category is optional because a report is read long after it was produced: one written
 * before the analysis recorded a category carries none, and nothing can be recomputed for it
 * afterwards. The category comes from the check that reported the finding, and a stored issue
 * keeps only its type, which deliberately does not map onto one reading. Such issues are shown
 * as they always were, in one run under no heading.
 */
export type IssueGroup = {
    category?: Issue["category"];
    issues: PlacedIssue[];
};

/**
 * The issues grouped by the reading they answer, ready to be shown section by section.
 *
 * Each issue keeps the index it had in the list it came from, which keys it in the page.
 *
 * Within a group the gravest findings come first: a reader opening a section is looking for
 * what to fix, and a section that opens on an informational remark buries it. Findings of
 * equal gravity keep the order the analysis produced them in, which is itself deliberate:
 * the checks run in the order their findings are meant to be read.
 *
 * A severity the front end does not know sorts last rather than first, so that a level the
 * API adds cannot quietly take the top of every section.
 */
export function groupIssuesByCategory(issues?: Issue[]): IssueGroup[] {
    const groups = new Map<Issue["category"] | undefined, PlacedIssue[]>();

    issues?.forEach((issue, index) => {
        // A report produced before the analysis recorded a reading carries none. It is
        // keyed under undefined rather than under a reading invented for it, and comes out
        // last, unheaded: the alternative is filing findings under a heading nobody
        // measured them against.
        const category = issue.category || undefined;

        const group = groups.get(category);
        if (group) group.push({ issue, index });
        else groups.set(category, [{ issue, index }]);
    });

    const known = categoryOrder.filter((category) => groups.has(category));
    const unknown = [...groups.keys()].filter(
        (category) => category !== undefined && !categoryOrder.includes(category),
    );
    const uncategorised = groups.has(undefined) ? [undefined] : [];

    return [...known, ...unknown, ...uncategorised].map((category) => ({
        category,
        // Array.prototype.sort is stable, which is what keeps the analysis's own order
        // between findings the severity does not separate.
        issues: (groups.get(category) ?? [])
            .slice()
            .sort((a, b) => compareBySeverity(a.issue, b.issue)),
    }));
}

/**
 * Who observed an issue, phrased for a reader.
 *
 * An issue with no source is one happyDeliver found by reading the message itself, which is
 * the default and needs no mention. Only a finding that came from elsewhere says so — the
 * spam filter, an antivirus engine — because that tells the reader where to go and look it
 * up.
 */
export function issueObserver(issue: Pick<Issue, "source">): string | undefined {
    return !issue.source || issue.source === "self" ? undefined : issue.source;
}

/** Anchor of a check of the content section, by its key in ContentIssues. */
export function contentAnchor(check: string): string {
    return `content-${check.replaceAll("_", "-")}`;
}

/**
 * Every issue of a content analysis: those of its checks, then those of its links and its
 * images. A report from before the issues were listed by check has them all in html_issues.
 */
export function contentIssues(content?: ContentAnalysis): Issue[] {
    return [
        ...(content?.html_issues ?? []),
        ...Object.values(content?.issues ?? {}).flatMap((issues) => issues ?? []),
        ...(content?.links ?? []).flatMap((link) => link.issues ?? []),
        ...(content?.images ?? []).flatMap((image) => image.issues ?? []),
    ];
}

/**
 * Anchor of an attachment of the attachments section, by its index in the analysis. Without
 * one, the section itself: what the filter said of the files without naming one of them is
 * shown at its top.
 */
export function attachmentAnchor(index?: number): string {
    return index === undefined ? "attachment-details" : `attachment-${index + 1}`;
}

/** Anchor of a header's line in the header section, by its name. */
export function headerAnchor(name: string): string {
    return `header-${name.toLowerCase()}`;
}

/** Where the advice for a symbol is shown: the anchor, and the section it is in. */
export interface AdviceAnchor {
    id: string;
    section: string;
}

/**
 * Symbol to the anchor of the check carrying its advice: one of the content section, the line
 * of a header, or the attachment the filter said it of.
 *
 * A symbol reaches the report one of two ways: it raised a finding of its own, or it
 * corroborated one of ours. Either way advice for it sits in another section of the page,
 * above or below, and the symbol table has no way of saying so: a reader seeing ZERO_FONT at
 * +1.00 cannot tell that an explanation of what to do about it is waiting there.
 */
export function adviceAnchorsBySymbol(
    content?: ContentAnalysis,
    attachments?: AttachmentAnalysis,
    headers?: HeaderAnalysis,
    dns?: DnsResults,
): Record<string, AdviceAnchor> {
    const anchors: Record<string, AdviceAnchor> = reverseDnsAdviceAnchors(headers, dns);
    const note = (issues: Issue[] | undefined, id: string, section: string) =>
        noteAnchors(anchors, issues, id, section);
    const inContent = (issues: Issue[] | undefined, id: string) =>
        note(issues, id, "Content Analysis");
    const inAttachments = (issues: Issue[] | undefined, id: string) =>
        note(issues, id, "Attachment Analysis");

    // A report from before the issues were listed by check shows them all on the section.
    inContent(content?.html_issues, "content-details");
    for (const [check, issues] of Object.entries(content?.issues ?? {})) {
        inContent(issues, contentAnchor(check));
    }
    for (const link of content?.links ?? []) inContent(link.issues, contentAnchor("links"));
    for (const image of content?.images ?? []) inContent(image.issues, contentAnchor("images"));

    // Each header issue is shown on the line of its header, when the analysis has one.
    for (const issue of headers?.issues?.headers ?? []) {
        if (!issue.location || !headers?.headers?.[issue.location.toLowerCase()]) continue;
        note([issue], headerAnchor(issue.location), "Header Analysis");
    }

    inAttachments(attachments?.issues, attachmentAnchor());
    (attachments?.attachments ?? []).forEach((attachment, index) =>
        inAttachments(attachment.issues, attachmentAnchor(index)),
    );

    return anchors;
}

/** Records the anchor of each issue's own symbol and of those corroborating it. */
function noteAnchors(
    anchors: Record<string, AdviceAnchor>,
    issues: Issue[] | undefined,
    id: string,
    section: string,
) {
    for (const issue of issues ?? []) {
        if (issue.symbol) anchors[issue.symbol] = { id, section };
        for (const other of issue.corroborated_by ?? []) anchors[other] = { id, section };
    }
}

/**
 * Reverse DNS rule (RDNS_NONE, RDNS_DNSFAIL) to the check explaining it: the Email Path when
 * the receiving server had no name for an address that resolves now, the PTR or FCrDNS check
 * when it still does not. The analyser names the rules on that issue's corroborated_by.
 *
 * Kept apart from the other anchors, as both SpamAssassin and rspamd name their rule
 * RDNS_NONE: these are the only ones that hold for the rules of either filter.
 */
export function reverseDnsAdviceAnchors(
    headers?: HeaderAnalysis,
    dns?: DnsResults,
): Record<string, AdviceAnchor> {
    const anchors: Record<string, AdviceAnchor> = {};
    noteAnchors(anchors, dns?.issues?.fcrdns, "dns-fcrdns", "DNS");
    noteAnchors(anchors, dns?.issues?.ptr, "dns-ptr", "DNS");
    noteAnchors(anchors, headers?.issues?.received_chain, "email-path", "Email Path");
    return anchors;
}
