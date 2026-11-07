# Conformance of `pkg/dmarc`

Each requirement of the specifications the package implements, with the
tests that hold it to it. The readings the package takes where the text
allows more than one are listed in [`doc.go`](doc.go).

## RFC 9989, DMARC

| Section | Requirement | Tests |
|---|---|---|
| 4.7 | Only registered tags are processed; unknown tags MUST be ignored | `TestRFC6376_3_2_Tags`, `TestRFC9989_9_3_HistoricTags` |
| 4.7 | `fo` MUST be ignored without a `ruf` tag | `TestRFC9989_4_7_FailureOptionsNeedRuf` |
| 4.7 | Without `np`, `sp`, or else `p`, MUST be applied to non-existent subdomains | `TestRFC9989_4_10_1_Assess` |
| 4.7 | Without `sp` (and `np`), `p` MUST be applied to subdomains | `TestRFC9989_4_10_1_Assess` |
| 4.7 | A record without `p` is treated as `p=none` (see 4.10.1) | `TestRFC9989_4_10_1_InvalidPolicy` |
| 4.7 | Receivers sending reports MUST support `mailto:`; unsupported schemes MUST be ignored | `TestRFC9989_4_8_DMARCURI` (`Usable`) |
| 4.7 | `t=y` asks for the policy one level below; it has no effect on `none` | `TestRFC9989_4_10_1_Assess` |
| 4.7 | `v` MUST be the first tag, its value exactly `DMARC1`, or the entire record MUST be ignored | `TestRFC9989_4_7_Version`, `TestRFC9989_4_8_DMARCVersion` |
| 4.8 | A record MUST comply with the formal definition | `TestABNFOracle_*`, `FuzzURI`, `TestRFC9989_4_8_*` |
| 4.8 | Syntax errors in the remainder MUST be discarded in favor of defaults, or ignored | `TestRFC9989_4_8_SyntaxErrorsTakeDefaults` |
| 4.8 | Commas and exclamation points in a `dmarc-uri` MUST be encoded | `TestRFC9989_4_8_DMARCURIList`, `TestRFC9989_4_8_DMARCURI` |
| 4.8 | The obsolete report size is to be ignored | `TestRFC9989_4_8_DMARCURI` |
| 4.10 | No more than eight queries, by the shortcut of step 4 | `TestRFC9989_B4_2_DeepTreeWalk`, `TestRFC9989_4_10_Step4_EightLabels` |
| 4.10 | Steps 2 and 6: records not starting with the version are discarded, several at one name all are | `TestRFC9989_4_10_Step2_MultipleRecordsDiscarded` |
| 4.10 | Steps 2 and 6: a single record with `psd=n` or `psd=y` stops the walk | `TestRFC9989_4_10_Step2_StopOnPSD` |
| 4.10.1 | The record applied is the one of the Author Domain, else its Organizational Domain, else its PSD | `TestRFC9989_4_10_1_Discovery` |
| 4.10.1 | `p` for the Author Domain; `sp` for an existing subdomain, `np` for a non-existent one | `TestRFC9989_4_10_1_Assess`, `TestRFC9989_4_10_1_UndeterminedExistence` |
| 4.10.1 | No valid `p`, or an invalid `sp` or `np`: with a valid `rua` URI, MUST act as `p=none`; otherwise no DMARC processing | `TestRFC9989_4_10_1_InvalidPolicy`, `TestRFC9989_4_10_1_PolicyValidity` |
| 4.10.1 | No record found: Mail Receivers MUST NOT apply DMARC | `TestRFC9989_4_10_1_NoRecord`, `TestRFC9989_5_3_Evaluate` |
| 4.10.2 | The Organizational Domain: `psd=n`, the domain below a `psd=y`, or the fewest labels | `TestRFC9989_B4_1_SimpleExample`, `TestRFC9989_B4_3_PSDExample`, `TestRFC9989_4_10_2_Examples`, `TestRFC9989_4_10_2_Rules` |
| 4.4, 4.10.2 | Strict alignment compares the domains, relaxed alignment their Organizational Domains | `TestRFC9989_B4_Alignment` |
| 5.3.1 | A U-label Author Domain MUST be converted to an A-label | `TestRFC9989_5_3_1_ALabels`, `TestRFC9989_B4_Alignment` |
| 5.3.1 | Zero or more than one Author Domain: validation is not possible | `TestRFC9989_5_3_Evaluate` |
| 5.3.2 to 5.3.5 | No record, no DMARC; any aligned passing identifier makes the message pass | `TestRFC9989_B4_Evaluation`, `TestRFC9989_5_3_Evaluate` |
| 5.3.6 | A DNS query that does not complete leaves the message neither passing nor failing | `TestRFC9989_5_3_6_*` |

Out of the scope of the package: the actions of Domain Owners and PSOs
(sections 5.1 and 5.2), and the storing and sending of reports (sections
5.3.7 to 5.3.9).

## RFC 6376, DKIM, for the tag-list syntax DMARC takes (RFC 9989 section 4.7)

| Section | Requirement | Tests |
|---|---|---|
| 3.2 | Tags MUST be interpreted in a case-sensitive manner | `TestRFC6376_3_2_Tags` |
| 3.2 | A tag MUST NOT occur twice; if it does, the entire tag-list is invalid | `TestRFC6376_3_2_Tags`, `TestRFC9989_4_10_InvalidRecordIsNoRecord` |

## RFC 9990 and RFC 9991, external report destinations

| Section | Requirement | Tests |
|---|---|---|
| 9990 §4 | Outside the Organizational Domain of the record, the destination MUST be verified | `TestRFC9989_B2_3_ExternalFailureReports`, `TestRFC9990_4_SameOrganizationalDomain` |
| 9990 §4, steps 1 to 4 | The name queried, within the limits of DNS | `TestRFC9989_B2_3_ExternalFailureReports`, `TestRFC9990_4_Step4_DNSLimits` |
| 9990 §4, steps 5 to 8 | A record starting with `v=DMARC1` authorizes; none, or none that parses, does not | `TestRFC9990_4_Verification` |
| 9990 §4, step 9 | An override MUST use the same host; otherwise neither URI gets reports | `TestRFC9989_B2_4_OverridingDestination`, `TestRFC9990_4_Verification` |
| 9991 §5 | The same verification for `ruf` | `TestRFC9989_B2_3_ExternalFailureReports` |

## The examples of RFC 9989

| Appendix | Tests |
|---|---|
| B.2.1 to B.2.5, Domain Owner records | `TestRFC9989_B2_Records`, `TestRFC9989_B2_3_ExternalFailureReports`, `TestRFC9989_B2_4_OverridingDestination` |
| B.4.1 to B.4.3, tree walks | `TestRFC9989_B4_*`, `TestRFC9989_4_10_1_Discovery` |
