# Validation status

## v0.4.2-preview candidate

Local validation on Linux with PowerShell 7.4.19 and Pester 5.9.1: 64 tests passed, zero failed. PSScriptAnalyzer 1.25.0 reported no errors and no violations of the selected formatting rules; remaining warnings are reported for review. The previous 52 tests continue to pass. Synthetic standard and reduced-detail offline assessments generated all ten artifacts successfully. A Chromium/Playwright smoke test exercised all ten dashboard sections, searching, filtering, theme, a narrow viewport, untrusted text rendering and no external network requests. Windows PowerShell 5.1 smoke testing and cross-platform CI are configured; fresh live tenant and nonproduction Windows Server preview validation are still required before release.

The following lab and CI records document the previous v0.4.1-preview series; they do not establish live validation of v0.4.2.

## Automated checks

The [PowerShell tests workflow run of December 12, 2026](https://github.com/SimoneTermine/IntuneServerReadiness/actions/runs/48911243226) on main commit `94e26f0212ee880280367df29452ec69bf1367e1` completed successfully on both `ubuntu-latest` and `windows-latest`. The [post-merge CI run](https://github.com/SimoneTermine/IntuneServerReadiness/actions/runs/48959434068) on main commit `c4f36d338206fc7fea84d69e9dc9f07bbac6ef55` also succeeded on both platforms. Each job completed PowerShell parsing, Pester and PSScriptAnalyzer static analysis (error severity). These results do not imply absence of warnings or successful live tenant execution.

The v0.4.1 suite adds three regression tests (52 total according to the existing project validation record) covering explicit group IDs and approval-aware RBAC wording. The successful workflow status was verified, but individual test counts were not independently extracted from CI logs.

To reproduce locally from the repository root in PowerShell 7:

```powershell
Install-Module Pester -RequiredVersion 5.9.1 -Scope CurrentUser
Import-Module Pester -RequiredVersion 5.9.1
Invoke-Pester -Path ./tests -CI -Output Detailed
```

See the [workflow](../.github/workflows/test.yml) for the full parser and static-analysis steps.

## Previous lab and browser evidence

- v0.4.0-preview: lab tenant execution generated a report successfully. The supplied Pester NUnit result (December 12, 2026) reported 49 passed, zero failed/skipped. The report contained no original tenant identifier in decoded evidence. Compliance detail, role assignment detail and update ring evidence were present.
- Browser checks for the v0.4 dashboard included all ten sections, filtering, search, responsive layout and light/dark theme. The included sample and screenshot are synthetic; the screenshot illustrates the v0.4 layout.

## Windows Server vNext local preflight and combined assessment — December 12, 2026

The local preflight was successfully executed on a Windows Server vNext test system (build 29706.1000, Desktop Experience). The operator confirmed nonproduction use. The supplied `ServerPreflight.json` uses schema `preflight-1`. The combined assessment uses evidence schema `0.4` and records `Offline re-analysis` as its mode. The report contains the approval-aware app update finding introduced in v0.4.1-preview; the exported schema does not identify the exact script revision, which was not independently verified.

### Local preflight

All 12 local checks produced results:

| Status | Count |
|---|---:|
| Passed | 4 |
| Warning | 1 |
| Manual | 7 |
| Blocker | 0 |

Desktop Experience, absence of the domain controller role, operator attestation of nonproduction use and elevated administrative access were recorded as passed checks. The build check remained manual because the build number alone does not establish Insider eligibility. BitLocker feature absence was reported as a warning. The server was neither Microsoft Entra joined nor domain joined at the time of collection; no effective MDM enrollment or connectivity verdict was produced.

### Tenant collection and offline import

The supplied tenant evidence, carried forward into the offline report, contains 22 coverage records: 18 OK and four Manual, with no Failed or Partial records. All six role assignment records report `DetailStatus = Collected` with no missing fields among those checked. These results describe the collected evidence in this lab, not complete tenant visibility or effective privileges.

The imported `Preflight` object matches the supplied local JSON exactly. All 12 local check identifiers and statuses are preserved in the resulting readiness evidence. The combined report contains 41 readiness findings: two High risk, 15 Warning, 19 Manual and five Passed, with no Blocker findings. It includes seven PRE-011 group findings and the PRE-041 app update permission finding with approval coverage unverified. These observations support the expected reporting behavior, not independent validation of effective targeting or approval enforcement.

### Export consistency

The supplied report and all eight CSV exports were inspected against `Evidence.json`. The decoded HTML payload matches the JSON evidence exactly. CSV record counts and exported field values match the corresponding evidence, accounting for flattened update ring settings and empty-list serialization in compliance data.

| Export | Records |
|---|---:|
| Assignments.csv | 50 |
| Coverage.csv | 22 |
| Enrollment.csv | 1 |
| RBAC.csv | 6 |
| Filters.csv | 1 |
| Compliance.csv | 1 |
| UpdateRings.csv | 1 |
| Readiness.csv | 41 |

This confirms successful local preflight collection, offline import, report generation and export consistency for the supplied lab artifacts. It does not constitute a fresh execution of the scripts by the reviewer, a live endpoint-by-endpoint comparison with the portal, or validation of server enrollment.

### Privacy verification

The original authenticated tenant GUID was not supplied for this review. A complete search for that value in canonical and compact forms across all exports and the decoded HTML payload therefore remains outstanding for this run. Normal reports may contain other organizational identifiers and configuration details; do not publish them.

## Outstanding validation

- Confirm the exact script revision used for the supplied lab run and repeat a live/offline smoke test against the intended release commit if necessary. The supplied artifacts establish successful offline re-analysis of previously collected tenant evidence, not an independently observed live run of the exact release revision.
- Verify original tenant GUID removal across every export and the decoded HTML payload; test legacy evidence with `-SourceTenantId`, reduced-detail output with `-Anonymize`, and preservation of original inputs.
- Exercise local preflight negative cases (unsupported build and Server Core) in a controlled lab; verify blocker classification.
- Complete portal comparisons, preview enrollment and workload applicability checks as described in [Lab](Lab.md). The documentation examples were checked against source parameters and bundled files; they have not been independently executed as part of this documentation review.

No real tenant evidence or local test XML is included in this repository. No production readiness certification is implied. See [Known limitations](KnownLimitations.md) for analysis boundaries and [Getting started](GettingStarted.md#7-local-windows-server-preflight) for the preflight procedure.
