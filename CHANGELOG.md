# Changelog

## v0.4.2-preview

- Format PowerShell scripts, tests and the self-contained HTML/CSS/JavaScript template for maintainability; add comment-based help and repository style settings.
- Keep all twelve local preflight observations on collection errors; distinguish unknown join and service state, and inspect pending-file-rename reboot evidence without exporting paths.
- Validate preflight input structure and duplicate IDs, explicitly mark missing legacy checks as Manual, and validate preflight embedded in offline evidence.
- Normalize missing legacy collections and reject malformed offline input; apply the reduced-detail projection even to evidence already labeled anonymized.
- Stage and validate all ten report artifacts, including known tenant identifiers and JSON/HTML consistency, before publishing a completed run directory.
- Add tool version metadata without changing the existing evidence schemas, Graph permissions or read-only collection model.
- Add preflight, privacy and output regression tests; check warnings, enforce selected formatting rules, and add Windows PowerShell 5.1 and Chromium smoke tests to CI.
- Regenerate the synthetic report. Fresh live-tenant and Windows Server preview lab validation remains pending.

## v0.4.1-preview

- Group readiness findings by explicit GroupId, including hashtable evidence.
- Clarify app update permission risk when Multi Admin Approval coverage is unverified; retain conservative severity.
- Recognize additional Remote Help action names.
- Add three regression tests; [CI completed successfully](https://github.com/SimoneTermine/IntuneServerReadiness/actions/runs/48911243226) on Windows and Ubuntu on December 12, 2026. Offline/live smoke testing remains a release gate; see [validation status](docs/Validation.md).
- Prepare standalone repository documentation, license and synthetic screenshot.
- Expand quick start, parameter reference, permissions, troubleshooting and lab procedures; no runtime or version change.

## v0.4.0-preview

- Mandatory tenant-ID removal across JSON, CSV and encoded HTML; Graph exceptions replaced with generic collection messages.
- Pre-enrollment readiness action plan, category charts, severity filters and evidence export.
- Detailed compliance and update ring GETs with incomplete evidence tracking.
- Local Windows Server preflight with optional import and no raw identity output.
- Preserve check IDs and statuses in shareable exports; omit raw preflight and update ring details.
- Privacy and readiness regression tests (not executed in authoring environment).

## v0.3.0-preview

- Fix zero-GUID/no-filter Remediation false positives and obsolete CSV parameter.
- Add offline snapshot re-analysis, reduced-detail export, metadata-based classification and simple dynamic rule evidence.
- Enrich RBAC, collect filter inventory and four preview-excluded compliance checks.
- Replace static HTML with a standalone navigable dashboard and regression tests.
- Live verification of new Graph detail paths and PowerShell tests remains pending.

## 0.2.0-preview

- Added conservative SKU filter assessment and platform evidence classification.
- Added enrollment configuration and RBAC/scope tag evidence, with explicit manual checks.
- Requested optional read-only script permission; removed write-capable scope.
- Added buffered pagination, URI checks, v1.0 calls where selected, per-run output directories, CSV escaping and HTML encoding.
- Added offline report, JSON evidence, test suite and CI template.
- Pending: runtime tests, tenant validation, effective group/exclusion and RBAC analysis, detailed compliance settings and Conditional Access analysis.

## 0.1

- Original assignment inventory prototype.
