# Validation status — v0.4.1-preview

## Automated checks

The [PowerShell tests workflow run of December 12, 2026](https://github.com/SimoneTermine/IntuneServerReadiness/actions/runs/48911243226) on main commit `94e26f0212ee880280367df29452ec69bf1367e1` completed successfully on both `ubuntu-latest` and `windows-latest`. Each job completed PowerShell parsing, Pester and PSScriptAnalyzer static analysis (error severity). This does not imply absence of warnings or successful live tenant execution.

The v0.4.1 suite adds three regression tests (52 total according to the existing project validation record) covering explicit group IDs and approval-aware RBAC wording. The successful workflow status was verified, but individual test counts were not independently extracted from CI logs.

To reproduce locally from the repository root in PowerShell 7:

```powershell
Install-Module Pester -RequiredVersion 5.9.1 -Scope CurrentUser
Import-Module Pester -RequiredVersion 5.9.1
Invoke-Pester -Path ./tests -CI -Output Detailed
```

See the [workflow](../.github/workflows/test.yml) for the full parser and static-analysis steps.

## Lab and browser evidence

- v0.4.0-preview: lab tenant execution generated a report successfully. The supplied Pester NUnit result (December 12, 2026) reported 49 passed, zero failed/skipped. The report contained no original tenant identifier in decoded evidence. Compliance detail, role assignment detail and update ring evidence were present.
- Browser checks for the v0.4 dashboard included all ten sections, filtering, search, responsive layout and light/dark theme. The included sample and screenshot are synthetic; the screenshot illustrates the v0.4 layout.

## Outstanding validation

- Full live CSV/JSON exports and a local candidate server preflight were not independently inspected. These are not claimed as validated.
- Another offline/live smoke test of v0.4.1-preview remains a release gate before tagging the pre-release. Verify all privacy and preflight checks in [Lab](Lab.md).
- The documentation examples have been checked against source parameters and bundled files; this revision has not independently executed them.

No real tenant evidence or local test XML is included. No production readiness certification is implied.
