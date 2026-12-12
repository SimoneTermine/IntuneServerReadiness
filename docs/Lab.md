# Lab validation plan

This is a test procedure, not a record of completed results. See [Validation](Validation.md) for actual verification status.

## Prepare the lab

Use an isolated nonproduction Intune tenant and an eligible Windows Server Insider build. Snapshot the VM before enrollment. Record build, SKU, tenant preview status, enrollment identity, group membership and policy timestamps in restricted lab records. Use harmless marker apps/scripts only; do not test disruptive firewall, reboot or security settings. Follow the [Microsoft preview documentation](https://learn.microsoft.com/en-us/intune/solutions/end-to-end-guides/windows-server-endpoints-get-started) for enrollment prerequisites.

## Execute and compare

| Step | Procedure | Expected evidence / acceptance criteria |
|---|---|---|
| 1 | Run the assessment before enrollment using [Getting started](GettingStarted.md). | A new run contains HTML, JSON and CSV files; compare assignments with the portal and explain coverage gaps. |
| 2 | Create a harmless required Win32 marker app and supported benign configuration targeting broad device/user groups in the isolated tenant. Include one existing and one newly created or edited policy; record timestamps. | Portal assignments and timestamps are recorded; assessment findings are compared with the configured targets. |
| 3 | Enroll the pilot server following Microsoft Learn. Capture assignment status, IME logs, MDM diagnostics and actual marker presence. | Distinguish targeting, applicability and execution; do not presume the marker will apply. |
| 4 | Create a dedicated pilot group and supported SKU filter. Document the exact portal filter rule and verify preview SKU values. For scripts and policy sets use supported group targeting instead. | Compare portal targets and observed behavior with assessment findings; note unsupported rule evaluation. |
| 5 | Repeat with a clean VM and controlled assignments. | Document differences. Do not assume removing an assignment reverses previous changes. |
| 6 | Review RBAC and Azure/Arc overlap separately. | Record expected vs observed outcomes, errors, elapsed time and limitations. Do not generalize from one build. |

## Release gates

Before publication, validate API paths and permissions, pagination, empty collections, 403/404/429, group resolution, filter modes, exclusion rows, HTML escaping and portal comparison. Use Pester mocked tests and run on PowerShell 7. In particular for v0.4:

- Run a normal live assessment and inspect JSON, every CSV and decoded HTML payload for the actual authenticated tenant GUID. Verify default tenant-ID removal without `-Anonymize`.
- Test legacy offline evidence and `-SourceTenantId`, plus additional `-Anonymize` output. Verify the input file remains unchanged.
- Compare four compliance properties and update ring restart/deadline settings against the portal.
- Run local preflight on an eligible test server and import the result. Test an unsupported build or Server Core only in a lab; verify blocker classification.
- Run all Pester tests and CI before publication; repeat offline/live smoke testing for the release candidate.

Record each outcome with version, date, expected and actual behavior, pass/fail/not run, and sanitized evidence. Keep real tenant evidence outside the public repository. No results are pre-populated here.
