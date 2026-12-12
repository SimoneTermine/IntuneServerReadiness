# Lab validation plan

Use an isolated nonproduction tenant and eligible Windows Server Insider build. Snapshot VM before enrollment. Record build, SKU, tenant preview status, enrollment identity, group membership and policy timestamps. Use harmless marker apps/scripts only; do not test disruptive firewall, reboot or security settings.

1. Run assessment before enrollment. Compare CSV with portal assignments and verify coverage errors.
2. Create a harmless required Win32 marker app and supported benign configuration, targeting broad device/user groups in the isolated tenant. Include one existing policy and one newly created or edited policy; record timestamps.
3. Enroll pilot server following Microsoft Learn. Capture assignment status, IME logs, MDM diagnostics and actual marker presence. Distinguish targeting, applicability and execution.
4. Create dedicated pilot group and supported SKU filter. Document exact filter rule from portal; verify preview SKU values. For scripts and policy sets use supported group targeting instead.
5. Repeat with clean VM and controlled assignments. Do not assume removing assignment reverses previous changes.
6. Record expected vs observed outcomes, errors, time elapsed and limitations. Review RBAC and Azure/Arc overlap separately. Do not claim general applicability from one build.

Before publication: validate API paths and permissions, pagination, empty collections, 403/404/429, group resolution, filter modes, exclusion rows, HTML escaping, and compare with portal. Add Pester mocked tests and run on PowerShell 7. No results are pre-populated.

## v0.4 release gates

- Run a normal live assessment and inspect the JSON, all CSVs and decoded HTML payload for the actual authenticated tenant GUID; verify the default export does not require `-Anonymize` for tenant-ID removal.
- Test legacy offline evidence and `-SourceTenantId`, plus additional `-Anonymize` output. Verify the input file remains unchanged.
- Compare four compliance properties and update ring restart/deadline settings against the portal.
- Run local preflight on an eligible test server and import the result. Test an unsupported build or Server Core only in a lab; verify blocker classification.
- Run all Pester tests and CI before publication.
