# Security

Do not submit tenant reports, access tokens, script contents, group membership rules, or tenant identifiers in public issues. Redact examples. Use private vulnerability reporting in the hosting repository if enabled. This tool sends Graph GET requests only, requests delegated read scopes and does not send telemetry. Store reports in access-controlled locations. Review the code and run it in a nonproduction tenant before use.

## Tenant identifier handling (v0.4)

Tenant identifier fields and known tenant GUIDs are removed from all exported evidence by default, independently of `-Anonymize`. The authenticated identifier remains in memory and may be present in SDK diagnostics outside this tool. The sanitizer cannot identify undisclosed or arbitrary pre-encoded identifiers. Never commit assessment outputs or local preflight JSON; inspect shareable projections before release.
