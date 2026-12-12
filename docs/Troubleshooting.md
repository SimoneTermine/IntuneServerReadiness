# Troubleshooting

## Setup and execution

| Symptom | Action |
|---|---|
| Main script requires a newer PowerShell version | Start PowerShell 7.2 or later (`pwsh`); check `$PSVersionTable.PSVersion`. |
| Script or supporting file is missing | Extract the whole repository, not just the main script. Run from the repository root. |
| Authentication module cannot be imported | Install `Microsoft.Graph.Authentication` for the current user from an approved source, and check `Get-Module Microsoft.Graph.Authentication -ListAvailable`. |
| Downloaded script is blocked | Verify its source and follow your organization's code-signing and execution policy. Do not disable security controls globally. |

## Authentication and Graph collection

Verify the tenant GUID and sign-in account. The supplied authentication flow is delegated and global only. Review [Permissions](Permissions.md) if consent is missing or the script rejects the authentication context. A Graph access-denied error may also reflect Intune RBAC, scope tags or tenant restrictions. Grant only the documented scopes; do not add write permissions to hide incomplete collection.

A failed or partial collection is recorded in Coverage.csv and the dashboard. Inspect the affected workload locally, verify visibility in the portal and retry as appropriate. For transient failures, check service/network availability and Graph SDK behavior; the assessment does not implement its own retry policy. Some beta paths or properties may change. Missing evidence is not a passed check.

## Offline and preflight issues

- Enter the real path to an existing Evidence.json, without wrapping quotes when prompted. Use `Test-Path -LiteralPath $EvidencePath -PathType Leaf` to verify it. The bundled `examples/SyntheticEvidence.json` is available for demonstration.
- Unsupported evidence schema: use a supported 0.2, 0.3 or 0.4 snapshot. Do not change the schema version manually to bypass validation.
- Preflight import rejected: use a valid preflight JSON and original non-redacted evidence. Generate the local preflight separately on the candidate server.
- No report visible: inspect console output and the selected output root; each successful run creates a separate `Run-*` folder. Check write access and confirm `Report.html` exists. A partially written directory may remain after a reporting error.
- A redacted report lacks detail: this is expected. Re-run offline from original evidence when additional detail is needed. Do not publish original reports.

## Reporting a problem

Provide the tool version, PowerShell version, execution mode, affected workload and a sanitized description of the error. Use synthetic evidence where possible. Do not post real tenant IDs, object IDs, names, rules, tokens, raw Graph responses or full live reports. Follow [SECURITY.md](../SECURITY.md) for security issues.
