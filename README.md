# Intune Server Readiness — v0.4.1-preview

Endpoint Ninja's independent, read-only assessment utility for preparing Microsoft Intune tenants for Windows Server Insider Preview management. It identifies potential exposure and evidence gaps. It is not a Microsoft product, a readiness certification, or approval for production enrollment.

![Synthetic dashboard from the v0.4 series](docs/images/dashboard.png)

[![PowerShell](https://img.shields.io/badge/PowerShell-7.2%2B-5391FE)](https://github.com/PowerShell/PowerShell) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE) [![Status: Preview](https://img.shields.io/badge/status-preview-orange)](CHANGELOG.md)

Project website: [Endpoint Ninja](https://www.endpointninja.com/).

## Run

PowerShell 7.2+, Microsoft.Graph.Authentication, an Intune-licensed test tenant, and delegated consent. Only global Microsoft Graph is supported. Use least privilege; visibility depends on the signed-in administrator.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
./Get-IntuneServerReadiness.ps1 -TenantId (Read-Host "Tenant ID") -OutputPath ./Assessment -IncludeScripts
```

`-IncludeScripts` is optional and requests `DeviceManagementScripts.Read.All`. All Graph operations are GET; no write permissions are requested. The SDK may already have wider consent. No script bodies are exported.

Re-analyze an existing v0.2, v0.3 or v0.4 snapshot without Graph or the Graph SDK:

```powershell
./Get-IntuneServerReadiness.ps1 -OfflineEvidencePath ./Assessment/Run-EXAMPLE/Evidence.json -OutputPath ./OfflineAssessment
```

Create a shareable, reduced-detail projection in a separate run folder:

```powershell
./Get-IntuneServerReadiness.ps1 -OfflineEvidencePath ./Assessment/Run-EXAMPLE/Evidence.json -OutputPath ./SharedAssessment -Anonymize
```

`-Anonymize` also works in live mode. It replaces object/group identifiers with per-run tokens, removes names, raw rule text, error details and other free-form metadata, and preserves selected classifications and correlations. It is intentionally lossy, not a guarantee of anonymity: topology and counts can still reveal information. Inspect before sharing. The input file remains unchanged. An already-redacted snapshot retains available sanitized readiness findings without re-evaluating removed rules. Older redacted snapshots lack some metadata. Local preflight and update ring detail are omitted from shareable output, but check IDs and statuses remain visible.

## Privacy by default

`-TenantId` is used for delegated authentication and in-memory privacy filtering only. Every run removes tenant identifier fields and replaces known tenant GUIDs (canonical and compact, case insensitive) from nested evidence, including CSV, JSON and the decoded HTML payload. Graph exception messages are not exported. For legacy offline evidence, the source tenant GUID is read in memory and removed. If you have already manually removed the original TenantId field but know the identifier, optionally supply `-SourceTenantId` (offline mode only) for additional removal of that value. This cannot identify an unknown GUID that was never provided or a value hidden in arbitrary pre-encoded input. Do not share normal reports publicly: other object IDs, policy names, role data and configuration details are still present. `-Anonymize` is an additional reduced-detail export, not a prerequisite for tenant identifier removal. Older reports and input snapshots are not modified; delete or protect them separately.

## Local server preflight

Run this read-only script on the candidate Windows Server. It supports Windows PowerShell 5.1 and does not export raw `dsregcmd` output, hostnames, usernames or domain/tenant identifiers. `-ConfirmNonProduction` records an operator attestation, not automatic detection.

```powershell
.\Get-WindowsServerPreflight.ps1 -OutputPath .\ServerPreflight.json -ConfirmNonProduction
```

Import the local file when running the assessment (live or offline):

```powershell
./Get-IntuneServerReadiness.ps1 -OfflineEvidencePath ./Assessment/Run-EXAMPLE/Evidence.json -PreflightPath ./ServerPreflight.json -OutputPath ./CombinedAssessment
```

## Dashboard

Open `Report.html` in a modern browser. No CDN, network connection or external runtime required. Navigate Overview, Pre-enrollment readiness, Findings, Group targeting, Policy inventory, Assignment filters, Enrollment, Compliance checks, Administrative access and Collection coverage. Search assignment evidence, filter severity/workload, expand groups and roles, switch light/dark theme or print.

Each run also contains Evidence.json, Assignments.csv, Coverage.csv, Enrollment.csv, RBAC.csv, Filters.csv, Compliance.csv, UpdateRings.csv and Readiness.csv. The standalone [synthetic example](examples/SampleReport.html) is safe for demonstration; never commit live reports.

## Pre-enrollment readiness

The new action plan displays confirmed local blockers, potential high risks, warnings, manual checks and narrowly scoped passed checks. Each check includes evidence, impact, action, portal path and Microsoft reference. Categories cover enrollment, assignments, security/configuration, applications and scripts, compliance, update rings, RBAC, existing management and candidate server preflight. The overall status is not a readiness score. No server enrollment, policy change or remediation is performed.

## Analysis boundaries

- A single simple SKU predicate is evaluated against five documented server SKUs, not all current or future OS editions. No effective assignment or exclusion precedence is computed.
- Simple dynamic rule conjunctions can expose a version prefix matching the documented preview build. No actual Entra membership is predicted. Compound expressions are manual.
- Policy template metadata informs classification; legacy snapshots lack it. Enrollment templates are reviewed rather than inferred from administrator-supplied policy names. Client-only and excluded preview workloads remain visible as inventory.
- Four explicitly excluded compliance checks are inspected where the Windows compliance object exposes their Boolean properties.
- RBAC detail collection uses the documented derived role-assignment GET and tag relationship fallback; allowed/denied actions and a sensitive-action string heuristic are evidence, not effective privileges. Missing properties are reported. Group findings use explicit GroupId keys. App update permissions are flagged with approval coverage unverified when MAA policy and app exclusions have not been collected; role names are not evidence of MAA enforcement.
- The Server devices enrollment toggle, effective MDM scope, pilot licensing/limits, Conditional Access, Entra roles, Azure RBAC, individual CSP/app requirements, maintenance windows and effective targeting remain manual. The v0.4.0 compliance and update ring detail GETs were exercised successfully in a lab tenant; coverage is limited to that configuration. No overall readiness score.

## Validation

```powershell
Install-Module Pester -RequiredVersion 5.9.1 -Scope CurrentUser
Invoke-Pester -Path ./tests -CI -Output Detailed
```

The included workflow parses PowerShell and runs Pester and PSScriptAnalyzer. The previous v0.4.0-preview passed all 49 Pester tests in a Windows lab. Three regression tests have been added for v0.4.1-preview; the updated suite must pass CI before release. The workflow is intended for this standalone repository. See [validation status](docs/Validation.md), [permissions](docs/Permissions.md), [limitations](docs/KnownLimitations.md), [lab](docs/Lab.md) and [changelog](CHANGELOG.md). Microsoft documentation: [Server preview](https://learn.microsoft.com/en-us/intune/solutions/end-to-end-guides/windows-server-endpoints-get-started), [Graph role assignment](https://learn.microsoft.com/en-us/graph/api/resources/intune-rbac-deviceandappmanagementroleassignment?view=graph-rest-beta), [configuration template reference](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfigv2-devicemanagementconfigurationpolicytemplatereference?view=graph-rest-beta), [compliance properties](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-beta).

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Released under the [MIT License](LICENSE).
