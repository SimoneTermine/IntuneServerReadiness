# Getting started

This guide applies to v0.4.2-preview. The main script assesses tenant configuration; the optional local preflight inspects a candidate server. Neither enrolls devices or changes tenant configuration.

## 1. Prepare the workstation

Install PowerShell 7.2 or later and open a PowerShell 7 session (`pwsh`). Verify the version:

```powershell
$PSVersionTable.PSVersion
```

Download and extract the GitHub repository using **Code > Download ZIP**, or use Git:

```powershell
git clone https://github.com/SimoneTermine/IntuneServerReadiness.git
Set-Location ./IntuneServerReadiness
```

All main assessment examples assume the repository root as the current directory. Keep the `src`, `templates` and `examples` directories alongside the main script. Check the script is present:

```powershell
Test-Path ./Get-IntuneServerReadiness.ps1
```

For live collection only, install and verify the authentication module:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Get-Module Microsoft.Graph.Authentication -ListAvailable
```

Use a licensed Intune test tenant, an authorized account, delegated consent, internet connectivity and global Microsoft Graph. See [Permissions](Permissions.md). Do not weaken execution policy or tenant access controls to run the tool; follow organizational requirements for downloaded scripts.

## 2. Try a synthetic offline assessment

```powershell
./Get-IntuneServerReadiness.ps1 `
    -OfflineEvidencePath ./examples/SyntheticEvidence.json `
    -OutputPath ./DemoAssessment
```

This produces a demonstration report with synthetic data. No Graph authentication or SDK is needed. It does not reflect any real tenant.

## 3. Collect live tenant evidence

Copy the tenant GUID from **Microsoft Entra ID > Overview > Tenant ID** in the Entra admin center. Run:

```powershell
$TenantId = Read-Host 'Tenant ID'
./Get-IntuneServerReadiness.ps1 `
    -TenantId $TenantId `
    -OutputPath ./Assessment
```

Sign in with an authorized account in the target tenant. The script uses `Connect-MgGraph` with delegated scopes and process-scoped context; it checks the tenant, delegated authentication, global environment and requested scopes before collection. It does not require you to create an app registration. Administrative consent may be needed. See [Permissions](Permissions.md).

To include PowerShell script and remediation inventory, run the assessment with the optional switch:

```powershell
./Get-IntuneServerReadiness.ps1 `
    -TenantId (Read-Host 'Tenant ID') `
    -OutputPath ./Assessment `
    -IncludeScripts
```

The additional read-only scope is `DeviceManagementScripts.Read.All`. Script bodies are not exported, although Graph responses can include them. Without the switch this workload is skipped.

## 4. Locate and interpret the report

Each successful run writes a unique directory named `Run-<UTC timestamp>-<random suffix>` under the selected output directory. The console prints the path only after the output set, known tenant identifiers and decoded HTML/JSON evidence have been verified. A failed validation does not create a completed run directory. An interrupted or unsuccessfully cleaned-up run can leave a `.pending-*` directory; treat that directory as sensitive, incomplete output. Open `Report.html` in a modern browser; the report requires no network connection.

For example, after a run using `./Assessment`, on Windows:

```powershell
$Run = Get-ChildItem -LiteralPath ./Assessment -Directory |
    Where-Object { $_.Name -like 'Run-*' } |
    Sort-Object Name -Descending |
    Select-Object -First 1
if (-not $Run) { throw 'No assessment run found.' }
$Report = Join-Path $Run.FullName 'Report.html'
if (-not (Test-Path -LiteralPath $Report -PathType Leaf)) {
    throw 'The latest run does not contain Report.html.'
}
Invoke-Item -LiteralPath $Report
```

This selects the latest directory by its UTC timestamp, which may be an earlier run if the latest collection failed before creating output. Check the console result first. Substitute your actual output root for other scenarios.

Review Collection coverage before using the Pre-enrollment readiness action plan. Its categories cover enrollment, assignments, security/configuration, applications and scripts, compliance, update rings, RBAC, existing management and candidate server preflight. Checks provide evidence, impact, recommended action, portal path and reference. A passed check is limited to its evaluated condition; there is no numerical or overall readiness score. Review [Known limitations](KnownLimitations.md) for interpretation boundaries.

## 5. Re-analyze an existing evidence file

Use an actual `Evidence.json` from an earlier run. Enter its full path without enclosing quotes when prompted. Schemas 0.2, 0.3 and 0.4 are supported. Invalid collection structures are rejected. The exported `ToolVersion` identifies the generator version, and `SourceToolVersion` records the immediate input generator version if available; older snapshots report `Unknown`.

```powershell
$EvidencePath = Read-Host 'Full path to Evidence.json'
./Get-IntuneServerReadiness.ps1 `
    -OfflineEvidencePath $EvidencePath `
    -OutputPath ./OfflineAssessment
```

Offline analysis does not query Graph, update tenant evidence, or modify the original input. Older schemas may lack information. An already-redacted snapshot retains available sanitized readiness findings without re-evaluating removed rules.

## 6. Privacy and sharing

Known tenant identifiers are removed by default: tenant identifier fields and known GUIDs (canonical and compact, case insensitive) are removed or replaced in nested evidence, CSV, JSON and the decoded HTML payload. Graph exception messages are not exported. The original tenant ID is used for authentication and in-memory filtering. Legacy input tenant identifiers are read in memory for removal.

If a legacy snapshot has already had its original `TenantId` field removed, but you know that GUID, supply it explicitly:

```powershell
$EvidencePath = Read-Host 'Full path to legacy Evidence.json'
./Get-IntuneServerReadiness.ps1 `
    -OfflineEvidencePath $EvidencePath `
    -SourceTenantId (Read-Host 'Original tenant ID') `
    -OutputPath ./OfflineAssessment
```

Unknown GUIDs not provided to the tool and values hidden in arbitrary pre-encoded input cannot be reliably detected. Older input files are unchanged. Normal reports still contain object IDs, policy names, role data and configuration details; restrict storage and never publish live reports.

For a reduced-detail projection of existing evidence:

```powershell
$EvidencePath = Read-Host 'Full path to Evidence.json'
./Get-IntuneServerReadiness.ps1 `
    -OfflineEvidencePath $EvidencePath `
    -OutputPath ./SharedAssessment `
    -Anonymize
```

For a reduced-detail projection during live collection:

```powershell
./Get-IntuneServerReadiness.ps1 `
    -TenantId (Read-Host 'Tenant ID') `
    -OutputPath ./SharedAssessment `
    -Anonymize
```

Re-exporting a snapshot already labeled anonymized applies the projection again rather than trusting its flag; tokens may change. The projection replaces object/group identifiers with per-run tokens, removes names, raw rule expressions, error details and other free-form metadata, and retains selected classifications and correlations. Role action and scope tag details, local preflight and update ring detail are omitted; check IDs and statuses remain visible. Older redacted snapshots may lack metadata. This is intentionally lossy, not a guarantee of anonymity. Counts and topology may reveal information. Inspect all exports before sharing.

## 7. Local Windows Server preflight

Copy `Get-WindowsServerPreflight.ps1` to the candidate Windows Server. The local script supports Windows PowerShell 5.1 and does not require Graph or the other repository files. Open an elevated PowerShell session in the directory containing the script.

For a server you have confirmed is nonproduction, run:

```powershell
.\Get-WindowsServerPreflight.ps1 `
    -OutputPath .\ServerPreflight.json `
    -ConfirmNonProduction
```

Omit `-ConfirmNonProduction` if you cannot attest to nonproduction use. The switch is operator attestation, not automatic detection. The script does not export raw `dsregcmd` output, hostnames, usernames or domain/tenant identifiers. It does not establish Insider eligibility, persistence, connectivity or effective MDM enrollment.

Copy `ServerPreflight.json` to your assessment workstation. In PowerShell 7 at the repository root, combine it with original, non-redacted evidence:

```powershell
$EvidencePath = Read-Host 'Full path to Evidence.json'
$PreflightPath = Read-Host 'Full path to ServerPreflight.json'
./Get-IntuneServerReadiness.ps1 `
    -OfflineEvidencePath $EvidencePath `
    -PreflightPath $PreflightPath `
    -OutputPath ./CombinedAssessment
```

Or include it during live collection:

```powershell
$PreflightPath = Read-Host 'Full path to ServerPreflight.json'
./Get-IntuneServerReadiness.ps1 `
    -TenantId (Read-Host 'Tenant ID') `
    -PreflightPath $PreflightPath `
    -OutputPath ./CombinedAssessment
```

Missing observations in older nonempty preflight files are marked Manual; duplicate or invalid check records are rejected. Version metadata is included when available. The original preflight file is unchanged. Redacted evidence cannot be used to add a preflight. Reduced-detail exports omit raw local preflight detail.

## 8. Parameter reference

| Main script parameter | Mode | Description |
|---|---|---|
| `-TenantId` | Live, required | Microsoft Entra tenant GUID |
| `-OfflineEvidencePath` | Offline, required | Existing evidence JSON path |
| `-SourceTenantId` | Offline, optional | Known original tenant GUID for additional privacy filtering |
| `-IncludeScripts` | Live, optional | Request additional read-only script scope and collect script/remediation inventory |
| `-Anonymize` | Both, optional | Reduced-detail projection |
| `-PreflightPath` | Both, optional | Local preflight JSON; requires non-redacted evidence |
| `-OutputPath` | Both, optional | Parent directory for unique runs; default `./ServerReadiness` |

`-TenantId` and `-OfflineEvidencePath` are mutually exclusive. For the local preflight script, `-OutputPath` defaults to `./ServerPreflight.json` and `-ConfirmNonProduction` is optional.

For issues, see [Troubleshooting](Troubleshooting.md). For validation procedures, see [Lab](Lab.md) and [Validation](Validation.md).
