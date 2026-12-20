# Intune Server Readiness — v0.4.2-preview

Endpoint Ninja's independent, read-only assessment utility for preparing Microsoft Intune tenants for Windows Server Insider Preview management. It identifies potential exposure, configuration risks and evidence gaps before pilot enrollment. It is not a Microsoft product, a readiness certification or approval for production enrollment.

![Synthetic dashboard from the v0.4 series](docs/images/dashboard.png)

[![PowerShell](https://img.shields.io/badge/PowerShell-7.2%2B-5391FE)](https://github.com/PowerShell/PowerShell) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE) [![Status: Preview](https://img.shields.io/badge/status-preview-orange)](CHANGELOG.md)

Project website: [Endpoint Ninja](https://www.endpointninja.com/).

## What the tool does

- Collects Intune configuration, compliance, update, application, enrollment, assignment filter and administrative access evidence through Microsoft Graph.
- Highlights broad targeting, potential server membership and other configuration risks; records incomplete collection and manual checks.
- Produces a standalone HTML dashboard, JSON evidence and CSV exports.
- Supports offline re-analysis, reduced-detail exports and an optional local Windows Server preflight.

All Graph requests made by the assessment are GET requests. The tool does not enroll devices, change policies or perform remediation. Review [known limitations](docs/KnownLimitations.md) before interpreting results.

## Quick start

### Download and prepare

Install PowerShell 7.2 or later. Open a PowerShell 7 session (`pwsh`), then clone the repository if Git is available:

```powershell
git clone https://github.com/SimoneTermine/IntuneServerReadiness.git
Set-Location ./IntuneServerReadiness
```

Alternatively, select **Code > Download ZIP** on GitHub, extract the archive and open PowerShell 7 in the extracted repository root. Run the following commands from that directory.

### Try the dashboard without a tenant

The included synthetic evidence requires neither Graph authentication nor the Graph SDK:

```powershell
./Get-IntuneServerReadiness.ps1 `
    -OfflineEvidencePath ./examples/SyntheticEvidence.json `
    -OutputPath ./DemoAssessment
```

Open `Report.html` in the newly created `DemoAssessment/Run-*` directory. You can also download and open the pre-generated [synthetic report](examples/SampleReport.html) locally.

### Assess a live Intune tenant

Use an Intune-licensed test tenant, an authorized administrator, delegated consent and connectivity to Microsoft identity and Graph. Only global Microsoft Graph is supported. A dedicated app registration is not required for the supplied SDK authentication flow.

Install the authentication module:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

Find your tenant ID in the Microsoft Entra admin center, under **Microsoft Entra ID > Overview**, then run:

```powershell
./Get-IntuneServerReadiness.ps1 `
    -TenantId (Read-Host 'Tenant ID') `
    -OutputPath ./Assessment
```

Sign in to the target tenant when prompted. The script requests read-only delegated scopes; consent and the signed-in user's access determine collection visibility. Add `-IncludeScripts` to include script and remediation inventory and request the additional `DeviceManagementScripts.Read.All` scope. See [permissions](docs/Permissions.md).

### Open the results

Each successful execution creates a unique `Run-*` directory inside the output path after validating the complete export set and checking known tenant identifiers, including the decoded HTML evidence. The console prints its location when reporting succeeds. Open the corresponding `Report.html` in a modern browser. Start with **Collection coverage** and **Pre-enrollment readiness**.

To re-analyze previous evidence or create a reduced-detail report, follow the [complete getting started guide](docs/GettingStarted.md).

### Assess a candidate Windows Server (optional)

Copy [Get-WindowsServerPreflight.ps1](Get-WindowsServerPreflight.ps1) to the candidate server and run it from an elevated Windows PowerShell 5.1 session in the directory containing the script. For a server confirmed to be nonproduction, use:

```powershell
.\Get-WindowsServerPreflight.ps1 `
    -OutputPath .\ServerPreflight.json `
    -ConfirmNonProduction
```

This read-only script generates `ServerPreflight.json` without connecting to Microsoft Graph. Copy the file to your assessment workstation and import it into a live assessment or an offline re-analysis of original, non-redacted tenant evidence. The `-ConfirmNonProduction` switch records an operator attestation, not automatic detection.

See [Local Windows Server preflight](docs/GettingStarted.md#7-local-windows-server-preflight) for the complete procedure and import commands.

## Dashboard and outputs

The HTML report is self-contained, with no CDN or external runtime. It includes Overview, Pre-enrollment readiness, Findings, Group targeting, Policy inventory, Assignment filters, Enrollment, Compliance checks, Administrative access and Collection coverage, with search, filters, expandable evidence, light/dark theme and printing.

| File | Purpose |
|---|---|
| `Report.html` | Interactive report |
| `Evidence.json` | Snapshot for offline re-analysis |
| `Assignments.csv` | Assignment evidence and findings |
| `Coverage.csv` | Collection status and evidence gaps |
| `Enrollment.csv` | Enrollment configuration |
| `RBAC.csv` | Administrative roles and assignments |
| `Filters.csv` | Assignment filters |
| `Compliance.csv` | Compliance evidence |
| `UpdateRings.csv` | Update ring evidence |
| `Readiness.csv` | Readiness checks, evidence and actions |

## Privacy and security

Known tenant identifiers are removed from exported evidence by default. Normal reports still contain sensitive organizational metadata. Store them securely and never commit real tenant reports. Graph exception messages and script bodies are not exported. The Graph SDK may already have wider consent.

The optional `-Anonymize` switch generates a reduced-detail projection; it does not guarantee anonymity. Inspect all files before sharing. See the [privacy and sharing instructions](docs/GettingStarted.md#privacy-and-sharing) and [security policy](SECURITY.md).

## Documentation

| Guide | Contents |
|---|---|
| [Getting started](docs/GettingStarted.md) | Live/offline operation, all parameters, sharing and server preflight |
| [Local Windows Server preflight](docs/GettingStarted.md#7-local-windows-server-preflight) | Generate ServerPreflight.json and combine local and tenant evidence |
| [Permissions](docs/Permissions.md) | Delegated authentication, scopes and consent |
| [Known limitations](docs/KnownLimitations.md) | Collection and analysis boundaries |
| [Troubleshooting](docs/Troubleshooting.md) | Setup, authentication, collection and reporting issues |
| [Validation status](docs/Validation.md) | Automated tests and lab evidence |
| [Lab validation](docs/Lab.md) | Reproducible validation plan and release gates |
| [Changelog](CHANGELOG.md) | Version history |

## Project status

Version `v0.4.2-preview` introduces a maintainability and reliability update. The previous [December 12, 2026 post-merge CI run](https://github.com/SimoneTermine/IntuneServerReadiness/actions/runs/48959434068) and lab validation apply to the v0.4.1 series. For the new version, see [validation status](docs/Validation.md) for automated checks, browser smoke testing and outstanding Windows Server/tenant lab validation. Evidence now records the report generator version; this is version metadata, not proof of an exact Git revision.

Microsoft references: [Windows Server preview](https://learn.microsoft.com/en-us/intune/solutions/end-to-end-guides/windows-server-endpoints-get-started), [Graph role assignment](https://learn.microsoft.com/en-us/graph/api/resources/intune-rbac-deviceandappmanagementroleassignment?view=graph-rest-beta), [configuration template reference](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfigv2-devicemanagementconfigurationpolicytemplatereference?view=graph-rest-beta), [compliance properties](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-beta).

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Released under the [MIT License](LICENSE).
