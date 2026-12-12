# Authentication and delegated permissions

Live collection uses `Microsoft.Graph.Authentication` and `Connect-MgGraph` with an explicit tenant GUID, delegated scopes and process-scoped context. The supplied flow uses the Graph PowerShell SDK's application; it does not require a separate app registration or client secret. Only global Microsoft Graph is supported. Offline operation does not require authentication or the SDK.

## Required scopes

| Scope | Purpose |
|---|---|
| `DeviceManagementConfiguration.Read.All` | Configuration, compliance, update and filter inventory |
| `DeviceManagementApps.Read.All` | App and policy set inventory |
| `DeviceManagementRBAC.Read.All` | Intune role and scope tag evidence |
| `Group.Read.All` | Group display names and membership rules |
| `DeviceManagementServiceConfig.Read.All` | Enrollment configuration inventory |

## Optional scope

| Scope | Purpose |
|---|---|
| `DeviceManagementScripts.Read.All` | Script and remediation inventory with `-IncludeScripts` |

The endpoint-specific [script list](https://learn.microsoft.com/en-us/graph/api/intune-devices-devicemanagementscript-list?view=graph-rest-beta) and [health script list](https://learn.microsoft.com/en-us/graph/api/intune-devices-devicehealthscript-list?view=graph-rest-beta) references list the read-only scope. The general [Intune Graph permissions guidance](https://learn.microsoft.com/en-us/intune/developer/configure-graph-api-access) still refers to a write-capable scope. Validate list and assignment endpoints in a lab. The script does not escalate if access is denied.

## Consent and access

Use an account authorized to read the relevant workloads in the target tenant. If consent is missing, follow your organization's administrative consent process for Microsoft Graph PowerShell. The script checks the tenant, authentication type, environment and required scopes. The SDK may already have broader consent; the tool requests only the scopes above and sends GET requests.

OAuth scopes do not override Intune RBAC, scope tags or tenant restrictions. Some objects or properties may be unavailable to the signed-in user. Review Collection coverage for failed and partial operations. Do not grant broader rights to conceal coverage gaps. See [Troubleshooting](Troubleshooting.md) for access failures.
