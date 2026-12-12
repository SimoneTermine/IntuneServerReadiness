# Delegated permissions

| Scope | Purpose |
|---|---|
| DeviceManagementConfiguration.Read.All | Configuration, compliance, update and filter inventory |
| DeviceManagementApps.Read.All | App and policy set inventory |
| DeviceManagementRBAC.Read.All | Intune role and scope tag evidence |
| Group.Read.All | Group display names and membership rules |
| DeviceManagementServiceConfig.Read.All | Enrollment configuration inventory |
| DeviceManagementScripts.Read.All | Optional script and remediation inventory |

The endpoint-specific [script list](https://learn.microsoft.com/en-us/graph/api/intune-devices-devicemanagementscript-list?view=graph-rest-beta) and [health script list](https://learn.microsoft.com/en-us/graph/api/intune-devices-devicehealthscript-list?view=graph-rest-beta) references list the read-only scope. The general [Intune Graph permissions guidance](https://learn.microsoft.com/en-us/intune/developer/configure-graph-api-access) still refers to a write-capable scope. Validate list and assignment endpoints in a lab. The script does not escalate if access is denied. OAuth scopes do not override Intune RBAC or tenant restrictions. Do not grant broader rights to conceal coverage gaps.
