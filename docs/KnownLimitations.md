# Known limitations

- Windows Server management is currently an Insider Preview, for nonproduction validation only. The tool is independent of Microsoft.
- API paths and permissions were exercised in one lab tenant for v0.4.0-preview; other workloads and environments require validation. Beta schemas are subject to change. Some supported portal workloads may not be collected by these endpoints.
- Platform classification is heuristic and intentionally conservative. Unknown platform evidence requires review. Windows platform evidence does not establish Windows Server support.
- SKU evaluation covers five documented server editions only; it is not a full Intune filter parser. Compound filters, other properties, exclusions and group membership are not evaluated. Filter support is not verified for every policy subtype. Review all assignments together; do not treat an informational result as a safe policy verdict.
- Enrollment mapping: the documented [platform restriction schema](https://learn.microsoft.com/en-us/graph/api/resources/intune-onboarding-deviceenrollmentplatformrestriction?view=graph-rest-beta) exposes blockedSkus but does not independently establish the effective Server devices setting. Default and assigned policies, priority, ownership and MDM user scope require portal review.
- RBAC is inventory evidence. Effective Intune/Entra/Azure permissions, role inheritance and group membership are not calculated. Sensitive action patterns are heuristic evidence only. MAA access policy coverage and application exclusions are not collected; app update findings retain potential-risk severity. Conditional Access and Azure management overlap require manual checks.
- No numerical readiness score. Coverage is per collection operation, not a percentage of the tenant. Results are limited to objects visible to the signed-in user.
- No custom retry beyond Graph SDK handling; failed collections are reported. Do not interpret absence of evidence as evidence of absence.
- Reports contain tenant data; use restricted storage and avoid real metadata in issue reports. No script bodies are exported, although the Graph response can include them.

- Offline v0.2 evidence lacks full filter inventory, template metadata, detailed compliance settings and complete RBAC scope properties. No new data is inferred.
- Redacted projection omits raw rules, role action details and scope tags. Review disclosure risk before sharing.

## v0.4 limitations

Pre-enrollment status describes the available evidence, not effective enrollment authorization. Server devices, pilot licenses, limits, MDM user scope, Conditional Access, setting-level compatibility, workload support, app requirements, group exclusion precedence, maintenance windows and competing management remain manual unless explicitly observed. A local preflight identifies common build/installation issues; it does not prove Insider eligibility, persistence, network connectivity or effective MDM state. Redaction removes known tenant identifiers, not arbitrary undisclosed/encoded values. Older input files are unchanged.
