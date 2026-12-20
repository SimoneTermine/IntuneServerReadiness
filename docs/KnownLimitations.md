# Known limitations

## Preview scope and collection

- Windows Server management is currently an Insider Preview, for nonproduction validation only. The tool is independent of Microsoft.
- API paths and permissions were exercised in one lab tenant for v0.4.0-preview; other workloads and environments require validation. Beta schemas are subject to change. Some supported portal workloads may not be collected by these endpoints.
- No custom retry beyond Graph SDK handling; failed collections are reported. Do not interpret absence of evidence as evidence of absence. Coverage is per collection operation, not a percentage of the tenant, and results are limited to objects visible to the signed-in user.

## Policy targeting and applicability

- Platform classification is heuristic and intentionally conservative. Unknown platform evidence requires review. Windows platform evidence does not establish Windows Server support. Template metadata informs classification; legacy snapshots lack it. Client-only and excluded preview workloads remain visible as inventory.
- A single simple SKU predicate is evaluated against five documented server editions only; this is not a full Intune filter parser. Compound filters, other properties, exclusions and group membership are not evaluated. Filter support is not verified for every policy subtype. Review all assignments together; do not treat an informational result as a safe policy verdict.
- Simple dynamic rule conjunctions can expose a version prefix matching the documented preview build. No actual Entra membership is predicted. Compound expressions require manual review.
- Four explicitly excluded compliance checks are inspected where the Windows compliance object exposes their Boolean properties. Individual CSP/app requirements, maintenance windows and effective targeting remain manual.

## Enrollment and candidate server

- The documented [platform restriction schema](https://learn.microsoft.com/en-us/graph/api/resources/intune-onboarding-deviceenrollmentplatformrestriction?view=graph-rest-beta) exposes blockedSkus but does not independently establish the effective Server devices setting. Enrollment templates are reviewed rather than inferred from administrator-supplied policy names. Default and assigned policies, priority, ownership and MDM user scope require portal review.
- Pilot licenses, limits, Conditional Access, setting-level compatibility, workload support, app requirements, exclusion precedence, maintenance windows and competing management remain manual unless explicitly observed.
- Local preflight checks remain manual when a source is unavailable. Common Windows reboot indicators include pending file rename operations, but cannot prove that no reboot is required. Local preflight identifies common build/installation issues; it does not prove Insider eligibility, persistence, network connectivity or effective MDM state. Pre-enrollment status describes available evidence, not effective enrollment authorization. There is no numerical readiness score.

## Administrative access

- RBAC is inventory evidence. Effective Intune/Entra/Azure permissions, role inheritance and group membership are not calculated. Detail collection uses the documented derived role-assignment GET and scope tag relationship fallback; missing properties are reported.
- Allowed/denied actions and sensitive action patterns are evidence only. Group findings use explicit GroupId keys. MAA access policy coverage and application exclusions are not collected; app update findings retain potential-risk severity. Role names do not establish MAA enforcement. Conditional Access and Azure management overlap require manual checks.

## Evidence and privacy

- Reports contain tenant data; use restricted storage and avoid real metadata in issue reports. No script bodies are exported, although Graph responses can include them.
- Offline v0.2 evidence lacks full filter inventory, template metadata, detailed compliance settings and complete RBAC scope properties. No new data is inferred.
- Redacted projection omits raw rules, role action details, scope tags, local preflight and update ring detail. Review disclosure risk before sharing. Older redacted snapshots may lack metadata.
- Final export validation checks known tenant identifiers in all files and in decoded HTML, not arbitrary undisclosed/encoded values. Imported preflight text is screened for GUIDs, but imported evidence can contain other sensitive organizational data. Older input files are unchanged. Already redacted snapshots are projected again on re-analysis; correlation tokens are not stable across runs.

See [Validation](Validation.md) for the actual verification status and [Getting started](GettingStarted.md#privacy-and-sharing) for export guidance.
