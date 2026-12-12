# Check identifiers

| ID | Coverage in v0.3 |
|---|---|
| SRV-001 | Enrollment restriction evidence; Server devices manual |
| SRV-002 | Enrollment assignment evidence; effective priority manual |
| SRV-005 | Broad device assignment exposure, conditional on classification |
| SRV-006 | Broad user assignment exposure, conditional on classification |
| SRV-007 | Conservative SKU predicate and filter evidence |
| SRV-008 | Dynamic group rule inventory and preview-build prefix evidence; actual membership manual |
| SRV-015 | Broad RBAC scope evidence; detail lookup, allowed/denied action strings; effective permissions manual |
| SRV-020 | Unassigned, unsupported, unresolved or unknown evidence |

Additional evidence: four Boolean Windows compliance settings excluded from the Insider Preview, full assignment filter inventory and policy template metadata. Findings are not a complete assessment of effective settings, targeting or privileges. No readiness score. MDM user scope, Conditional Access and Azure/Entra administrative boundaries remain manual.

## Pre-enrollment checks (v0.4)

PRE-001–008: enrollment prerequisites and ownership; PRE-010–015: policy/group targeting, setting compatibility, apps and scripts; PRE-020–023: unsupported compliance settings and access; PRE-030–031: update rings and maintenance; PRE-040–042: administrative access; PRE-050: management authority; PRE-060: coverage; PRE-070: candidate server evidence. LOCAL-001–012: local preflight. The same check ID can appear for multiple objects. Status is scoped to the individual finding. Manual is not Passed; a high-risk finding describes potential exposure, not confirmed policy application.

PRE-011 groups rows using their explicit GroupId (not display name). PRE-041 distinguishes a sole mobile-app update permission from other sensitive actions, without asserting that MAA applies or reducing a broad potential risk solely because approval is possible.
