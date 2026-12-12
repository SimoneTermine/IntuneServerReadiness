# Validation status — v0.4.1-preview

- v0.4.0-preview: lab tenant execution generated a report successfully. The supplied Pester NUnit result (December 12, 2026) reported 49 passed, zero failed/skipped. The report contained no original tenant identifier in the decoded evidence. Compliance detail, role assignment detail and update ring evidence were present.
- The full set of live CSV/JSON exports and a local candidate server preflight were not independently inspected. These are not claimed as validated.
- v0.4.1-preview: three new regression tests (52 total) cover explicit group IDs and approval-aware RBAC wording. They have not been run in the authoring environment. CI and another offline/live smoke test are required before tagging the pre-release.
- Browser checks for the v0.4 dashboard included all ten sections, filtering, search, responsive layout and light/dark theme. The included sample and screenshot are synthetic; the screenshot illustrates the v0.4 layout.
- No real tenant evidence or local test XML is included. No production readiness certification is implied.
