# Contributing

Open an issue describing the scenario, expected behavior, actual behavior, PowerShell version and tool version. Use synthetic data only. Do not attach live reports, tenant identifiers, group rules, personal paths or unredacted test logs.

For pull requests, keep Graph calls read-only, document new permissions and limitations, and add Pester regression tests. Do not treat unknown evidence as a pass. Run `Invoke-Pester -Path ./tests -CI -Output Detailed` and review PSScriptAnalyzer errors and warnings before submitting. Use four-space indentation for PowerShell, descriptive function names and explicit parameter names for complex calls. Avoid packing multiple statements onto one line. The selected style rules in `PSScriptAnalyzerSettings.psd1` gate CI; other warnings are reported for review. Run `Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1` to check formatting. Changes must preserve default tenant identifier removal and the reduced-detail export.

For vulnerabilities, follow [SECURITY.md](SECURITY.md).

The report stays self-contained. If changing `templates/Report.html`, regenerate the sample with `./examples/New-SampleReport.ps1`. For the optional offline browser check, install the pinned Playwright test dependency as in the CI workflow and run `node tests/browser/smoke.cjs`. No browser test tooling is required for normal assessment use.
