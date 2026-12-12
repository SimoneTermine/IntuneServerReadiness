# Contributing

Open an issue describing the scenario, expected behavior, actual behavior, PowerShell version and tool version. Use synthetic data only. Do not attach live reports, tenant identifiers, group rules, personal paths or unredacted test logs.

For pull requests, keep Graph calls read-only, document new permissions and limitations, and add Pester regression tests. Do not treat unknown evidence as a pass. Run `Invoke-Pester -Path ./tests -CI -Output Detailed` and review PSScriptAnalyzer errors before submitting. Changes must preserve default tenant identifier removal and the reduced-detail export.

For vulnerabilities, follow [SECURITY.md](SECURITY.md).
