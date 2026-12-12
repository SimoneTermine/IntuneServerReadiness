# Synthetic demonstration only; no Graph connection.
#Requires -Version 7.2
. "$PSScriptRoot/../src/Reporting.ps1"
. "$PSScriptRoot/../src/Readiness.ps1"
$data=Get-Content -LiteralPath "$PSScriptRoot/SyntheticEvidence.json" -Raw | ConvertFrom-Json -AsHashtable
$data.Readiness=@(Get-ReadinessChecks $data)
Write-ReadinessReport -Path (Join-Path $PSScriptRoot 'SampleReport.html') -Evidence $data
