#Requires -Version 5.1
<#
.SYNOPSIS
    Collects read-only local Windows Server readiness observations.
.DESCRIPTION
    Writes twelve preflight checks to a JSON file for the tenant assessment.
    No enrollment, configuration changes, Graph requests or raw identity output.
    Observations do not establish eligibility or effective enrollment.
.PARAMETER OutputPath
    Destination JSON file. The default is ServerPreflight.json in the current directory.
.PARAMETER ConfirmNonProduction
    Records the operator's attestation that the candidate is nonproduction.
.EXAMPLE
    .\Get-WindowsServerPreflight.ps1 -ConfirmNonProduction
#>

[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = './ServerPreflight.json',

    [switch]$ConfirmNonProduction
)

$ErrorActionPreference = 'Stop'
$checks = [System.Collections.Generic.List[object]]::new()

function Add-PreflightCheck {
    param(
        [string]$Id,
        [string]$Status,
        [string]$Title,
        [string]$Evidence,
        [string]$Action
    )

    $checks.Add([ordered]@{
            CheckId  = $Id
            Status   = $Status
            Title    = $Title
            Evidence = $Evidence
            Action   = $Action
        })
}

# Collect each source independently so a failed registry query does not hide OS evidence.
$os = $null
$currentVersion = $null
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
}
catch {
    $os = $null # Do not export exception text or raw OS objects.
}
try {
    $currentVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
}
catch {
    $currentVersion = $null # Unknown registry values remain manual checks.
}

$build = 0
$revision = 0
$sku = 0
$hasBuild = $null -ne $os -and [int]::TryParse([string]$os.BuildNumber, [ref]$build) -and $build -gt 0
$hasRevision = $null -ne $currentVersion -and [int]::TryParse([string]$currentVersion.UBR, [ref]$revision) -and $revision -ge 0
$hasSku = $null -ne $os -and [int]::TryParse([string]$os.OperatingSystemSKU, [ref]$sku)
$productType = if ($os.ProductType -in @(1, 2, 3)) {
    [int]$os.ProductType
}
else {
    0
}
$server = if ($productType -eq 1) {
    'False'
}
elseif ($productType -in @(2, 3)) {
    'True'
}
else {
    'Unknown'
}
$buildStatus = 'Manual'
if ($productType -eq 1 -or ($hasBuild -and $build -lt 29621) -or
    ($hasBuild -and $build -eq 29621 -and $hasRevision -and $revision -lt 1000)) {
    $buildStatus = 'Blocker'
}
$buildEvidence = 'Server={0}; build={1}; revision={2}; SKU={3}' -f $server,
$(if ($hasBuild) {
        $build
    }
    else {
        'Unknown'
    }),
$(if ($hasRevision) {
        $revision
    }
    else {
        'Unknown'
    }),
$(if ($hasSku) {
        $sku
    }
    else {
        'Unknown'
    })
Add-PreflightCheck -Id LOCAL-001 -Status $buildStatus -Title 'Windows Server build' -Evidence $buildEvidence `
    -Action 'Confirm eligible Windows Server vNext Insider build 29621.1000 or later; build number alone does not establish Insider eligibility.'

$installationType = 'Unknown'
if ($currentVersion.InstallationType -in @('Server Core', 'Server', 'Client', 'Nano Server')) {
    $installationType = [string]$currentVersion.InstallationType
}
$installationStatus = if ($installationType -eq 'Server Core') {
    'Blocker'
}
elseif ($installationType -eq 'Server') {
    'Passed'
}
else {
    'Manual'
}
Add-PreflightCheck -Id LOCAL-002 -Status $installationStatus -Title 'Installation type' -Evidence $installationType `
    -Action 'Use Desktop Experience; Server Core is not supported.'

$roleStatus = if ($productType -eq 2) {
    'High risk'
}
elseif ($productType -eq 3) {
    'Passed'
}
else {
    'Manual'
}
$roleEvidence = if ($productType -eq 2) {
    'Domain controller detected'
}
elseif ($productType -eq 3) {
    'Domain controller role not detected'
}
else {
    'Server role unknown'
}
Add-PreflightCheck -Id LOCAL-003 -Status $roleStatus -Title 'Domain controller role' -Evidence $roleEvidence `
    -Action 'Exclude critical identity infrastructure from the preview pilot.'

$nonProductionStatus = if ($ConfirmNonProduction) {
    'Passed'
}
else {
    'Manual'
}
$nonProductionEvidence = if ($ConfirmNonProduction) {
    'Operator confirmed nonproduction use'
}
else {
    'Operator confirmation missing'
}
Add-PreflightCheck -Id LOCAL-004 -Status $nonProductionStatus -Title 'Nonproduction use' -Evidence $nonProductionEvidence `
    -Action 'Use nonproduction persistent servers only; confirm single-session and persistence separately.'

$adminStatus = 'Manual'
$adminEvidence = 'Could not evaluate.'
try {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $adminStatus = if ($admin) {
        'Passed'
    }
    else {
        'Warning'
    }
    $adminEvidence = "Elevated administrator=$admin"
}
catch {
    $adminStatus = 'Manual' # Identity objects are never exported.
}
Add-PreflightCheck -Id LOCAL-005 -Status $adminStatus -Title 'Local administrative access' -Evidence $adminEvidence `
    -Action 'Ensure local administrator access for preparation and inspection.'

$joinEvidence = 'Entra joined=Unknown; Domain joined=Unknown'
try {
    $join = & dsregcmd.exe /status 2>$null | Out-String
    if ($LASTEXITCODE -eq 0) {
        $aad = [regex]::Match($join, '(?im)^\s*AzureAdJoined\s*:\s*(YES|NO)\s*$')
        $domain = [regex]::Match($join, '(?im)^\s*DomainJoined\s*:\s*(YES|NO)\s*$')
        $aadState = if ($aad.Success) {
            $aad.Groups[1].Value.ToUpperInvariant()
        }
        else {
            'Unknown'
        }
        $domainState = if ($domain.Success) {
            $domain.Groups[1].Value.ToUpperInvariant()
        }
        else {
            'Unknown'
        }
        $joinEvidence = "Entra joined=$aadState; Domain joined=$domainState"
    }
}
catch {
    $joinEvidence = 'Entra joined=Unknown; Domain joined=Unknown'
}
Add-PreflightCheck -Id LOCAL-006 -Status Manual -Title 'Join state' -Evidence $joinEvidence `
    -Action 'Confirm the documented Entra join or hybrid join enrollment path. Join state is not MDM enrollment.'

$managementServices = @(
    @{
        Id     = 'LOCAL-007'
        Name   = 'CcmExec'
        Title  = 'Configuration Manager client'
        Action = 'Co-management is outside preview scope; verify existing management.'
    }
    @{
        Id     = 'LOCAL-008'
        Name   = 'himds'
        Title  = 'Azure Connected Machine Agent'
        Action = 'Arc is optional; avoid competing settings.'
    }
    @{
        Id     = 'LOCAL-009'
        Name   = 'Sense'
        Title  = 'Defender for Endpoint service'
        Action = 'Service presence does not establish onboarding or security settings management. Verify management authority.'
    }
)
$services = @()
$serviceQuerySucceeded = $false
try {
    $services = @(Get-Service -ErrorAction Stop)
    $serviceQuerySucceeded = $true
}
catch {
    $serviceQuerySucceeded = $false # An enumeration failure does not establish absence.
}
foreach ($item in $managementServices) {
    $serviceEvidence = 'Service state unavailable'
    if ($serviceQuerySucceeded) {
        $service = $services | Where-Object Name -eq $item.Name | Select-Object -First 1
        if ($service) {
            $state = if ($service.Status -in @('Stopped', 'StartPending', 'StopPending', 'Running', 'ContinuePending', 'PausePending', 'Paused')) {
                $service.Status
            }
            else {
                'Unknown'
            }
            $serviceEvidence = "Service present; state=$state"
        }
        else {
            $serviceEvidence = 'Service not detected'
        }
    }
    Add-PreflightCheck -Id $item.Id -Status Manual -Title $item.Title -Evidence $serviceEvidence -Action $item.Action
}

$featureStatus = 'Manual'
$featureEvidence = 'Feature state unavailable.'
try {
    $feature = Get-WindowsFeature -Name BitLocker -ErrorAction Stop
    if ($feature.Installed -is [bool]) {
        $featureStatus = if ($feature.Installed) {
            'Passed'
        }
        else {
            'Warning'
        }
        $featureEvidence = "Installed=$($feature.Installed)"
    }
}
catch {
    $featureStatus = 'Manual' # ServerManager may not be present or accessible.
}
Add-PreflightCheck -Id LOCAL-010 -Status $featureStatus -Title 'BitLocker feature' -Evidence $featureEvidence `
    -Action 'Install and restart before using BitLocker configuration or compliance, if required.'

$rebootMarkers = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
)
$pending = $false
$unknown = $false
foreach ($marker in $rebootMarkers) {
    try {
        if (Test-Path -LiteralPath $marker -ErrorAction Stop) {
            $pending = $true
        }
    }
    catch {
        $unknown = $true
    }
}
try {
    $sessionManager = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
    if (@($sessionManager.PendingFileRenameOperations | Where-Object {
                $_
            }).Count -gt 0) {
        $pending = $true
    }
}
catch {
    $unknown = $true
}
$rebootStatus = if ($pending) {
    'Warning'
}
else {
    'Manual'
}
$rebootEvidence = if ($pending) {
    'Common reboot markers detected=True'
}
elseif ($unknown) {
    'Reboot marker assessment incomplete'
}
else {
    'Common reboot markers detected=False'
}
Add-PreflightCheck -Id LOCAL-011 -Status $rebootStatus -Title 'Pending reboot' -Evidence $rebootEvidence `
    -Action 'Resolve pending restarts and verify other reboot indicators.'

Add-PreflightCheck -Id LOCAL-012 -Status Manual -Title 'MDM and network readiness' `
    -Evidence 'No effective MDM enrollment or service connectivity verdict.' `
    -Action 'Verify existing MDM enrollment, persistence, session type and Microsoft service connectivity for the intended workflows.'

[ordered]@{
    SchemaVersion = 'preflight-1'
    ToolVersion   = '0.4.2-preview'
    Checks        = $checks.ToArray()
} | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Host 'Local preflight saved. Review manual checks before enrollment.'
