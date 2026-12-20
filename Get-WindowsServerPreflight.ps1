#Requires -Version 5.1
#Local, read-only observations: no host name, account, domain or tenant identifiers are exported.

[CmdletBinding()]
param(
    [string] $OutputPath = './ServerPreflight.json',
    [switch] $ConfirmNonProduction
)

$ErrorActionPreference = 'Stop'
$checks = [System.Collections.Generic.List[object]]::new()

function Check(
    $id,
    $status,
    $title,
    $evidence,
    $action
) {
    $checks.Add(
        [ordered]@{
            CheckId = $id
            Status  = $status
            Title   = $title
            Evidence = $evidence
            Action  = $action
        }
    )
}

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int] $os.BuildNumber
    $ubr = $cv.UBR
    $isServer = $os.ProductType -in @(2, 3)
    $versionOk = $build -gt 29621 -or (
        $build -eq 29621 -and
        $null -ne $ubr -and
        [int] $ubr -ge 1000
    )

    $status = if (
        -not $isServer -or
        $build -lt 29621 -or
        ($build -eq 29621 -and $null -ne $ubr -and [int] $ubr -lt 1000)
    ) {
        'Blocker'
    }
    elseif ($versionOk) {
        'Manual'
    }
    else {
        'Manual'
    }

    Check LOCAL-001 $status 'Windows Server build' `
        "Server=$isServer; build=$build; revision=$ubr; SKU=$($os.OperatingSystemSKU)" `
        'Confirm eligible Windows Server vNext Insider build 29621.1000 or later; build number alone does not establish Insider eligibility.'

    $status = if ($cv.InstallationType -eq 'Server Core') {
        'Blocker'
    }
    elseif ($cv.InstallationType -eq 'Server') {
        'Passed'
    }
    else {
        'Manual'
    }

    Check LOCAL-002 $status 'Installation type' `
        $(if ($cv.InstallationType -in @('Server Core', 'Server', 'Client', 'Nano Server')) {
            [string] $cv.InstallationType
        }
        else {
            'Unknown'
        }) `
        'Use Desktop Experience; Server Core is not supported.'

    Check LOCAL-003 `
        $(if ($os.ProductType -eq 2) { 'High risk' } else { 'Passed' }) `
        'Domain controller role' `
        $(if ($os.ProductType -eq 2) {
            'Domain controller detected'
        }
        else {
            'Domain controller role not detected'
        }) `
        'Exclude critical identity infrastructure from the preview pilot.'
}
catch {
    Check LOCAL-001 Manual 'Operating system evidence' 'Local OS query failed.' `
        'Verify build, SKU, role and installation type manually.'
}

Check LOCAL-004 `
    $(if ($ConfirmNonProduction) { 'Passed' } else { 'Manual' }) `
    'Nonproduction use' `
    $(if ($ConfirmNonProduction) {
        'Operator confirmed nonproduction use'
    }
    else {
        'Operator confirmation missing'
    }) `
    'Use nonproduction persistent servers only; confirm single-session and persistence separately.'

try {
    $adminIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $adminPrincipal = [Security.Principal.WindowsPrincipal] $adminIdentity
    $admin = $adminPrincipal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )

    Check LOCAL-005 `
        $(if ($admin) { 'Passed' } else { 'Warning' }) `
        'Local administrative access' `
        "Elevated administrator=$admin" `
        'Ensure local administrator access for preparation and inspection.'
}
catch {
    Check LOCAL-005 Manual 'Local administrator access' 'Could not evaluate.' `
        'Verify local administrative access.'
}

try {
    $join = & dsregcmd.exe /status 2>$null | Out-String
    $aad = [regex]::Match(
        $join,
        '(?im)^\s*AzureAdJoined\s*:\s*(YES|NO)\s*$'
    )
    $domain = [regex]::Match(
        $join,
        '(?im)^\s*DomainJoined\s*:\s*(YES|NO)\s*$'
    )

    Check LOCAL-006 Manual 'Join state' `
        "Entra joined=$($aad.Groups[1].Value); Domain joined=$($domain.Groups[1].Value)" `
        'Confirm the documented Entra join or hybrid join enrollment path. Join state is not MDM enrollment.'
}
catch {
    Check LOCAL-006 Manual 'Join state' 'Unable to inspect.' `
        'Verify join state manually.'
}

$serviceChecks = @(
    @{
        Id = 'LOCAL-007'
        Name = 'CcmExec'
        Title = 'Configuration Manager client'
        Action = 'Co-management is outside preview scope; verify existing management.'
    },
    @{
        Id = 'LOCAL-008'
        Name = 'himds'
        Title = 'Azure Connected Machine Agent'
        Action = 'Arc is optional; avoid competing settings.'
    },
    @{
        Id = 'LOCAL-009'
        Name = 'Sense'
        Title = 'Defender for Endpoint service'
        Action = 'Service presence does not establish onboarding or security settings management. Verify management authority.'
    }
)

foreach ($item in $serviceChecks) {
    $service = Get-Service -Name $item.Name -ErrorAction SilentlyContinue
    $evidence = if ($service) {
        "Service present; state=$($service.Status)"
    }
    else {
        'Service not detected'
    }

    Check $item.Id Manual $item.Title $evidence $item.Action
}

try {
    $feature = Get-WindowsFeature -Name BitLocker -ErrorAction Stop
    Check LOCAL-010 `
        $(if ($feature.Installed) { 'Passed' } else { 'Warning' }) `
        'BitLocker feature' `
        "Installed=$($feature.Installed)" `
        'Install and restart before using BitLocker configuration or compliance, if required.'
}
catch {
    Check LOCAL-010 Manual 'BitLocker feature' 'Feature state unavailable.' `
        'Verify if BitLocker is needed.'
}

try {
    $pending = (
        Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    ) -or (
        Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )

    Check LOCAL-011 `
        $(if ($pending) { 'Warning' } else { 'Manual' }) `
        'Pending reboot' `
        "Common reboot markers detected=$pending" `
        'Resolve pending restarts and verify other reboot indicators.'
}
catch {
    Check LOCAL-011 Manual 'Pending reboot' 'Unable to inspect.' `
        'Verify reboot state.'
}

Check LOCAL-012 Manual 'MDM and network readiness' `
    'No effective MDM enrollment or service connectivity verdict.' `
    'Verify existing MDM enrollment, persistence, session type and Microsoft service connectivity for the intended workflows.'

[ordered] @{
    SchemaVersion = 'preflight-1'
    Checks        = $checks.ToArray()
} |
    ConvertTo-Json -Depth 10 |
    Set-Content -LiteralPath $OutputPath -Encoding UTF8

Write-Host 'Local preflight saved. Review manual checks before enrollment.'
