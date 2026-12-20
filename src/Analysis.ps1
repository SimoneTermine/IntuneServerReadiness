# Pure analysis functions. Never execute expressions returned by Graph.
function Get-ServerSkuAssessment {
    param([string]$Rule, [string]$Mode)
    $skus = @('ServerStandard', 'ServerDatacenter', 'ServerStandardEval', 'ServerDatacenterEval', 'ServerTurbine')
    if ($Mode -notin @('include', 'exclude')) {
        return 'Unknown filter mode'
    }
    # Deliberately support only a single SKU predicate, with optional outer parentheses.
    $r = $Rule.Trim()
    if ($r.StartsWith('(') -and $r.EndsWith(')')) {
        $r = $r.Substring(1, $r.Length - 2).Trim()
    }
    if ($r -notmatch '^device\.operatingSystemSKU\s+-(eq|ne|in|notIn)\s+(.+)$') {
        return 'Manual review required'
    }
    $op = $Matches[1]
    $rhs = $Matches[2].Trim()
    if ($op -in @('eq', 'ne')) {
        if ($rhs -notmatch '^"([A-Za-z0-9]+)"$') {
            return 'Manual review required'
        }
        $values = @($Matches[1])
    }
    else {
        if ($rhs -notmatch '^\[\s*"[A-Za-z0-9]+"(?:\s*,\s*"[A-Za-z0-9]+")*\s*\]$') {
            return 'Manual review required'
        }
        $values = @([regex]::Matches($rhs, '"([A-Za-z0-9]+)"') | ForEach-Object {
                $_.Groups[1].Value
            })
    }
    $allowed = @($skus | Where-Object {
            $match = $_ -in $values
            if ($op -in @('ne', 'notIn')) {
                $match = -not $match
            }
            if ($Mode -eq 'exclude') {
                -not $match
            }
            else {
                $match
            }
        })
    if ($allowed.Count -eq 0) {
        return 'Documented server SKUs excluded'
    }
    if ($allowed.Count -eq $skus.Count) {
        return 'All documented server SKUs pass filter'
    }
    return 'Some documented server SKUs pass filter'
}
function Get-PlatformEvidence {
    param($Object, [bool]$WindowsOnly = $false)
    if ($WindowsOnly) {
        return 'Windows'
    }
    $type = ([string]$Object['@odata.type']) -replace '^#microsoft\.graph\.', ''
    $platforms = @($Object.platforms | ForEach-Object {
            [string]$_
        } | Where-Object {
            $_
        })
    if ($platforms -contains 'windows10' -or $platforms -contains 'windows' -or $type -match '^(windows|win32|winGet|microsoftStoreForBusiness)') {
        return 'Windows'
    }
    if ($platforms.Count -gt 0 -and @($platforms | Where-Object {
                $_ -notmatch '^(android.*|iOS|macOS|linux|aosp)$'
            }).Count -eq 0) {
        return 'Non-Windows'
    }
    if ($type -match '^(android|ios|macOS|linux|aosp)') {
        return 'Non-Windows'
    }
    return 'Unknown'
}
function Get-AssignmentFinding {
    param([string]$Platform, [string]$TargetType, [string]$Mode, [string]$FilterId, $Filter, $Group, [bool]$HasAssignment = $true)
    $result = [ordered]@{
        CheckId        = 'SRV-020'
        Severity       = 'Review'
        Finding        = 'Manual review required'
        Recommendation = 'Review evidence and assignment applicability in Intune.'
        FilterResult   = 'Not evaluated'
    }
    if (-not $HasAssignment) {
        $result.Finding = 'Unassigned'
        $result.Severity = 'Info'
        return [pscustomobject]$result
    }
    if ($Platform -eq 'Non-Windows') {
        $result.Finding = 'Non-Windows platform evidence'
        $result.Severity = 'Info'
        return [pscustomobject]$result
    }
    if ($TargetType -eq 'exclusionGroupAssignmentTarget') {
        $result.Finding = 'Exclusion evidence only'
        $result.Recommendation = 'Evaluate exclusions against all included groups and their membership.'
        return [pscustomobject]$result
    }
    if ($Mode -eq 'none' -and $FilterId -eq [guid]::Empty.ToString()) {
        $FilterId = ''
    }
    if ($FilterId -or ($Mode -and $Mode -ne 'none')) {
        $result.CheckId = 'SRV-007'
        if (-not $FilterId -or -not $Filter -or -not $Filter.rule) {
            $result.Finding = 'Unresolved assignment filter'
            return [pscustomobject]$result
        }
        if ($Filter.platform -notin @('windows10', 'windows')) {
            $result.Finding = 'Filter platform requires review'
            return [pscustomobject]$result
        }
        $result.FilterResult = Get-ServerSkuAssessment -Rule $Filter.rule -Mode $Mode
        if ($result.FilterResult -eq 'Documented server SKUs excluded') {
            $result.Finding = $result.FilterResult
            $result.Severity = 'Info'
            $result.Recommendation = 'Confirm filter support for this workload and review other assignments; this is not an effective targeting verdict.'
            return [pscustomobject]$result
        }
        if ($result.FilterResult -in @('Manual review required', 'Unknown filter mode')) {
            $result.Finding = $result.FilterResult
            return [pscustomobject]$result
        }
    }
    switch ($TargetType) {
        'allDevicesAssignmentTarget' {
            $result.CheckId = 'SRV-005'
            $result.Finding = 'Potential server exposure'
            $result.Severity = if ($Platform -eq 'Windows') {
                'High'
            }
            else {
                'Review'
            }
            $result.Recommendation = 'Review broad device targeting and restrict to intended devices.'
        }
        'allLicensedUsersAssignmentTarget' {
            $result.CheckId = 'SRV-006'
            $result.Finding = 'Potential user-based exposure'
            $result.Severity = if ($Platform -eq 'Windows') {
                'High'
            }
            else {
                'Review'
            }
            $result.Recommendation = 'Review user assignments before enrolling pilot servers.'
        }
        'groupAssignmentTarget' {
            if (-not $Group -or $Group.error) {
                $result.Finding = 'Unresolved group'
            }
            elseif ($Group.groupTypes -contains 'DynamicMembership') {
                $result.CheckId = 'SRV-008'
                $result.Finding = 'Dynamic membership review'
                $result.Recommendation = 'Inspect the complete membership rule and pilot membership, including exclusions.'
            }
            else {
                $result.Finding = 'Group membership review'
                $result.Recommendation = 'Verify actual group membership and user/device targeting.'
            }
        }
        default {
            $result.Finding = 'Unknown assignment target'
        }
    }
    return [pscustomobject]$result
}
function Get-EnrollmentEvidence {
    param($Object)
    $r = $Object.windowsRestriction
    if (-not $r -and $Object.platformType -eq 'windows') {
        $r = $Object.platformRestriction
    }
    if (-not $r) {
        return
    }
    $personal = if ($null -ne $r.personalDeviceEnrollmentBlocked) {
        [string]$r.personalDeviceEnrollmentBlocked
    }
    else {
        'Unknown'
    }
    [pscustomobject]@{
        CheckId                         = 'SRV-001'
        Name                            = $Object.displayName
        ObjectId                        = $Object.id
        Priority                        = $Object.priority
        PlatformBlocked                 = $r.platformBlocked
        PersonalDeviceEnrollmentBlocked = $personal
        BlockedSkus                     = ($r.blockedSkus -join ',')
        ServerDevices                   = 'Manual review required'
        Recommendation                  = 'Verify Server devices, profile priority, assignments and applicable ownership restrictions in the portal.'
    }
}
function Get-RoleScopeFinding {
    param([string]$ScopeType)
    if ($ScopeType -in @('allDevices', 'allLicensedUsers', 'allDevicesAndLicensedUsers')) {
        return 'Broad administrative scope - review'
    }
    if ($ScopeType -eq 'resourceScope') {
        return 'Resource scope - review membership'
    }
    return 'Unknown scope - manual review'
}
