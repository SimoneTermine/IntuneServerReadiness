# Assessment normalization and evidence enrichment. Never execute rule text.
function Get-ComplianceEvidence {
    param($Object)
    $settings = [ordered]@{}
    foreach ($key in @('activeFirewallRequired', 'antivirusRequired', 'antiSpywareRequired', 'configurationManagerComplianceRequired')) {
        $settings[$key] = if ($null -eq $Object[$key]) {
            'Unknown'
        }
        elseif ($Object[$key] -is [bool]) {
            [string]$Object[$key]
        }
        else {
            'Unknown'
        }
    }
    [pscustomobject]@{
        ObjectId = $Object.id
        Name     = $Object.displayName
        Settings = $settings
        Enabled  = @($settings.Keys | Where-Object {
                $settings[$_] -eq 'True'
            })
        Missing  = @($settings.Keys | Where-Object {
                $settings[$_] -eq 'Unknown'
            })
    }
}
function Get-DynamicRuleEvidence {
    param([string]$Rule, [string]$State)
    if (-not $Rule) {
        return 'No dynamic rule available'
    }
    if ($State -and $State -ne 'On') {
        return 'Dynamic rule processing not On; membership requires review'
    }
    # Only a mandatory prefix in a simple AND-only expression is interpreted. Other predicates remain unknown.
    if ($Rule -notmatch '(?i)^\s*\(\s*device\.[A-Za-z]+\s+-(?:startsWith|eq)\s+"[A-Za-z0-9. ]+"\s*\)(?:\s+-?and\s+\(\s*device\.[A-Za-z]+\s+-(?:startsWith|eq)\s+"[A-Za-z0-9. ]+"\s*\))*\s*$') {
        return 'Complex dynamic rule; manual review'
    }
    $m = [regex]::Matches($Rule, '(?i)\bdevice\.deviceOSVersion\s+-startsWith\s+"([0-9.]+)"')
    if ($m.Count -ne 1) {
        return 'Dynamic rule; manual membership review'
    }
    $prefix = $m[0].Groups[1].Value
    if ('10.0.29621'.StartsWith($prefix, [StringComparison]::Ordinal)) {
        return 'Preview build 10.0.29621 matches OS version prefix; remaining conditions and actual membership unverified'
    }
    return 'Preview build 10.0.29621 does not match OS version prefix; other builds and actual membership unverified'
}
function Update-AssessmentEvidence {
    param([System.Collections.IDictionary]$Evidence)
    $oldSchema = $Evidence.SchemaVersion -eq '0.2'
    foreach ($r in @($Evidence.Assignments)) {
        if ($r.FilterMode -eq 'none' -and $r.FilterId -eq [guid]::Empty.ToString()) {
            $r.FilterId = ''
            $r.FilterResult = 'Not evaluated'
            if ($r.Finding -eq 'Unresolved assignment filter') {
                $r.CheckId = 'SRV-008'
                $r.Finding = 'Dynamic membership review'
                $r.Severity = 'Review'
                $r.Recommendation = 'Review group membership and all other assignments.'
                if (-not $r.MembershipRule) {
                    $r.CheckId = 'SRV-020'
                    $r.Finding = 'Group membership review'
                }
            }
        }
        $r.DynamicEvidence = Get-DynamicRuleEvidence $r.MembershipRule $r.MembershipRuleProcessingState
        $r.Applicability = 'Not evaluated'
        if ($r.Platform -eq 'Non-Windows') {
            $r.Applicability = 'Non-Windows platform'
        }
        elseif ($r.Workload -in @('Autopilot profiles', 'Feature updates', 'Quality updates', 'Driver updates')) {
            $r.Applicability = 'Outside documented server preview workload'
            if ($r.AssignmentId) {
                $r.Severity = 'Info'
                $r.Finding = 'Client / excluded preview workload'
                $r.Recommendation = 'Retained as inventory; review targeting separately if needed.'
            }
        }
        elseif ($r.TemplateFamily -eq 'enrollmentConfiguration' -and $r.Workload -eq 'Settings catalog / modern security') {
            # Enrollment template family is not evidence of a specific Autopilot policy type.
            if ($r.TemplateDisplayName -in @('Device Preparation', 'Windows Autopilot device preparation', 'Device preparation policy')) {
                $r.Applicability = 'Windows client provisioning template (metadata match)'
                if ($r.AssignmentId) {
                    $r.Severity = 'Info'
                    $r.Finding = 'Client / excluded preview workload'
                    $r.Recommendation = 'Validate template identity in the portal if metadata is ambiguous.'
                }
            }
            else {
                $r.Applicability = 'Enrollment template; verify specific workload'
                if ($r.AssignmentId) {
                    $r.Severity = 'Review'
                    $r.Finding = 'Enrollment template applicability review'
                    $r.Recommendation = 'Confirm specific enrollment template and server applicability before treating as exposure.'
                }
            }
        }
        elseif ($r.Workload -eq 'Settings catalog / modern security' -and -not $r.TemplateFamily -and $r.Severity -eq 'High') {
            $r.Severity = 'Review'
            $r.Finding = 'Broad targeting; template metadata missing'
            $r.Recommendation = 'Verify policy type and settings before determining server exposure.'
        }
        if ($r.Finding -eq 'Dynamic membership review' -and $r.DynamicEvidence -like 'Preview build 10.0.29621 matches*') {
            $r.Finding = 'Potential server membership'
            $r.Recommendation = 'Review dynamic group rule, remaining conditions and applicable filters before enrollment.'
        }
    }
    $tags = @{}
    foreach ($t in @($Evidence.ScopeTags)) {
        if ($t.id) {
            $tags[[string]$t.id] = $t.displayName
        }
    }
    foreach ($r in @($Evidence.RoleAssignments)) {
        $d = @($Evidence.RoleDefinitions | Where-Object id -eq $r.RoleDefinitionId | Select-Object -First 1)
        $actions = @($d | ForEach-Object {
                $_.rolePermissions
            } | ForEach-Object {
                $_.resourceActions
            } | ForEach-Object {
                $_.allowedResourceActions
            } | Where-Object {
                $_
            } | Sort-Object -Unique)
        $r.AllowedActions = $actions -join '; '
        $r.AllowedActionCount = $actions.Count
        $r.SensitiveActions = @($actions | Where-Object {
                $_ -match '(?i)_(wipe|retire|restart|reboot|remoteLock|resetPasscode|elevation|fullControl|takeFullControl|windowsUnattended|unattendedAccess|assign|create|update|delete|rotate|recover|read.*(password|key))$'
            }) -join '; '
        $r.DeniedActions = @($d | ForEach-Object {
                $_.rolePermissions
            } | ForEach-Object {
                $_.resourceActions
            } | ForEach-Object {
                $_.notAllowedResourceActions
            } | Where-Object {
                $_
            } | Sort-Object -Unique) -join '; '
        $r.ScopeTagNames = @(foreach ($id in ([string]$r.ScopeTags -split ',')) {
                if ($id) {
                    if ($tags.ContainsKey($id)) {
                        $tags[$id]
                    }
                    else {
                        "Unresolved tag $id"
                    }
                }
            }) -join ', '
        if (-not $r.DetailStatus) {
            $r.DetailStatus = 'Legacy evidence; property presence unknown'
        }
        if ($r.DetailStatus -ne 'Collected' -or ($r.ScopeType -eq 'resourceScope' -and -not ($r.ResourceScopes -or $r.ScopeMembers)) -or -not $r.Members) {
            $r.Finding = 'Incomplete administrative scope evidence'
        }
    }
    if ($oldSchema) {
        $Evidence.LegacySource = $true
        $Evidence.Coverage = @($Evidence.Coverage) + @(@{
                Area   = 'Policy template metadata / compliance settings / filter inventory'
                Status = 'Manual'
                Detail = 'Not fully present in schema 0.2. Run live collection for new evidence.'
            })
    }
    if (@($Evidence.RoleAssignments | Where-Object Finding -eq 'Incomplete administrative scope evidence').Count -gt 0 -and -not @($Evidence.Coverage | Where-Object Area -eq 'Administrative scope details').Count) {
        $Evidence.Coverage = @($Evidence.Coverage) + @(@{
                Area   = 'Administrative scope details'
                Status = 'Partial'
                Detail = 'At least one role assignment lacks sufficient scope evidence; inspect RBAC.'
            })
    }
    $Evidence.SchemaVersion = '0.4'
    $Evidence.AnalyzedUtc = [datetime]::UtcNow.ToString('o')
    return $Evidence
}
function New-ShareableEvidence {
    param([System.Collections.IDictionary]$Evidence)
    # Allowlisted projection: no raw names, rules, IDs, exception strings or arbitrary metadata.
    # Correlation tokens are per run; intentionally not stable across reports.
    $map = @{}
    $groupMap = @{}
    $roleMap = @{}
    $tagMap = @{}
    $filterMap = @{}
    function Token($value, $prefix, $dict) {
        if (-not $value) {
            return ''
        }
        $k = [string]$value
        if (-not $dict.ContainsKey($k)) {
            $dict[$k] = "$prefix-$($dict.Count+1)"
        }
        return $dict[$k]
    }
    function Fixed($value, $allowed) {
        if ($value -in $allowed) {
            return $value
        }
        return 'Other / redacted'
    }
    $workloads = @('Settings catalog / modern security',
        'Legacy configuration / update rings',
        'Compliance',
        'Endpoint security intents',
        'Administrative templates',
        'Applications',
        'Policy sets',
        'Feature updates',
        'Quality updates',
        'Driver updates',
        'Autopilot profiles',
        'Enrollment configurations',
        'PowerShell scripts',
        'Remediations')
    $rows = @(foreach ($r in $Evidence.Assignments) {
            $oid = Token $r.ObjectId 'Object' $map
            $gid = Token $r.GroupId 'Group' $groupMap
            $fid = Token $r.FilterId 'Filter' $filterMap
            [ordered]@{
                ObjectId        = $oid
                Name            = $oid
                AssignmentId    = $(if ($r.AssignmentId) {
                        'Assignment-' + [guid]::NewGuid().ToString('N')
                    }
                    else {
                        ''
                    })
                GroupId         = $gid
                GroupName       = $gid
                FilterId        = $fid
                FilterName      = $fid
                Workload        = (Fixed $r.Workload $workloads)
                Platform        = (Fixed $r.Platform @('Windows', 'Non-Windows', 'Unknown'))
                Intent          = (Fixed $r.Intent @('required', 'available', 'uninstall', 'availableWithoutEnrollment', ''))
                TargetType      = (Fixed $r.TargetType @('groupAssignmentTarget',
                    'allDevicesAssignmentTarget',
                    'allLicensedUsersAssignmentTarget',
                    'exclusionGroupAssignmentTarget',
                    ''))
                FilterMode      = (Fixed $r.FilterMode @('include', 'exclude', 'none', ''))
                Severity        = (Fixed $r.Severity @('High', 'Review', 'Info'))
                CheckId         = $(if ($r.CheckId -match '^SRV-\d{3}$') {
                        $r.CheckId
                    }
                    else {
                        'SRV-020'
                    })
                Finding         = (Fixed $r.Finding @('Potential server exposure',
                    'Potential user-based exposure',
                    'Potential server membership',
                    'Dynamic membership review',
                    'Group membership review',
                    'Unassigned',
                    'Enrollment assignment evidence',
                    'Unresolved assignment filter',
                    'Client / excluded preview workload',
                    'Enrollment template applicability review',
                    'Broad targeting; template metadata missing',
                    'Documented server SKUs excluded',
                    'Exclusion evidence only',
                    'Non-Windows platform evidence'))
                FilterResult    = (Fixed $r.FilterResult @('Not evaluated',
                    'Documented server SKUs excluded',
                    'All documented server SKUs pass filter',
                    'Some documented server SKUs pass filter',
                    'Manual review required',
                    'Unknown filter mode'))
                MembershipRule  = $(if ($r.MembershipRule) {
                        '[redacted]'
                    }
                    else {
                        ''
                    })
                DynamicEvidence = $(if ($r.DynamicEvidence -like 'Preview build 10.0.29621 matches*') {
                        'Preview build 10.0.29621 matches OS version prefix; remaining conditions and actual membership unverified'
                    }
                    else {
                        'Rule details redacted'
                    })
                Recommendation  = 'Review original evidence locally'
                Applicability   = 'Not evaluated'
            }
        })
    $rb = @(foreach ($r in $Evidence.RoleAssignments) {
            $id = Token $r.RoleDefinitionId 'Role' $roleMap
            [ordered]@{
                Name               = (Token $r.ObjectId 'Object' $map)
                RoleDefinition     = $id
                RoleDefinitionId   = $id
                ScopeType          = (Fixed $r.ScopeType @('resourceScope', 'allDevices', 'allLicensedUsers', 'allDevicesAndLicensedUsers'))
                AllowedActionCount = [int]$r.AllowedActionCount
                DetailStatus       = (Fixed $r.DetailStatus @('Collected', 'Partial', 'Legacy evidence; property presence unknown'))
                Finding            = $(if ($r.Finding -eq 'Incomplete administrative scope evidence') {
                        'Incomplete administrative scope evidence'
                    }
                    elseif ($r.Finding -eq 'Broad administrative scope - review') {
                        'Broad administrative scope - review'
                    }
                    else {
                        'Review original administrative evidence locally'
                    })
            }
        })
    $cov = @(foreach ($c in $Evidence.Coverage) {
            [ordered]@{
                Area   = (Fixed $c.Area ($workloads + @('Filters',
                    'Scripts',
                    'Role definitions',
                    'Role assignments',
                    'Scope tags',
                    'Server devices enrollment control',
                    'Automatic MDM enrollment scope',
                    'Conditional Access',
                    'Effective targeting and RBAC',
                    'Policy template metadata / compliance settings / filter inventory',
                    'RBAC assignment detail',
                    'Administrative scope details')))
                Status = (Fixed $c.Status @('OK', 'Failed', 'Partial', 'Manual', 'Skipped'))
                Detail = 'Details redacted'
            }
        })
    $fs = @(foreach ($f in $Evidence.Filters) {
            $id = Token $f.id 'Filter' $filterMap
            [ordered]@{
                id          = $id
                displayName = $id
                platform    = (Fixed $f.platform @('windows', 'windows10', 'android', 'iOS', 'macOS'))
                rule        = '[redacted]'
            }
        })
    $en = @(foreach ($r in $Evidence.Enrollment) {
            $id = Token $r.ObjectId 'Object' $map
            [ordered]@{
                ObjectId                        = $id
                Name                            = $id
                Priority                        = [int]$r.Priority
                PlatformBlocked                 = (Fixed ([string]$r.PlatformBlocked) @('True', 'False'))
                PersonalDeviceEnrollmentBlocked = (Fixed ([string]$r.PersonalDeviceEnrollmentBlocked) @('True', 'False'))
                ServerDevices                   = 'Manual review required'
            }
        })
    $co = @(foreach ($r in $Evidence.Compliance) {
            $id = Token $r.ObjectId 'Object' $map
            [ordered]@{
                ObjectId = $id
                Name     = $id
                Enabled  = @($r.Enabled | Where-Object {
                        $_ -in @('activeFirewallRequired', 'antivirusRequired', 'antiSpywareRequired', 'configurationManagerComplianceRequired')
                    })
                Missing  = @($r.Missing | Where-Object {
                        $_ -in @('activeFirewallRequired', 'antivirusRequired', 'antiSpywareRequired', 'configurationManagerComplianceRequired')
                    })
            }
        })
    return [ordered]@{
        SchemaVersion   = '0.4'
        LegacySource    = [bool]$Evidence.LegacySource
        Anonymized      = $true
        GeneratedUtc    = 'Redacted'
        Assignments     = $rows
        Coverage        = $cov
        Enrollment      = $en
        RoleAssignments = $rb
        Filters         = $fs
        Compliance      = $co
        RoleDefinitions = @()
        ScopeTags       = @()
    }
}
function Complete-ReadinessRun {
    param($Evidence, [string]$OutputPath, [switch]$Anonymize, [switch]$Offline, [string[]]$KnownTenantIds = @(), [string]$PreflightPath)
    # Normalize PSCustomObjects and ordered dictionaries to one schema for live and offline runs.
    $data = $Evidence | ConvertTo-Json -Depth 100 | ConvertFrom-Json -AsHashtable -Depth 100
    # Legacy snapshots may omit optional collections. Normalize missing sections to empty arrays.
    foreach ($section in @('Assignments',
        'Coverage',
        'Enrollment',
        'RoleAssignments',
        'RoleDefinitions',
        'ScopeTags',
        'Filters',
        'Compliance',
        'UpdateRings',
        'Readiness')) {
        if ($null -eq $data[$section]) { $data[$section] = @() }
    }
    # Preserve the source version only if it is valid version metadata, not arbitrary imported text.
    $sourceVersion = 'Unknown'
    if ($Offline -and $data.ToolVersion -is [string] -and $data.ToolVersion -match '^\d{1,3}\.\d{1,3}\.\d{1,3}(-preview)?$') {
        $sourceVersion = $data.ToolVersion
    }
    # Sanitize the original evidence before any export or anonymization.
    $KnownTenantIds = @($KnownTenantIds) + @(Get-TenantIdentifiers $data)
    $data = Remove-TenantIdentifiers $data -KnownTenantIds $KnownTenantIds
    foreach ($c in @($data.Coverage)) {
        if ($c.Status -in @('Failed', 'Partial')) {
            $c.Detail = 'Collection incomplete; inspect the source locally.'
        }
    }
    if (-not $data.Anonymized) {
        $data = Update-AssessmentEvidence $data
    }
    if ($PreflightPath) {
        if ($data.Anonymized) {
            throw 'Use the original evidence to add a local preflight; redacted snapshots cannot be re-evaluated reliably.'
        }
        $data.Preflight = Import-PreflightEvidence $PreflightPath
    }
    elseif ($data.Preflight -and -not $data.Anonymized) {
        $data.Preflight = ConvertTo-ValidatedPreflight $data.Preflight
    }
    if (-not $data.Anonymized -or -not $data.Readiness) {
        $data.Readiness = @(Get-ReadinessChecks $data)
    }
    # Never trust a snapshot's Anonymized flag as proof that its fields are safe.
    if ($Anonymize -or $data.Anonymized) {
        $safeChecks = @(ConvertTo-ShareableReadiness $data.Readiness)
        $data = New-ShareableEvidence $data
        $data.Readiness = $safeChecks
    }
    if ($data.Anonymized) {
        [void]$data.Remove('Preflight')
        [void]$data.Remove('UpdateRings')
        $data.Readiness = @(ConvertTo-ShareableReadiness $data.Readiness)
    }
    $data.SchemaVersion = '0.4'
    $data.ToolVersion = '0.4.2-preview'
    if ($Offline) { $data.SourceToolVersion = $sourceVersion }
    $data = Remove-TenantIdentifiers $data -KnownTenantIds $KnownTenantIds
    $data.Mode = if ($Offline) {
        'Offline re-analysis'
    }
    else {
        'Live collection'
    }
    $run = Join-Path $OutputPath ('Run-' + [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $staging = Join-Path $OutputPath ('.pending-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $staging -ErrorAction Stop | Out-Null
    try {
        Export-SafeCsv $data.Assignments (Join-Path $staging 'Assignments.csv') @('Workload',
            'Name',
            'ObjectId',
            'ObjectType',
            'TemplateFamily',
            'TemplateId',
            'TemplateDisplayName',
            'Technologies',
            'Platform',
            'AssignmentId',
            'Intent',
            'TargetType',
            'GroupId',
            'GroupName',
            'GroupTypes',
            'MembershipRule',
            'MembershipRuleProcessingState',
            'DynamicEvidence',
            'FilterId',
            'FilterMode',
            'FilterName',
            'FilterRule',
            'FilterResult',
            'ScopeTags',
            'CheckId',
            'Severity',
            'Finding',
            'Recommendation',
            'Applicability')
        Export-SafeCsv $data.Coverage (Join-Path $staging 'Coverage.csv') @('Area', 'Status', 'Detail')
        Export-SafeCsv $data.Enrollment (Join-Path $staging 'Enrollment.csv') @('CheckId',
            'Name',
            'ObjectId',
            'Priority',
            'PlatformBlocked',
            'PersonalDeviceEnrollmentBlocked',
            'BlockedSkus',
            'ServerDevices',
            'Recommendation')
        Export-SafeCsv $data.RoleAssignments (Join-Path $staging 'RBAC.csv') @('Name',
            'RoleDefinition',
            'ScopeType',
            'ResourceScopes',
            'Members',
            'ScopeMembers',
            'AdminGroups',
            'ScopeGroups',
            'ScopeTags',
            'ScopeTagNames',
            'DetailStatus',
            'MissingFields',
            'AllowedActionCount',
            'AllowedActions',
            'DeniedActions',
            'SensitiveActions',
            'Finding')
        Export-SafeCsv $data.Filters (Join-Path $staging 'Filters.csv') @('id', 'displayName', 'platform', 'rule')
        Export-SafeCsv $data.Compliance (Join-Path $staging 'Compliance.csv') @('ObjectId', 'Name', 'Enabled', 'Missing')
        $updateRows = @(foreach ($u in $data.UpdateRings) {
                $row = [ordered]@{
                    ObjectId = $u.ObjectId
                    Name     = $u.Name
                }
                foreach ($key in @('automaticUpdateMode',
                    'qualityUpdatesDeferralPeriodInDays',
                    'deadlineForQualityUpdatesInDays',
                    'deadlineGracePeriodInDays',
                    'postponeRebootUntilAfterDeadline',
                    'userPauseAccess',
                    'skipChecksBeforeRestart')) {
                    $row[$key] = $u.Settings[$key]
                }
                [pscustomobject]$row
            })
        Export-SafeCsv $updateRows (Join-Path $staging 'UpdateRings.csv') @('ObjectId',
            'Name',
            'automaticUpdateMode',
            'qualityUpdatesDeferralPeriodInDays',
            'deadlineForQualityUpdatesInDays',
            'deadlineGracePeriodInDays',
            'postponeRebootUntilAfterDeadline',
            'userPauseAccess',
            'skipChecksBeforeRestart')
        Export-SafeCsv $data.Readiness (Join-Path $staging 'Readiness.csv') @('CheckId', 'Category', 'Status', 'Title', 'Object', 'Evidence', 'Impact', 'Action', 'Portal', 'Reference')
        $data | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath (Join-Path $staging 'Evidence.json') -Encoding utf8
        Write-ReadinessReport -Path (Join-Path $staging 'Report.html') -Evidence $data
        Assert-SafeAssessmentArtifacts -Path $staging -KnownTenantIds $KnownTenantIds
        Move-Item -LiteralPath $staging -Destination $run -ErrorAction Stop
    }
    catch {
        # Clean up only the staging directory created by this invocation.
        Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
    Write-Host "Report saved to $run. Review coverage and manual checks before interpreting findings."
}
