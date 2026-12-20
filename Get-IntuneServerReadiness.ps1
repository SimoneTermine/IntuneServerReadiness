#Requires -Version 7.2
<#
.SYNOPSIS
    Assesses Microsoft Intune tenant configuration for Windows Server preview readiness.
.DESCRIPTION
    Collects read-only Graph evidence, or re-analyzes an existing evidence file, and exports an offline report.
.PARAMETER TenantId
    Target tenant GUID for delegated live collection.
.PARAMETER OfflineEvidencePath
    Existing evidence JSON for offline re-analysis.
.PARAMETER SourceTenantId
    Known source tenant GUID for privacy sanitization of older evidence.
.PARAMETER Anonymize
    Creates a reduced-detail shareable projection. Review it before sharing.
.PARAMETER PreflightPath
    Local Windows Server preflight JSON to include in a non-redacted assessment.
.PARAMETER OutputPath
    Destination directory for versioned assessment runs.
.PARAMETER IncludeScripts
    Requests the additional read-only script inventory scope.
.EXAMPLE
    ./Get-IntuneServerReadiness.ps1 -OfflineEvidencePath ./examples/SyntheticEvidence.json
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory, ParameterSetName = "Live")][guid]$TenantId,
    [Parameter(Mandatory, ParameterSetName = "Offline")][string]$OfflineEvidencePath,
    [Parameter(ParameterSetName = "Offline")][guid]$SourceTenantId,
    [switch]$Anonymize,
    [string]$PreflightPath,
    [string]$OutputPath = './ServerReadiness',
    [Parameter(ParameterSetName = "Live")][switch]$IncludeScripts
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/src/Graph.ps1"
. "$PSScriptRoot/src/Analysis.ps1"
. "$PSScriptRoot/src/Reporting.ps1"
. "$PSScriptRoot/src/Assessment.ps1"
. "$PSScriptRoot/src/Readiness.ps1"
if ($PSCmdlet.ParameterSetName -eq 'Offline') {
    $evidence = Get-Content -LiteralPath $OfflineEvidencePath -Raw | ConvertFrom-Json -AsHashtable -Depth 100
    if ($evidence -isnot [System.Collections.IDictionary] -or $evidence.SchemaVersion -notin @('0.2', '0.3', '0.4')) {
        throw 'Unsupported evidence schema.'
    }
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
        if ($null -ne $evidence[$section] -and ($evidence[$section] -isnot [array] -or @($evidence[$section] | Where-Object { $_ -isnot [System.Collections.IDictionary] }).Count)) {
            throw 'Invalid evidence collection structure.'
        }
    }
    if ($null -ne $evidence.Anonymized -and $evidence.Anonymized -isnot [bool]) { throw 'Invalid evidence privacy flag.' }
    Complete-ReadinessRun -Evidence $evidence -OutputPath $OutputPath -Anonymize:$Anonymize -Offline -PreflightPath $PreflightPath -KnownTenantIds @([string]$SourceTenantId)
    return
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
$scopes = @('DeviceManagementConfiguration.Read.All',
    'DeviceManagementApps.Read.All',
    'DeviceManagementRBAC.Read.All',
    'Group.Read.All',
    'DeviceManagementServiceConfig.Read.All')
if ($IncludeScripts) {
    $scopes += 'DeviceManagementScripts.Read.All'
}
$coverage = [System.Collections.Generic.List[object]]::new()
$rows = [System.Collections.Generic.List[object]]::new()
$enrollment = [System.Collections.Generic.List[object]]::new()
$rbac = [System.Collections.Generic.List[object]]::new()
$groups = @{}
$filters = @{}
$compliance = [System.Collections.Generic.List[object]]::new()
$updateRings = [System.Collections.Generic.List[object]]::new()
function Add-Coverage($Area, $Status, $Detail) {
    $coverage.Add([pscustomobject]@{
            Area   = $Area
            Status = $Status
            Detail = $Detail
        })
}
function Get-GroupEvidence([string]$Id) {
    if (-not $Id) {
        return $null
    }
    if (-not $groups.ContainsKey($Id)) {
        try {
            $safeId = [guid]$Id
            $groups[$Id] = Invoke-ReadGraph -Uri ('https://graph.microsoft.com/v1.0/groups/' + $safeId + '?$select=id,displayName,groupTypes,membershipRule,membershipRuleProcessingState')
        }
        catch {
            $groups[$Id] = @{
                displayName = 'Unresolved'
                error       = $true
            }
            Add-Coverage "Group $Id" Failed 'Graph request failed; inspect permissions and retry.'
        }
    }
    return $groups[$Id]
}
$connected = $false
try {
    Connect-MgGraph -TenantId $TenantId -Scopes $scopes -ContextScope Process -NoWelcome -ErrorAction Stop | Out-Null
    $connected = $true
    $ctx = Get-MgContext
    if ($ctx.TenantId -ne $TenantId.ToString() -or $ctx.AuthType -ne 'Delegated' -or $ctx.Environment -ne 'Global') {
        throw 'Unexpected authentication context. Only delegated Microsoft Graph Global is supported.'
    }
    $missing = @($scopes | Where-Object {
            $_ -notin $ctx.Scopes
        })
    if ($missing.Count) {
        throw "Required delegated scopes not granted: $($missing -join ', ')"
    }
    # The SDK token can contain additional permissions granted previously. This script sends GET only.
    try {
        foreach ($f in @(Get-GraphCollection 'deviceManagement/assignmentFilters')) {
            $filters[$f.id] = $f
        }
        Add-Coverage Filters OK "$($filters.Count) filters"
    }
    catch {
        Add-Coverage Filters Failed 'Graph request failed; inspect permissions and retry.'
    }
    $workloads = [ordered]@{
        'Settings catalog / modern security'  = @('deviceManagement/configurationPolicies', 'beta', $false)
        'Legacy configuration / update rings' = @('deviceManagement/deviceConfigurations', 'v1.0', $false)
        'Compliance'                          = @('deviceManagement/deviceCompliancePolicies', 'v1.0', $false)
        'Endpoint security intents'           = @('deviceManagement/intents', 'beta', $false)
        'Administrative templates'            = @('deviceManagement/groupPolicyConfigurations', 'beta', $true)
        'Applications'                        = @('deviceAppManagement/mobileApps', 'v1.0', $false)
        'Policy sets'                         = @('deviceAppManagement/policySets', 'beta', $false)
        'Feature updates'                     = @('deviceManagement/windowsFeatureUpdateProfiles', 'beta', $true)
        'Quality updates'                     = @('deviceManagement/windowsQualityUpdateProfiles', 'beta', $true)
        'Driver updates'                      = @('deviceManagement/windowsDriverUpdateProfiles', 'beta', $true)
        'Autopilot profiles'                  = @('deviceManagement/windowsAutopilotDeploymentProfiles', 'beta', $true)
        'Enrollment configurations'           = @('deviceManagement/deviceEnrollmentConfigurations', 'beta', $false)
    }
    if ($IncludeScripts) {
        $workloads['PowerShell scripts'] = @('deviceManagement/deviceManagementScripts', 'beta', $true)
        $workloads['Remediations'] = @('deviceManagement/deviceHealthScripts', 'beta', $true)
    }
    else {
        Add-Coverage Scripts Skipped 'Use -IncludeScripts to request delegated DeviceManagementScripts.Read.All.'
    }
    foreach ($area in $workloads.Keys) {
        $path, $version, $windowsOnly = $workloads[$area]
        Write-Host "Collecting $area"
        try {
            $objects = @(Get-GraphCollection -Path $path -Version $version)
        }
        catch {
            Add-Coverage $area Failed 'Graph request failed; inspect permissions and retry.'
            continue
        }
        $failed = 0
        foreach ($o in $objects) {
            $name = if ($o.displayName) {
                $o.displayName
            }
            else {
                $o.name
            }
            if ($area -eq 'Enrollment configurations') {
                $e = Get-EnrollmentEvidence $o
                if ($e) {
                    $enrollment.Add($e)
                }
            }
            if ($area -eq 'Compliance' -and $o['@odata.type'] -eq '#microsoft.graph.windows10CompliancePolicy') {
                # The four Boolean properties are documented in beta; try the concrete policy detail.
                $detail = $o
                try {
                    $cid = [uri]::EscapeDataString([string]$o.id)
                    $response = Invoke-ReadGraph "https://graph.microsoft.com/beta/deviceManagement/deviceCompliancePolicies/$cid"
                    foreach ($key in $response.Keys) {
                        if ($null -ne $response[$key]) {
                            $detail[$key] = $response[$key]
                        }
                    }
                }
                catch {
                    Add-Coverage 'Compliance policy detail' Partial 'Graph detail request failed; list evidence retained.'
                }
                $ce = Get-ComplianceEvidence $detail
                $compliance.Add($ce)
                if ($ce.Missing.Count) {
                    Add-Coverage 'Compliance properties' Partial 'One or more documented Boolean properties were not returned.'
                }
            }
            if ($area -eq 'Legacy configuration / update rings' -and $o['@odata.type'] -eq '#microsoft.graph.windowsUpdateForBusinessConfiguration') {
                $detail = $o
                try {
                    $uid = [uri]::EscapeDataString([string]$o.id)
                    $response = Invoke-ReadGraph "https://graph.microsoft.com/v1.0/deviceManagement/deviceConfigurations/$uid"
                    foreach ($key in $response.Keys) {
                        if ($null -ne $response[$key]) {
                            $detail[$key] = $response[$key]
                        }
                    }
                }
                catch {
                    Add-Coverage 'Update ring detail' Partial 'Graph detail request failed; list evidence retained.'
                }
                $updateRings.Add((Get-UpdateRingEvidence $detail))
            }
            $platform = Get-PlatformEvidence -Object $o -WindowsOnly $windowsOnly
            # These are assignment records, not an assertion that the workload supports Windows Server.
            if ($area -eq 'Enrollment configurations' -and ($o.windowsRestriction -or $o.platformType -eq 'windows')) {
                $platform = 'Windows'
            }
            try {
                $id = [uri]::EscapeDataString([string]$o.id)
                if (-not $id) {
                    throw 'Missing object ID'
                }
                $assignments = @(Get-GraphCollection -Path "$path/$id/assignments" -Version $version)
            }
            catch {
                $failed++
                Add-Coverage "$area / $name" Failed 'Graph request failed; inspect permissions and retry.'
                continue
            }
            if (-not $assignments.Count) {
                $assignments = @(@{
                        target = @{}
                        id     = ''
                        intent = ''
                    })
            }
            foreach ($a in $assignments) {
                $t = $a.target
                if (-not $t) {
                    $t = @{}
                }
                $type = ([string]$t['@odata.type']) -replace '^#microsoft\.graph\.', ''
                $gid = [string]$t.groupId
                $g = Get-GroupEvidence $gid
                $fid = [string]$t.deviceAndAppManagementAssignmentFilterId
                $mode = [string]$t.deviceAndAppManagementAssignmentFilterType
                if ($mode -eq 'none' -and $fid -eq [guid]::Empty.ToString()) {
                    $fid = ''
                }
                $f = if ($fid) {
                    $filters[$fid]
                }
                else {
                    $null
                }
                $finding = Get-AssignmentFinding -Platform $platform -TargetType $type -Mode $mode -FilterId $fid -Filter $f -Group $g -HasAssignment ([bool]$a.id)
                if (($fid -or ($mode -and $mode -ne 'none')) -and $area -in @('PowerShell scripts', 'Policy sets', 'Feature updates')) {
                    $finding.Severity = 'Review'
                    $finding.Finding = 'Filter support requires manual review'
                    $finding.Recommendation = 'Review workload filter support and group targeting in Intune.'
                }
                if ($area -in @('Feature updates', 'Quality updates', 'Driver updates', 'Autopilot profiles') -and $a.id) {
                    $finding.Severity = 'Review'
                    $finding.Finding = 'Windows Server workload applicability review'
                    $finding.Recommendation = 'Check preview support; this inventory does not imply Windows Server applicability.'
                }
                if ($area -eq 'Enrollment configurations') {
                    $finding.Severity = 'Review'
                    $finding.CheckId = 'SRV-002'
                    $finding.Finding = 'Enrollment assignment evidence'
                    $finding.Recommendation = 'Review restriction type, priority, filter and user assignment in the portal.'
                }
                $rows.Add([pscustomobject]@{
                        Workload                      = $area
                        Name                          = $name
                        ObjectId                      = $o.id
                        ObjectType                    = $o['@odata.type']
                        TemplateFamily                = $o.templateReference.templateFamily
                        TemplateId                    = $o.templateReference.templateId
                        TemplateDisplayName           = $o.templateReference.templateDisplayName
                        Technologies                  = ($o.technologies -join ',')
                        Platform                      = $platform
                        AssignmentId                  = $a.id
                        Intent                        = $a.intent
                        TargetType                    = $type
                        GroupId                       = $gid
                        GroupName                     = $g.displayName
                        GroupTypes                    = ($g.groupTypes -join ',')
                        MembershipRule                = $g.membershipRule
                        MembershipRuleProcessingState = $g.membershipRuleProcessingState
                        FilterId                      = $fid
                        FilterMode                    = $mode
                        FilterName                    = $f.displayName
                        FilterRule                    = $f.rule
                        FilterResult                  = $finding.FilterResult
                        ScopeTags                     = ($o.roleScopeTagIds -join ',')
                        CheckId                       = $finding.CheckId
                        Severity                      = $finding.Severity
                        Finding                       = $finding.Finding
                        Recommendation                = $finding.Recommendation
                        Applicability                 = 'Not evaluated'
                    })
            }
        }
        Add-Coverage $area $(if ($failed) {
                'Partial'
            }
            else {
                'OK'
            }) "$($objects.Count) objects; $failed assignment failures"
    }
    Add-Coverage 'Server devices enrollment control' 'Manual' 'Public schema exposes blockedSkus but mapping to the portal Server devices control has not been validated. Verify directly.'
    Add-Coverage 'Automatic MDM enrollment scope' 'Manual' 'Verify MDM user scope and work-account enrollment control in the portal.'
    Add-Coverage 'Conditional Access' 'Manual' 'Review applicable policies and preview sync limitations separately. No additional Graph permissions requested.'
    Add-Coverage 'Effective targeting and RBAC' 'Manual' 'Effective group membership, precedence, Entra roles, Azure RBAC and workload applicability are not calculated. Role actions are inventory only.'
    $roleDefinitions = @()
    try {
        $roleDefinitions = @(Get-GraphCollection 'deviceManagement/roleDefinitions' -Version 'v1.0')
        Add-Coverage 'Role definitions' OK "$($roleDefinitions.Count) definitions"
    }
    catch {
        Add-Coverage 'Role definitions' Failed 'Graph request failed; inspect permissions and retry.'
    }
    $roleFailures = 0
    foreach ($d in $roleDefinitions) {
        try {
            $roleId = [uri]::EscapeDataString([string]$d.id)
            if (-not $roleId) {
                throw 'Missing role definition ID'
            }
            $roleAssignments = @(Get-GraphCollection -Path "deviceManagement/roleDefinitions/$roleId/roleAssignments")
            foreach ($r in $roleAssignments) {
                $detailStatus = 'Collected'
                try {
                    $rid = [uri]::EscapeDataString([string]$r.id)
                    $detail = Invoke-ReadGraph "https://graph.microsoft.com/beta/deviceManagement/roleAssignments/$rid"
                    foreach ($key in $detail.Keys) {
                        $r[$key] = $detail[$key]
                    }
                }
                catch {
                    $detailStatus = 'Partial'
                    Add-Coverage 'RBAC assignment detail' Partial 'Graph request failed; inspect permissions and retry.'
                }
                if (-not $r.ContainsKey('roleScopeTagIds') -or $null -eq $r.roleScopeTagIds) {
                    try {
                        $relatedTags = @(Get-GraphCollection -Path "deviceManagement/roleAssignments/$rid/roleScopeTags")
                        $r['roleScopeTagIds'] = @($relatedTags | ForEach-Object {
                                $_.id
                            })
                    }
                    catch {
                        $detailStatus = 'Partial'
                        Add-Coverage 'RBAC assignment detail' Partial 'Scope tag relationship could not be collected.'
                    }
                }
                $missingFields = @('members', 'scopeMembers', 'resourceScopes', 'roleScopeTagIds' | Where-Object {
                        -not $r.ContainsKey($_) -or $null -eq $r[$_]
                    })
                if ($missingFields.Count) {
                    $detailStatus = 'Partial'
                }
                $adminNames = @(foreach ($gid in @($r.members | Where-Object {
                                $_
                            })) {
                        (Get-GroupEvidence $gid).displayName
                    })
                $scopeNames = @(foreach ($gid in @((@($r.scopeMembers) + @($r.resourceScopes)) | Where-Object {
                                $_
                            } | Sort-Object -Unique)) {
                        (Get-GroupEvidence $gid).displayName
                    })
                $scopeFinding = Get-RoleScopeFinding $r.scopeType
                $rbac.Add([pscustomobject]@{
                        CheckId          = 'SRV-015'
                        Name             = $r.displayName
                        ObjectId         = $r.id
                        RoleDefinition   = $d.displayName
                        RoleDefinitionId = $d.id
                        ScopeType        = $r.scopeType
                        ResourceScopes   = ($r.resourceScopes -join ',')
                        Members          = ($r.members -join ',')
                        ScopeMembers     = ($r.scopeMembers -join ',')
                        ScopeTags        = ($r.roleScopeTagIds -join ',')
                        AdminGroups      = ($adminNames -join ', ')
                        ScopeGroups      = ($scopeNames -join ', ')
                        DetailStatus     = $detailStatus
                        MissingFields    = ($missingFields -join ',')
                        Finding          = $scopeFinding
                        Recommendation   = 'Verify members, role definition, resource scopes, scope tags and sensitive device actions in the portal.'
                    })
            }
        }
        catch {
            $roleFailures++
            Add-Coverage "Role assignments / $($d.displayName)" Failed 'Graph request failed; inspect permissions and retry.'
        }
    }
    if (@($coverage | Where-Object {
                $_.Area -eq 'Role definitions' -and $_.Status -eq 'Failed'
            }).Count) {
        Add-Coverage 'Role assignments' Skipped 'Role definition collection failed.'
    }
    else {
        Add-Coverage 'Role assignments' $(if ($roleFailures) {
                'Partial'
            }
            else {
                'OK'
            }) "$($rbac.Count) assignments; $roleFailures role collection failures; evidence only"
    }
    $tags = @()
    try {
        $tags = @(Get-GraphCollection 'deviceManagement/roleScopeTags')
        Add-Coverage 'Scope tags' OK "$($tags.Count) scope tags"
    }
    catch {
        Add-Coverage 'Scope tags' Failed 'Graph request failed; inspect permissions and retry.'
    }
    $evidence = [ordered]@{
        SchemaVersion   = '0.4'
        GeneratedUtc    = [datetime]::UtcNow.ToString('o')
        Assignments     = $rows.ToArray()
        Coverage        = $coverage.ToArray()
        Enrollment      = $enrollment.ToArray()
        RoleAssignments = $rbac.ToArray()
        RoleDefinitions = $roleDefinitions
        ScopeTags       = $tags
        Filters         = @($filters.Values | ForEach-Object {
                [ordered]@{
                    id          = $_.id
                    displayName = $_.displayName
                    platform    = $_.platform
                    rule        = $_.rule
                }
            })
        Compliance      = $compliance.ToArray()
        UpdateRings     = $updateRings.ToArray()
    }
    Complete-ReadinessRun -Evidence $evidence -OutputPath $OutputPath -Anonymize:$Anonymize -KnownTenantIds @($TenantId.ToString()) -PreflightPath $PreflightPath
}
finally {
    if ($connected) {
        try {
            Disconnect-MgGraph -ErrorAction Stop | Out-Null
        }
        catch {
            Write-Warning 'Could not disconnect Microsoft Graph session.'
        }
    }
}
