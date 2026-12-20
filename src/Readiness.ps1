# Readiness findings distinguish proven blockers, potential exposure and missing evidence.
function Get-UpdateRingEvidence {
    param($Object)
    $settings = [ordered]@{}
    foreach ($key in @('automaticUpdateMode',
        'qualityUpdatesDeferralPeriodInDays',
        'deadlineForQualityUpdatesInDays',
        'deadlineGracePeriodInDays',
        'postponeRebootUntilAfterDeadline',
        'userPauseAccess',
        'skipChecksBeforeRestart',
        'installationSchedule')) {
        $settings[$key] = if ($null -eq $Object[$key]) {
            'Unknown'
        }
        else {
            $Object[$key]
        }
    }
    [ordered]@{
        ObjectId = $Object.id
        Name     = $Object.displayName
        Settings = $settings
    }
}
function Get-ReadinessChecks {
    param([System.Collections.IDictionary]$Evidence)
    $checks = [System.Collections.Generic.List[object]]::new()
    $doc = 'https://learn.microsoft.com/en-us/intune/solutions/end-to-end-guides/windows-server-endpoints-get-started'
    function Add-ReadinessCheck {
        param(
            [string]$Id,
            [string]$Category,
            [string]$Status,
            [string]$Title,
            $Object,
            $Detail,
            [string]$Impact,
            [string]$Action,
            [string]$Portal,
            [string]$Url = $doc
        )
        $checks.Add([ordered]@{
                CheckId   = $Id
                Category  = $Category
                Status    = $Status
                Title     = $Title
                Object    = $Object
                Evidence  = $Detail
                Impact    = $Impact
                Action    = $Action
                Portal    = $Portal
                Reference = $Url
            })
    }
    Add-ReadinessCheck `
        -Id PRE-001 `
        -Category 'Enrollment' `
        -Status 'Manual' `
        -Title 'Nonproduction preview only' `
        -Object '' `
        -Detail 'Production use is unsupported; confirm intended use.' `
        -Impact 'Production enrollment is outside Microsoft support.' `
        -Action 'Use an isolated test environment and nonproduction persistent server.' `
        -Portal 'Deployment plan'
    Add-ReadinessCheck `
        -Id PRE-002 `
        -Category 'Enrollment' `
        -Status 'Manual' `
        -Title 'Server devices enrollment restriction' `
        -Object '' `
        -Detail 'The portal Server devices setting cannot be inferred reliably from blockedSkus.' `
        -Impact 'Enrollment is blocked by default.' `
        -Action 'Allow server enrollment only for intended pilot identities after reviewing assignments and priority.' `
        -Portal 'Devices > Enrollment > Device platform restrictions'
    Add-ReadinessCheck `
        -Id PRE-003 `
        -Category 'Enrollment' `
        -Status 'Manual' `
        -Title 'Effective enrollment restriction and ownership' `
        -Object '' `
        -Detail 'Effective pilot identity, profile priority and ownership classification are not calculated.' `
        -Impact 'Enrollment can fail or unintended personal devices can enroll.' `
        -Action 'For work-account enrollment verify Server devices and Personally owned; evaluate corporate identifiers and restriction priority.' `
        -Portal 'Devices > Enrollment > Device platform restrictions'
    foreach ($e in @($Evidence.Enrollment)) {
        if ([string]$e.PlatformBlocked -eq 'True') {
            Add-ReadinessCheck `
                -Id PRE-004 `
                -Category 'Enrollment' `
                -Status 'Warning' `
                -Title 'Windows platform blocked in restriction' `
                -Object $e.Name `
                -Detail 'PlatformBlocked=True; effective priority not evaluated.' `
                -Impact 'Pilot enrollment may be denied.' `
                -Action 'Verify which restriction applies to the pilot user; do not change the default indiscriminately.' `
                -Portal 'Devices > Enrollment > Device platform restrictions'
        }
        if ([string]$e.PersonalDeviceEnrollmentBlocked -eq 'True') {
            Add-ReadinessCheck `
                -Id PRE-005 `
                -Category 'Enrollment' `
                -Status 'Warning' `
                -Title 'Personal device enrollment blocked' `
                -Object $e.Name `
                -Detail 'PersonalDeviceEnrollmentBlocked=True.' `
                -Impact 'Work-account enrollment may fail depending on ownership classification.' `
                -Action 'Check enrollment method and corporate identifiers for pilot servers.' `
                -Portal 'Devices > Enrollment > Device platform restrictions'
        }
    }
    Add-ReadinessCheck `
        -Id PRE-006 `
        -Category 'Enrollment' `
        -Status 'Manual' `
        -Title 'MDM scope and work-account enrollment' `
        -Object '' `
        -Detail 'Effective MDM user scope is not collected.' `
        -Impact 'Automatic enrollment may fail.' `
        -Action 'Include pilot users in MDM user scope; check Disable MDM enrollment when adding work or school account is No.' `
        -Portal 'Devices > Enrollment > Windows > Automatic Enrollment'
    Add-ReadinessCheck `
        -Id PRE-007 `
        -Category 'Enrollment' `
        -Status 'Manual' `
        -Title 'Pilot licenses, account and enrollment limit' `
        -Object '' `
        -Detail 'Pilot identity and effective licenses are not evaluated.' `
        -Impact 'Enrollment may fail.' `
        -Action 'Verify Intune and Entra licensing, supported account type and applicable enrollment limits.' `
        -Portal 'Users > All users; Devices > Enrollment'
    Add-ReadinessCheck `
        -Id PRE-008 `
        -Category 'Enrollment' `
        -Status 'Manual' `
        -Title 'Dedicated pilot groups and enrollment method' `
        -Object '' `
        -Detail 'No pilot group or intended join method was declared.' `
        -Impact 'Targeting and effective enrollment prerequisites remain uncertain.' `
        -Action 'Prepare pilot users and devices; validate Entra join or hybrid join and the documented enrollment path.' `
        -Portal 'Microsoft Entra admin center > Groups'
    $rows = @($Evidence.Assignments | Where-Object {
            $_.AssignmentId -and $_.TargetType -ne 'exclusionGroupAssignmentTarget' -and $_.Severity -ne 'Info' -and $_.Workload -ne 'Enrollment configurations'
        })
    foreach ($r in @($rows | Where-Object Severity -eq 'High')) {
        Add-ReadinessCheck `
            -Id PRE-010 `
            -Category 'Policy targeting' `
            -Status 'High risk' `
            -Title 'Broad assignment may reach servers' `
            -Object $r.Name `
            -Detail ("$($r.TargetType); $($r.FilterResult)") `
            -Impact 'A newly enrolled server may receive unintended client settings or apps; applicability and exclusions are unverified.' `
            -Action 'Review settings and restrict client assignments using supported group targeting or server SKU filters.' `
            -Portal 'Intune > relevant policy or app > Assignments'
    }
    # Group explicitly by dictionary value: Group-Object -Property GroupId can collapse hashtable rows.
    $groups = [ordered]@{}
    foreach ($row in $rows) {
        $groupId = [string]$row.GroupId
        if ([string]::IsNullOrWhiteSpace($groupId)) {
            continue
        }
        if (-not $groups.Contains($groupId)) {
            $groups[$groupId] = [System.Collections.Generic.List[object]]::new()
        }
        $groups[$groupId].Add($row)
    }
    foreach ($groupRows in $groups.Values) {
        $r = $groupRows[0]
        $match = @($groupRows | Where-Object {
                $_.Finding -eq 'Potential server membership'
            }).Count -gt 0
        $detail = if ($match) {
            'Reference preview build matches an OS version prefix; remaining conditions unverified.'
        }
        else {
            'Effective group membership and exclusions are not evaluated.'
        }
        $names = @($groupRows | ForEach-Object {
                $_.Name
            } | Sort-Object -Unique) -join '; '
        Add-ReadinessCheck `
            -Id PRE-011 `
            -Category 'Policy targeting' `
            -Status 'Warning' `
            -Title 'Review group targeting' `
            -Object $r.GroupName `
            -Detail ("$detail Related objects: $names") `
            -Impact 'Unintended policies may apply to pilot servers or their users.' `
            -Action 'Review the complete rule, member type, exclusions and workload support. Separate client and server targeting.' `
            -Portal 'Microsoft Entra admin center > Groups; Intune > Assignments'
    }
    foreach ($r in @($rows | Where-Object {
                $_.Finding -match 'filter|metadata missing|applicability review|Unresolved group|Unknown assignment'
            })) {
        Add-ReadinessCheck `
            -Id PRE-012 `
            -Category 'Policy targeting' `
            -Status 'Manual' `
            -Title 'Assignment cannot be resolved conclusively' `
            -Object $r.Name `
            -Detail $r.Finding `
            -Impact 'Potential exposure remains undetermined.' `
            -Action 'Inspect filter mode, rule, platform, policy type and complete assignment set.' `
            -Portal 'Intune > Assignments; Tenant administration > Assignment filters'
    }
    Add-ReadinessCheck `
        -Id PRE-013 `
        -Category 'Configuration & security' `
        -Status 'Manual' `
        -Title 'Setting-level Windows Server compatibility' `
        -Object '' `
        -Detail 'CSP, template, security baseline and individual setting applicability are not evaluated.' `
        -Impact 'Client-specific settings, local administrator membership, LAPS, RDP or firewall policies may alter server behavior.' `
        -Action 'Review assigned settings against Windows Server support and test actual behavior; do not rely on successful policy status alone.' `
        -Portal 'Devices > Configuration; Endpoint security'
    foreach ($r in @($rows | Where-Object {
                $_.Workload -eq 'Applications' -and $_.Intent -in @('required', 'uninstall')
            })) {
        Add-ReadinessCheck `
            -Id PRE-014 `
            -Category 'Apps & scripts' `
            -Status 'Warning' `
            -Title 'Required or uninstall application targeting' `
            -Object $r.Name `
            -Detail ("Intent=$($r.Intent); $($r.Finding)") `
            -Impact 'Software could be installed or removed if targeting and requirements permit.' `
            -Action 'Verify server OS requirements, install/uninstall behavior and pilot group targeting.' `
            -Portal 'Apps > All apps > Assignments'
    }
    Add-ReadinessCheck `
        -Id PRE-015 `
        -Category 'Apps & scripts' `
        -Status 'Manual' `
        -Title 'Script, remediation and policy set applicability' `
        -Object '' `
        -Detail 'Script content, app requirements and policy set expansion are not evaluated.' `
        -Impact 'Client automation can change server configuration if applicable.' `
        -Action 'Review scripts and remediations for server support and safe guards; review policy set contents and assignments.' `
        -Portal 'Devices > Scripts and remediations; Apps > Policy sets'
    foreach ($c in @($Evidence.Compliance)) {
        if ($c.Enabled.Count) {
            Add-ReadinessCheck `
                -Id PRE-020 `
                -Category 'Compliance & access' `
                -Status 'Warning' `
                -Title 'Unsupported preview compliance checks enabled' `
                -Object $c.Name `
                -Detail ($c.Enabled -join ', ') `
                -Impact 'If assigned to a server, unsupported checks may interfere with compliance evaluation.' `
                -Action 'Create a server-specific compliance policy with these checks Not configured; verify assignments and Conditional Access.' `
                -Portal 'Devices > Compliance > Policies'
        }
        if ($c.Missing.Count) {
            Add-ReadinessCheck `
                -Id PRE-021 `
                -Category 'Compliance & access' `
                -Status 'Manual' `
                -Title 'Compliance properties missing' `
                -Object $c.Name `
                -Detail ($c.Missing -join ', ') `
                -Impact 'Cannot determine whether unsupported checks are enabled.' `
                -Action 'Verify the four settings directly in the policy.' `
                -Portal 'Devices > Compliance > Policies'
        }
        if (-not $c.Enabled.Count -and -not $c.Missing.Count -and $c.Settings -and @($c.Settings.Values | Where-Object {
                    $_ -ne 'False'
                }).Count -eq 0 -and $c.Settings.Count -eq 4) {
            Add-ReadinessCheck `
                -Id PRE-022 `
                -Category 'Compliance & access' `
                -Status 'Passed' `
                -Title 'Four excluded compliance checks not enabled' `
                -Object $c.Name `
                -Detail 'All four documented Boolean properties are False.' `
                -Impact 'This narrow check does not establish overall compliance suitability.' `
                -Action 'Continue reviewing other settings and targeting.' `
                -Portal 'Devices > Compliance > Policies'
        }
    }
    if (-not @($Evidence.Compliance | Where-Object {
                $_
            }).Count) {
        Add-ReadinessCheck `
            -Id PRE-021 `
            -Category 'Compliance & access' `
            -Status 'Manual' `
            -Title 'Compliance evidence unavailable' `
            -Object '' `
            -Detail 'No detailed Windows compliance data in this snapshot.' `
            -Impact 'Compatibility is unknown.' `
            -Action 'Collect policy details or inspect the four unsupported settings.' `
            -Portal 'Devices > Compliance'
    }
    Add-ReadinessCheck `
        -Id PRE-023 `
        -Category 'Compliance & access' `
        -Status 'Manual' `
        -Title 'Conditional Access and MFA' `
        -Object '' `
        -Detail 'Conditional Access and pilot sign-in conditions not collected.' `
        -Impact 'Access or ongoing MDM synchronization may be affected.' `
        -Action 'Review compliance and MFA requirements for pilot identities; follow documented preview limitations without weakening production controls.' `
        -Portal 'Microsoft Entra admin center > Conditional Access'
    foreach ($u in @($Evidence.UpdateRings | Where-Object {
                $_
            })) {
        $detail = @(foreach ($k in $u.Settings.Keys) {
                if ($k -ne 'installationSchedule') {
                    "$k=$($u.Settings[$k])"
                }
            }) -join '; '
        $target = @($Evidence.Assignments | Where-Object {
                $_.ObjectId -eq $u.ObjectId -and $_.AssignmentId -and $_.TargetType -ne 'exclusionGroupAssignmentTarget' -and $_.Severity -ne 'Info'
            })
        $explicitReboot = $u.Settings.automaticUpdateMode -in @('autoInstallAndRebootAtMaintenanceTime', 'autoInstallAndRebootAtScheduledTime', 'autoInstallAndRebootWithoutEndUserControl')
        $status = if ($target.Count) {
            'Warning'
        }
        else {
            'Manual'
        }
        $reason = if ($explicitReboot) {
            'Automatic update mode explicitly includes reboot.'
        }
        else {
            'Review restart mode, deadlines and effective policy; other modes are not a guarantee of no restart.'
        }
        Add-ReadinessCheck `
            -Id PRE-030 `
            -Category 'Windows Update' `
            -Status $status `
            -Title 'Review update ring and restart behavior' `
            -Object $u.Name `
            -Detail ("$reason $detail") `
            -Impact 'Update deadlines and restart behavior may interrupt server workloads if targeted.' `
            -Action 'Use dedicated server rings; validate restart settings, deadlines and maintenance windows.' `
            -Portal 'Devices > Windows > Update rings'
    }
    if (-not @($Evidence.UpdateRings | Where-Object {
                $_
            }).Count) {
        Add-ReadinessCheck `
            -Id PRE-030 `
            -Category 'Windows Update' `
            -Status 'Manual' `
            -Title 'Update ring details unavailable' `
            -Object '' `
            -Detail 'No update ring settings in the snapshot.' `
            -Impact 'Restart behavior cannot be assessed.' `
            -Action 'Run live collection or verify assigned update rings in the portal.' `
            -Portal 'Devices > Windows > Update rings'
    }
    Add-ReadinessCheck `
        -Id PRE-031 `
        -Category 'Windows Update' `
        -Status 'Manual' `
        -Title 'Maintenance windows and competing management' `
        -Object '' `
        -Detail 'Effective maintenance schedule, Azure Update Manager and other update controls are not evaluated.' `
        -Impact 'Competing policies or restarts may interrupt workloads.' `
        -Action 'Confirm supported preview update settings and a single authority for each setting.' `
        -Portal 'Devices > Windows updates; Azure Update Manager'
    foreach ($r in @($Evidence.RoleAssignments)) {
        if ($r.Finding -eq 'Incomplete administrative scope evidence') {
            Add-ReadinessCheck `
                -Id PRE-040 `
                -Category 'Administrative access' `
                -Status 'Manual' `
                -Title 'Incomplete RBAC scope evidence' `
                -Object $r.Name `
                -Detail $r.DetailStatus `
                -Impact 'Cannot establish administrative boundaries.' `
                -Action 'Verify role assignment, members, resource scope and scope tags.' `
                -Portal 'Tenant administration > Roles'
        }
        elseif ($r.Finding -eq 'Broad administrative scope - review' -or $r.SensitiveActions) {
            $status = if ($r.Finding -eq 'Broad administrative scope - review' -and $r.SensitiveActions) {
                'High risk'
            }
            else {
                'Warning'
            }
            $sensitive = @(([string]$r.SensitiveActions -split ';') | ForEach-Object {
                    $_.Trim()
                } | Where-Object {
                    $_
                })
            if ($sensitive.Count -eq 1 -and $sensitive[0] -eq 'Microsoft.Intune_MobileApps_Update') {
                # An app update permission is not evidence that a MAA access policy applies (or does not apply).
                Add-ReadinessCheck `
                    -Id PRE-041 `
                    -Category 'Administrative access' `
                    -Status $status `
                    -Title 'App update permission - approval coverage unverified' `
                    -Object $r.Name `
                    -Detail ("Scope: $($r.ScopeType); role: $($r.RoleDefinition); action: $($sensitive[0]); effective MAA access policy and app exclusions not collected.") `
                    -Impact 'App changes may affect pilot servers where applicable. Direct execution versus approval-gated changes is undetermined.' `
                    -Action 'Verify applicable Multi Admin Approval access policies and app exclusions, then review role scope and app targeting. Do not infer approval coverage from the role name.' `
                    -Portal 'Tenant administration > Multi Admin Approval > Access policies; Tenant administration > Roles' `
                    -Url 'https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/multi-admin-approval'
            }
            else {
                Add-ReadinessCheck `
                    -Id PRE-041 `
                    -Category 'Administrative access' `
                    -Status $status `
                    -Title 'Administrative scope or sensitive role actions' `
                    -Object $r.Name `
                    -Detail ("Scope: $($r.ScopeType); role: $($r.RoleDefinition); sensitive actions: $($r.SensitiveActions)") `
                    -Impact 'Intune permissions may extend to pilot servers; effective rights and approval requirements are not computed.' `
                    -Action 'Review role actions, group membership, scope groups, tags and applicable approval policies; restrict server administration to intended identities.' `
                    -Portal 'Tenant administration > Roles'
            }
        }
    }
    Add-ReadinessCheck `
        -Id PRE-042 `
        -Category 'Administrative access' `
        -Status 'Manual' `
        -Title 'Entra roles, Azure RBAC and privileged isolation' `
        -Object '' `
        -Detail 'Effective Entra and Azure roles, Tier 0 boundaries and privileged access paths are not evaluated.' `
        -Impact 'Intune enrollment introduces an additional administrative path to Azure VMs and other servers.' `
        -Action 'Validate privileged access design, including recovery secrets and remote actions, before enrollment. Exclude critical identity infrastructure from the pilot.' `
        -Portal 'Microsoft Entra / Azure / Intune RBAC'
    Add-ReadinessCheck `
        -Id PRE-050 `
        -Category 'Existing management' `
        -Status 'Manual' `
        -Title 'Existing management authority' `
        -Object '' `
        -Detail 'Configuration Manager co-management and transition from Defender security settings management are not supported in this preview; Arc is optional.' `
        -Impact 'Conflicting management authority or unsupported migration may cause issues.' `
        -Action 'Confirm current management state and use complementary workloads without competing settings.' `
        -Portal 'Configuration Manager / Defender / Azure Arc'
    foreach ($c in @($Evidence.Coverage | Where-Object Status -in @('Failed', 'Partial', 'Skipped'))) {
        Add-ReadinessCheck `
            -Id PRE-060 `
            -Category 'Collection coverage' `
            -Status 'Manual' `
            -Title 'Collection incomplete or omitted' `
            -Object $c.Area `
            -Detail $c.Status `
            -Impact 'Missing evidence can conceal relevant configuration.' `
            -Action 'Resolve collection issue or inspect the omitted workload manually.' `
            -Portal 'Collection coverage'
    }
    if ($Evidence.Preflight) {
        foreach ($p in @($Evidence.Preflight.Checks)) {
            Add-ReadinessCheck `
                -Id $p.CheckId `
                -Category 'Server preflight' `
                -Status $p.Status `
                -Title $p.Title `
                -Object '' `
                -Detail $p.Evidence `
                -Impact 'Local observations do not establish full enrollment readiness.' `
                -Action $p.Action `
                -Portal 'Pilot server'
        }
    }
    else {
        Add-ReadinessCheck `
            -Id PRE-070 `
            -Category 'Server preflight' `
            -Status 'Manual' `
            -Title 'Candidate server not assessed' `
            -Object '' `
            -Detail 'No local preflight supplied.' `
            -Impact 'Build, edition, installation type and existing management are unknown.' `
            -Action 'Run Get-WindowsServerPreflight.ps1 on the intended nonproduction server.' `
            -Portal 'Pilot server'
    }
    return $checks.ToArray()
}
function ConvertTo-ValidatedPreflight {
    param($Preflight)

    if ($Preflight -isnot [System.Collections.IDictionary] -or $Preflight.SchemaVersion -ne 'preflight-1') {
        throw 'Unsupported preflight schema.'
    }
    if ($Preflight.Checks -isnot [array] -or $Preflight.Checks.Count -eq 0) {
        throw 'Preflight must contain a nonempty checks array.'
    }
    $titles = [ordered]@{
        'LOCAL-001' = 'Windows Server build'
        'LOCAL-002' = 'Installation type'
        'LOCAL-003' = 'Domain controller role'
        'LOCAL-004' = 'Nonproduction use'
        'LOCAL-005' = 'Local administrative access'
        'LOCAL-006' = 'Join state'
        'LOCAL-007' = 'Configuration Manager client'
        'LOCAL-008' = 'Azure Connected Machine Agent'
        'LOCAL-009' = 'Defender for Endpoint service'
        'LOCAL-010' = 'BitLocker feature'
        'LOCAL-011' = 'Pending reboot'
        'LOCAL-012' = 'MDM and network readiness'
    }
    $guidPattern = '(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[0-9a-f]{32}'
    $seen = @{}
    foreach ($check in $Preflight.Checks) {
        if ($check -isnot [System.Collections.IDictionary] -or $check.CheckId -isnot [string] -or
            $check.CheckId -notin $titles.Keys -or $check.Status -isnot [string] -or
            $check.Status -notin @('Blocker', 'High risk', 'Warning', 'Manual', 'Passed', 'Not applicable')) {
            throw 'Invalid preflight check.'
        }
        if ($seen.ContainsKey($check.CheckId)) { throw 'Duplicate preflight check.' }
        foreach ($field in @('Title', 'Evidence', 'Action')) {
            if ($check[$field] -isnot [string] -or [string]::IsNullOrWhiteSpace($check[$field]) -or $check[$field].Length -gt 4096) {
                throw 'Invalid preflight check text.'
            }
        }
        $seen[$check.CheckId] = [ordered]@{
            CheckId = $check.CheckId.ToUpperInvariant()
            Status = @('Blocker', 'High risk', 'Warning', 'Manual', 'Passed', 'Not applicable') | Where-Object { $_ -eq $check.Status }
            Title = $check.Title -replace $guidPattern, '[redacted]'
            Evidence = $check.Evidence -replace $guidPattern, '[redacted]'
            Action = $check.Action -replace $guidPattern, '[redacted]'
        }
    }
    # Older collectors could omit checks after a failed source. Preserve actual results
    # and explicitly surface missing observations as Manual, never as Passed.
    $checks = @(foreach ($id in $titles.Keys) {
        if ($seen.ContainsKey($id)) {
            $seen[$id]
        }
        else {
            [ordered]@{
                CheckId = $id
                Status = 'Manual'
                Title = $titles[$id]
                Evidence = 'Check missing from supplied preflight.'
                Action = 'Rerun the local preflight or validate the condition manually.'
            }
        }
    })
    $result = [ordered]@{ SchemaVersion = 'preflight-1'; Checks = $checks }
    if ($Preflight.ToolVersion -is [string] -and $Preflight.ToolVersion -match '^\d{1,3}\.\d{1,3}\.\d{1,3}(-preview)?$') {
        $result.ToolVersion = $Preflight.ToolVersion
    }
    return $result
}

function Import-PreflightEvidence {
    param([string]$Path)
    $preflight = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable -Depth 20
    ConvertTo-ValidatedPreflight $preflight
}

function ConvertTo-ShareableReadiness {
    param($Checks)
    # Status and IDs are retained, but all source text (including imported local evidence) is dropped.
    $titles = @{
        'PRE-001'   = 'Nonproduction preview only'
        'PRE-002'   = 'Server devices enrollment restriction'
        'PRE-003'   = 'Effective enrollment restriction and ownership'
        'PRE-004'   = 'Windows platform blocked in restriction'
        'PRE-005'   = 'Personal device enrollment blocked'
        'PRE-006'   = 'MDM scope and work-account enrollment'
        'PRE-007'   = 'Pilot licenses, account and enrollment limit'
        'PRE-008'   = 'Dedicated pilot groups and enrollment method'
        'PRE-010'   = 'Broad assignment may reach servers'
        'PRE-011'   = 'Review group targeting'
        'PRE-012'   = 'Assignment resolution'
        'PRE-013'   = 'Setting-level compatibility'
        'PRE-014'   = 'Required or uninstall application targeting'
        'PRE-015'   = 'Script, remediation and policy set applicability'
        'PRE-020'   = 'Unsupported preview compliance checks enabled'
        'PRE-021'   = 'Missing compliance evidence'
        'PRE-022'   = 'Four excluded compliance checks not enabled'
        'PRE-023'   = 'Conditional Access and MFA'
        'PRE-030'   = 'Update ring and restart behavior'
        'PRE-031'   = 'Maintenance windows and competing management'
        'PRE-040'   = 'Incomplete RBAC scope evidence'
        'PRE-041'   = 'Administrative scope or sensitive role actions'
        'PRE-042'   = 'Privileged isolation'
        'PRE-050'   = 'Existing management authority'
        'PRE-060'   = 'Collection incomplete or omitted'
        'PRE-070'   = 'Candidate server not assessed'
        'LOCAL-001' = 'Windows Server build'
        'LOCAL-002' = 'Installation type'
        'LOCAL-003' = 'Domain controller role'
        'LOCAL-004' = 'Nonproduction use'
        'LOCAL-005' = 'Local administrator access'
        'LOCAL-006' = 'Join state'
        'LOCAL-007' = 'Configuration Manager client'
        'LOCAL-008' = 'Azure Connected Machine Agent'
        'LOCAL-009' = 'Defender for Endpoint service'
        'LOCAL-010' = 'BitLocker feature'
        'LOCAL-011' = 'Pending reboot'
        'LOCAL-012' = 'MDM and network readiness'
    }
    $categories = @('Enrollment',
        'Policy targeting',
        'Configuration & security',
        'Apps & scripts',
        'Compliance & access',
        'Windows Update',
        'Administrative access',
        'Existing management',
        'Collection coverage',
        'Server preflight')
    $i = 0
    foreach ($c in $Checks) {
        if ($c.CheckId -notmatch '^(PRE|LOCAL)-[0-9]{3}$' -or -not $titles.ContainsKey([string]$c.CheckId)) {
            continue
        }
        $i++
        [ordered]@{
            CheckId   = $c.CheckId
            Category  = $(if ($c.Category -in $categories) {
                    $c.Category
                }
                else {
                    'Collection coverage'
                })
            Status    = $(if ($c.Status -in @('Blocker', 'High risk', 'Warning', 'Manual', 'Passed', 'Not applicable')) {
                    $c.Status
                }
                else {
                    'Manual'
                })
            Title     = $titles[[string]$c.CheckId]
            Object    = "Finding-$i"
            Evidence  = 'Original evidence omitted'
            Impact    = 'Review original assessment locally'
            Action    = 'Review original assessment locally'
            Portal    = 'See original assessment'
            Reference = 'https://learn.microsoft.com/en-us/intune/solutions/end-to-end-guides/windows-server-endpoints-get-started'
        }
    }
}
