# Readiness findings distinguish proven blockers, potential exposure and missing evidence.
function Get-UpdateRingEvidence {
    param($Object)
    $settings=[ordered]@{}
    foreach($key in @('automaticUpdateMode','qualityUpdatesDeferralPeriodInDays','deadlineForQualityUpdatesInDays','deadlineGracePeriodInDays','postponeRebootUntilAfterDeadline','userPauseAccess','skipChecksBeforeRestart','installationSchedule')){
        $settings[$key]=if($null -eq $Object[$key]){'Unknown'}else{$Object[$key]}
    }
    [ordered]@{ObjectId=$Object.id;Name=$Object.displayName;Settings=$settings}
}
function Get-ReadinessChecks {
    param([System.Collections.IDictionary]$Evidence)
    $checks=[System.Collections.Generic.List[object]]::new()
    $doc='https://learn.microsoft.com/en-us/intune/solutions/end-to-end-guides/windows-server-endpoints-get-started'
    function AddCheck($Id,$Category,$Status,$Title,$Object,$Detail,$Impact,$Action,$Portal,$Url=$doc){
        $checks.Add([ordered]@{CheckId=$Id;Category=$Category;Status=$Status;Title=$Title;Object=$Object;Evidence=$Detail;Impact=$Impact;Action=$Action;Portal=$Portal;Reference=$Url})
    }
    AddCheck PRE-001 'Enrollment' 'Manual' 'Nonproduction preview only' '' 'Production use is unsupported; confirm intended use.' 'Production enrollment is outside Microsoft support.' 'Use an isolated test environment and nonproduction persistent server.' 'Deployment plan'
    AddCheck PRE-002 'Enrollment' 'Manual' 'Server devices enrollment restriction' '' 'The portal Server devices setting cannot be inferred reliably from blockedSkus.' 'Enrollment is blocked by default.' 'Allow server enrollment only for intended pilot identities after reviewing assignments and priority.' 'Devices > Enrollment > Device platform restrictions'
    AddCheck PRE-003 'Enrollment' 'Manual' 'Effective enrollment restriction and ownership' '' 'Effective pilot identity, profile priority and ownership classification are not calculated.' 'Enrollment can fail or unintended personal devices can enroll.' 'For work-account enrollment verify Server devices and Personally owned; evaluate corporate identifiers and restriction priority.' 'Devices > Enrollment > Device platform restrictions'
    foreach($e in @($Evidence.Enrollment)){
        if([string]$e.PlatformBlocked -eq 'True'){AddCheck PRE-004 'Enrollment' 'Warning' 'Windows platform blocked in restriction' $e.Name 'PlatformBlocked=True; effective priority not evaluated.' 'Pilot enrollment may be denied.' 'Verify which restriction applies to the pilot user; do not change the default indiscriminately.' 'Devices > Enrollment > Device platform restrictions'}
        if([string]$e.PersonalDeviceEnrollmentBlocked -eq 'True'){AddCheck PRE-005 'Enrollment' 'Warning' 'Personal device enrollment blocked' $e.Name 'PersonalDeviceEnrollmentBlocked=True.' 'Work-account enrollment may fail depending on ownership classification.' 'Check enrollment method and corporate identifiers for pilot servers.' 'Devices > Enrollment > Device platform restrictions'}
    }
    AddCheck PRE-006 'Enrollment' 'Manual' 'MDM scope and work-account enrollment' '' 'Effective MDM user scope is not collected.' 'Automatic enrollment may fail.' 'Include pilot users in MDM user scope; check Disable MDM enrollment when adding work or school account is No.' 'Devices > Enrollment > Windows > Automatic Enrollment'
    AddCheck PRE-007 'Enrollment' 'Manual' 'Pilot licenses, account and enrollment limit' '' 'Pilot identity and effective licenses are not evaluated.' 'Enrollment may fail.' 'Verify Intune and Entra licensing, supported account type and applicable enrollment limits.' 'Users > All users; Devices > Enrollment'
    AddCheck PRE-008 'Enrollment' 'Manual' 'Dedicated pilot groups and enrollment method' '' 'No pilot group or intended join method was declared.' 'Targeting and effective enrollment prerequisites remain uncertain.' 'Prepare pilot users and devices; validate Entra join or hybrid join and the documented enrollment path.' 'Microsoft Entra admin center > Groups'
    $rows=@($Evidence.Assignments | Where-Object { $_.AssignmentId -and $_.TargetType -ne 'exclusionGroupAssignmentTarget' -and $_.Severity -ne 'Info' -and $_.Workload -ne 'Enrollment configurations' })
    foreach($r in @($rows | Where-Object Severity -eq 'High')){
        AddCheck PRE-010 'Policy targeting' 'High risk' 'Broad assignment may reach servers' $r.Name ("$($r.TargetType); $($r.FilterResult)") 'A newly enrolled server may receive unintended client settings or apps; applicability and exclusions are unverified.' 'Review settings and restrict client assignments using supported group targeting or server SKU filters.' 'Intune > relevant policy or app > Assignments'
    }
    # Group explicitly by dictionary value: Group-Object -Property GroupId can collapse hashtable rows.
    $groups=[ordered]@{}
    foreach($row in $rows){
        $groupId=[string]$row.GroupId
        if([string]::IsNullOrWhiteSpace($groupId)){continue}
        if(-not $groups.Contains($groupId)){$groups[$groupId]=[System.Collections.Generic.List[object]]::new()}
        $groups[$groupId].Add($row)
    }
    foreach($groupRows in $groups.Values){
        $r=$groupRows[0];$match=@($groupRows | Where-Object {$_.Finding -eq 'Potential server membership'}).Count -gt 0
        $detail=if($match){'Reference preview build matches an OS version prefix; remaining conditions unverified.'}else{'Effective group membership and exclusions are not evaluated.'}
        $names=@($groupRows | ForEach-Object {$_.Name} | Sort-Object -Unique) -join '; '
        AddCheck PRE-011 'Policy targeting' 'Warning' 'Review group targeting' $r.GroupName ("$detail Related objects: $names") 'Unintended policies may apply to pilot servers or their users.' 'Review the complete rule, member type, exclusions and workload support. Separate client and server targeting.' 'Microsoft Entra admin center > Groups; Intune > Assignments'
    }
    foreach($r in @($rows | Where-Object {$_.Finding -match 'filter|metadata missing|applicability review|Unresolved group|Unknown assignment'})){
        AddCheck PRE-012 'Policy targeting' 'Manual' 'Assignment cannot be resolved conclusively' $r.Name $r.Finding 'Potential exposure remains undetermined.' 'Inspect filter mode, rule, platform, policy type and complete assignment set.' 'Intune > Assignments; Tenant administration > Assignment filters'
    }
    AddCheck PRE-013 'Configuration & security' 'Manual' 'Setting-level Windows Server compatibility' '' 'CSP, template, security baseline and individual setting applicability are not evaluated.' 'Client-specific settings, local administrator membership, LAPS, RDP or firewall policies may alter server behavior.' 'Review assigned settings against Windows Server support and test actual behavior; do not rely on successful policy status alone.' 'Devices > Configuration; Endpoint security'
    foreach($r in @($rows | Where-Object {$_.Workload -eq 'Applications' -and $_.Intent -in @('required','uninstall')})){
        AddCheck PRE-014 'Apps & scripts' 'Warning' 'Required or uninstall application targeting' $r.Name ("Intent=$($r.Intent); $($r.Finding)") 'Software could be installed or removed if targeting and requirements permit.' 'Verify server OS requirements, install/uninstall behavior and pilot group targeting.' 'Apps > All apps > Assignments'
    }
    AddCheck PRE-015 'Apps & scripts' 'Manual' 'Script, remediation and policy set applicability' '' 'Script content, app requirements and policy set expansion are not evaluated.' 'Client automation can change server configuration if applicable.' 'Review scripts and remediations for server support and safe guards; review policy set contents and assignments.' 'Devices > Scripts and remediations; Apps > Policy sets'
    foreach($c in @($Evidence.Compliance)){
        if($c.Enabled.Count){AddCheck PRE-020 'Compliance & access' 'Warning' 'Unsupported preview compliance checks enabled' $c.Name ($c.Enabled -join ', ') 'If assigned to a server, unsupported checks may interfere with compliance evaluation.' 'Create a server-specific compliance policy with these checks Not configured; verify assignments and Conditional Access.' 'Devices > Compliance > Policies'}
        if($c.Missing.Count){AddCheck PRE-021 'Compliance & access' 'Manual' 'Compliance properties missing' $c.Name ($c.Missing -join ', ') 'Cannot determine whether unsupported checks are enabled.' 'Verify the four settings directly in the policy.' 'Devices > Compliance > Policies'}
        if(-not $c.Enabled.Count -and -not $c.Missing.Count -and $c.Settings -and @($c.Settings.Values | Where-Object {$_ -ne 'False'}).Count -eq 0 -and $c.Settings.Count -eq 4){AddCheck PRE-022 'Compliance & access' 'Passed' 'Four excluded compliance checks not enabled' $c.Name 'All four documented Boolean properties are False.' 'This narrow check does not establish overall compliance suitability.' 'Continue reviewing other settings and targeting.' 'Devices > Compliance > Policies'}
    }
    if(-not @($Evidence.Compliance | Where-Object {$_}).Count){AddCheck PRE-021 'Compliance & access' 'Manual' 'Compliance evidence unavailable' '' 'No detailed Windows compliance data in this snapshot.' 'Compatibility is unknown.' 'Collect policy details or inspect the four unsupported settings.' 'Devices > Compliance'}
    AddCheck PRE-023 'Compliance & access' 'Manual' 'Conditional Access and MFA' '' 'Conditional Access and pilot sign-in conditions not collected.' 'Access or ongoing MDM synchronization may be affected.' 'Review compliance and MFA requirements for pilot identities; follow documented preview limitations without weakening production controls.' 'Microsoft Entra admin center > Conditional Access'
    foreach($u in @($Evidence.UpdateRings | Where-Object {$_})){
        $detail=@(foreach($k in $u.Settings.Keys){if($k -ne 'installationSchedule'){"$k=$($u.Settings[$k])"}}) -join '; '
        $target=@($Evidence.Assignments | Where-Object {$_.ObjectId -eq $u.ObjectId -and $_.AssignmentId -and $_.TargetType -ne 'exclusionGroupAssignmentTarget' -and $_.Severity -ne 'Info'})
        $explicitReboot=$u.Settings.automaticUpdateMode -in @('autoInstallAndRebootAtMaintenanceTime','autoInstallAndRebootAtScheduledTime','autoInstallAndRebootWithoutEndUserControl')
        $status=if($target.Count){'Warning'}else{'Manual'}
        $reason=if($explicitReboot){'Automatic update mode explicitly includes reboot.'}else{'Review restart mode, deadlines and effective policy; other modes are not a guarantee of no restart.'}
        AddCheck PRE-030 'Windows Update' $status 'Review update ring and restart behavior' $u.Name ("$reason $detail") 'Update deadlines and restart behavior may interrupt server workloads if targeted.' 'Use dedicated server rings; validate restart settings, deadlines and maintenance windows.' 'Devices > Windows > Update rings'
    }
    if(-not @($Evidence.UpdateRings | Where-Object {$_}).Count){AddCheck PRE-030 'Windows Update' 'Manual' 'Update ring details unavailable' '' 'No update ring settings in the snapshot.' 'Restart behavior cannot be assessed.' 'Run live collection or verify assigned update rings in the portal.' 'Devices > Windows > Update rings'}
    AddCheck PRE-031 'Windows Update' 'Manual' 'Maintenance windows and competing management' '' 'Effective maintenance schedule, Azure Update Manager and other update controls are not evaluated.' 'Competing policies or restarts may interrupt workloads.' 'Confirm supported preview update settings and a single authority for each setting.' 'Devices > Windows updates; Azure Update Manager'
    foreach($r in @($Evidence.RoleAssignments)){
        if($r.Finding -eq 'Incomplete administrative scope evidence'){AddCheck PRE-040 'Administrative access' 'Manual' 'Incomplete RBAC scope evidence' $r.Name $r.DetailStatus 'Cannot establish administrative boundaries.' 'Verify role assignment, members, resource scope and scope tags.' 'Tenant administration > Roles'}
        elseif($r.Finding -eq 'Broad administrative scope - review' -or $r.SensitiveActions){
            $status=if($r.Finding -eq 'Broad administrative scope - review' -and $r.SensitiveActions){'High risk'}else{'Warning'}
            $sensitive=@(([string]$r.SensitiveActions -split ';') | ForEach-Object {$_.Trim()} | Where-Object {$_})
            if($sensitive.Count -eq 1 -and $sensitive[0] -eq 'Microsoft.Intune_MobileApps_Update'){
                # An app update permission is not evidence that a MAA access policy applies (or does not apply).
                AddCheck PRE-041 'Administrative access' $status 'App update permission - approval coverage unverified' $r.Name ("Scope: $($r.ScopeType); role: $($r.RoleDefinition); action: $($sensitive[0]); effective MAA access policy and app exclusions not collected.") 'App changes may affect pilot servers where applicable. Direct execution versus approval-gated changes is undetermined.' 'Verify applicable Multi Admin Approval access policies and app exclusions, then review role scope and app targeting. Do not infer approval coverage from the role name.' 'Tenant administration > Multi Admin Approval > Access policies; Tenant administration > Roles' 'https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/multi-admin-approval'
            }else{
                AddCheck PRE-041 'Administrative access' $status 'Administrative scope or sensitive role actions' $r.Name ("Scope: $($r.ScopeType); role: $($r.RoleDefinition); sensitive actions: $($r.SensitiveActions)") 'Intune permissions may extend to pilot servers; effective rights and approval requirements are not computed.' 'Review role actions, group membership, scope groups, tags and applicable approval policies; restrict server administration to intended identities.' 'Tenant administration > Roles'
            }
        }
    }
    AddCheck PRE-042 'Administrative access' 'Manual' 'Entra roles, Azure RBAC and privileged isolation' '' 'Effective Entra and Azure roles, Tier 0 boundaries and privileged access paths are not evaluated.' 'Intune enrollment introduces an additional administrative path to Azure VMs and other servers.' 'Validate privileged access design, including recovery secrets and remote actions, before enrollment. Exclude critical identity infrastructure from the pilot.' 'Microsoft Entra / Azure / Intune RBAC'
    AddCheck PRE-050 'Existing management' 'Manual' 'Existing management authority' '' 'Configuration Manager co-management and transition from Defender security settings management are not supported in this preview; Arc is optional.' 'Conflicting management authority or unsupported migration may cause issues.' 'Confirm current management state and use complementary workloads without competing settings.' 'Configuration Manager / Defender / Azure Arc'
    foreach($c in @($Evidence.Coverage | Where-Object Status -in @('Failed','Partial','Skipped'))){AddCheck PRE-060 'Collection coverage' 'Manual' 'Collection incomplete or omitted' $c.Area $c.Status 'Missing evidence can conceal relevant configuration.' 'Resolve collection issue or inspect the omitted workload manually.' 'Collection coverage'}
    if($Evidence.Preflight){foreach($p in @($Evidence.Preflight.Checks)){AddCheck $p.CheckId 'Server preflight' $p.Status $p.Title '' $p.Evidence 'Local observations do not establish full enrollment readiness.' $p.Action 'Pilot server'}}else{AddCheck PRE-070 'Server preflight' 'Manual' 'Candidate server not assessed' '' 'No local preflight supplied.' 'Build, edition, installation type and existing management are unknown.' 'Run Get-WindowsServerPreflight.ps1 on the intended nonproduction server.' 'Pilot server'}
    return $checks.ToArray()
}
function Import-PreflightEvidence {
    param([string]$Path)
    $p=Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable -Depth 20
    if($p.SchemaVersion -ne 'preflight-1'){throw 'Unsupported preflight schema.'}
    $allowed=@('LOCAL-001','LOCAL-002','LOCAL-003','LOCAL-004','LOCAL-005','LOCAL-006','LOCAL-007','LOCAL-008','LOCAL-009','LOCAL-010','LOCAL-011','LOCAL-012')
    $checks=@(foreach($c in $p.Checks){
        if($c.CheckId -notin $allowed -or $c.Status -notin @('Blocker','High risk','Warning','Manual','Passed','Not applicable')){throw 'Invalid preflight check.'}
        [ordered]@{CheckId=$c.CheckId;Status=$c.Status;Title=([string]$c.Title -replace '(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|\b[0-9a-f]{32}\b','[redacted]');Evidence=([string]$c.Evidence -replace '(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|\b[0-9a-f]{32}\b','[redacted]');Action=([string]$c.Action -replace '(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|\b[0-9a-f]{32}\b','[redacted]')}
    })
    return [ordered]@{SchemaVersion='preflight-1';Checks=$checks}
}

function ConvertTo-ShareableReadiness {
    param($Checks)
    # Status and IDs are retained, but all source text (including imported local evidence) is dropped.
    $titles=@{'PRE-001'='Nonproduction preview only';'PRE-002'='Server devices enrollment restriction';'PRE-003'='Effective enrollment restriction and ownership';'PRE-004'='Windows platform blocked in restriction';'PRE-005'='Personal device enrollment blocked';'PRE-006'='MDM scope and work-account enrollment';'PRE-007'='Pilot licenses, account and enrollment limit';'PRE-008'='Dedicated pilot groups and enrollment method';'PRE-010'='Broad assignment may reach servers';'PRE-011'='Review group targeting';'PRE-012'='Assignment resolution';'PRE-013'='Setting-level compatibility';'PRE-014'='Required or uninstall application targeting';'PRE-015'='Script, remediation and policy set applicability';'PRE-020'='Unsupported preview compliance checks enabled';'PRE-021'='Missing compliance evidence';'PRE-022'='Four excluded compliance checks not enabled';'PRE-023'='Conditional Access and MFA';'PRE-030'='Update ring and restart behavior';'PRE-031'='Maintenance windows and competing management';'PRE-040'='Incomplete RBAC scope evidence';'PRE-041'='Administrative scope or sensitive role actions';'PRE-042'='Privileged isolation';'PRE-050'='Existing management authority';'PRE-060'='Collection incomplete or omitted';'PRE-070'='Candidate server not assessed';'LOCAL-001'='Windows Server build';'LOCAL-002'='Installation type';'LOCAL-003'='Domain controller role';'LOCAL-004'='Nonproduction use';'LOCAL-005'='Local administrator access';'LOCAL-006'='Join state';'LOCAL-007'='Configuration Manager client';'LOCAL-008'='Azure Connected Machine Agent';'LOCAL-009'='Defender for Endpoint service';'LOCAL-010'='BitLocker feature';'LOCAL-011'='Pending reboot';'LOCAL-012'='MDM and network readiness'}
    $categories=@('Enrollment','Policy targeting','Configuration & security','Apps & scripts','Compliance & access','Windows Update','Administrative access','Existing management','Collection coverage','Server preflight')
    $i=0
    foreach($c in $Checks){
        if($c.CheckId -notmatch '^(PRE|LOCAL)-[0-9]{3}$' -or -not $titles.ContainsKey([string]$c.CheckId)){continue}
        $i++
        [ordered]@{CheckId=$c.CheckId;Category=$(if($c.Category -in $categories){$c.Category}else{'Collection coverage'});Status=$(if($c.Status -in @('Blocker','High risk','Warning','Manual','Passed','Not applicable')){$c.Status}else{'Manual'});Title=$titles[[string]$c.CheckId];Object="Finding-$i";Evidence='Original evidence omitted';Impact='Review original assessment locally';Action='Review original assessment locally';Portal='See original assessment';Reference='https://learn.microsoft.com/en-us/intune/solutions/end-to-end-guides/windows-server-endpoints-get-started'}
    }
}
