BeforeAll {
    . "$PSScriptRoot/../src/Readiness.ps1"
}
Describe 'Pre-enrollment checks' {
    It 'does not infer readiness from empty collection' {
        $r = @(Get-ReadinessChecks @{})
        @($r | Where-Object Status -eq 'Manual').Count | Should -BeGreaterThan 0
        @($r | Where-Object Status -eq 'Passed').Count | Should -Be 0
        @($r | Where-Object Status -eq 'Blocker').Count | Should -Be 0
    }
    It 'flags potential broad device targeting without declaring a blocker' {
        $r = @(Get-ReadinessChecks @{
                Assignments = @(@{
                        AssignmentId = 'a'
                        Name         = 'Demo'
                        Severity     = 'High'
                        TargetType   = 'allDevicesAssignmentTarget'
                        Workload     = 'Settings catalog / modern security'
                    })
            })
        ($r | Where-Object CheckId -eq 'PRE-010').Status | Should -Be 'High risk'
    }
    It 'reports platform restrictions as warnings without effective pilot targeting' {
        $r = @(Get-ReadinessChecks @{
                Enrollment = @(@{
                        Name            = 'Default'
                        PlatformBlocked = $true
                    })
            })
        ($r | Where-Object CheckId -eq 'PRE-004').Status | Should -Be 'Warning'
    }
    It 'retains unknown compliance properties as manual' {
        $r = @(Get-ReadinessChecks @{
                Compliance = @(@{
                        Name    = 'Demo'
                        Enabled = @()
                        Missing = @('antivirusRequired')
                    })
            })
        ($r | Where-Object CheckId -eq 'PRE-021').Status | Should -Be 'Manual'
    }
    It 'imports local blocker evidence without promoting other checks' {
        $r = @(Get-ReadinessChecks @{
                Preflight = @{
                    Checks = @(@{
                            CheckId  = 'LOCAL-002'
                            Status   = 'Blocker'
                            Title    = 'Server Core'
                            Evidence = 'Server Core'
                            Action   = 'Use Desktop Experience'
                        })
                }
            })
        ($r | Where-Object CheckId -eq 'LOCAL-002').Status | Should -Be 'Blocker'
    }
}
Describe 'Shareable action plan' {
    It 'keeps blocker status while discarding raw identifying text' {
        $r = @(ConvertTo-ShareableReadiness @(@{
                    CheckId  = 'LOCAL-002'
                    Category = 'Server preflight'
                    Status   = 'Blocker'
                    Title    = 'PRIVATE'
                    Object   = 'PRIVATE'
                    Evidence = 'PRIVATE'
                    Action   = 'PRIVATE'
                }))
        $r[0].Status | Should -Be 'Blocker'
        ($r | ConvertTo-Json -Depth 10) | Should -Not -Match 'PRIVATE'
    }
}

Describe 'Release regression checks' {
    It 'groups hashtable assignment rows by actual GroupId even when display names coincide' {
        $rows = @(
            [ordered]@{
                AssignmentId = 'a'
                GroupId      = 'group-a'
                GroupName    = 'Shared name'
                Name         = 'Alpha policy'
                Severity     = 'Review'
                Workload     = 'Compliance'
                Finding      = 'Potential server membership'
            },
            [ordered]@{
                AssignmentId = 'b'
                GroupId      = 'group-b'
                GroupName    = 'Shared name'
                Name         = 'Beta policy'
                Severity     = 'Review'
                Workload     = 'Compliance'
                Finding      = 'Group membership review'
            },
            [ordered]@{
                AssignmentId = 'c'
                GroupId      = 'group-a'
                GroupName    = 'Shared name'
                Name         = 'Gamma policy'
                Severity     = 'Review'
                Workload     = 'Compliance'
                Finding      = 'Potential server membership'
            }
        )
        $findings = @(Get-ReadinessChecks @{
                Assignments = $rows
            } | Where-Object {
                $_.CheckId -eq 'PRE-011'
            })
        $findings.Count | Should -Be 2
        $a = @($findings | Where-Object {
                $_.Evidence -match 'Alpha policy'
            })
        $a.Count | Should -Be 1
        $a[0].Evidence | Should -Match 'Gamma policy'
        $a[0].Evidence | Should -Not -Match 'Beta policy'
        ($findings | Where-Object {
            $_.Evidence -match 'Beta policy'
        }).Evidence | Should -Not -Match 'Alpha policy|Gamma policy'
    }
    It 'does not assume app update approval coverage from a role name or downgrade unknown broad permissions' {
        $r = @(Get-ReadinessChecks @{
                RoleAssignments = @(@{
                        Name             = 'Demo'
                        RoleDefinition   = 'Example requester'
                        ScopeType        = 'allDevicesAndLicensedUsers'
                        Finding          = 'Broad administrative scope - review'
                        SensitiveActions = 'Microsoft.Intune_MobileApps_Update'
                    })
            } | Where-Object {
                $_.CheckId -eq 'PRE-041'
            })
        $r.Count | Should -Be 1
        $r[0].Status | Should -Be 'High risk'
        $r[0].Title | Should -Match 'approval coverage unverified'
        $r[0].Evidence | Should -Match 'not collected'
        $r[0].Action | Should -Match 'app exclusions'
    }
    It 'keeps other sensitive actions in the general RBAC check' {
        $r = @(Get-ReadinessChecks @{
                RoleAssignments = @(@{
                        Name             = 'Demo'
                        RoleDefinition   = 'Demo'
                        ScopeType        = 'allDevices'
                        Finding          = 'Broad administrative scope - review'
                        SensitiveActions = 'Microsoft.Intune_MobileApps_Update; Microsoft.Intune_RemoteTasks_Wipe'
                    })
            } | Where-Object {
                $_.CheckId -eq 'PRE-041'
            })
        $r[0].Status | Should -Be 'High risk'
        $r[0].Title | Should -Be 'Administrative scope or sensitive role actions'
    }
}
