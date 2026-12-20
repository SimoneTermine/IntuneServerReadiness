BeforeAll {
    . "$PSScriptRoot/../src/Analysis.ps1"
    . "$PSScriptRoot/../src/Assessment.ps1"
}
Describe 'Regression fixes and analysis' {
    It 'treats a zero GUID with none mode as no filter' {
        $r = Get-AssignmentFinding -Platform Windows -TargetType allDevicesAssignmentTarget -Mode none -FilterId ([guid]::Empty.ToString())
        $r.Finding | Should -Be 'Potential server exposure'
    }
    It 'does not treat a zero GUID with include mode as safe' {
        (Get-AssignmentFinding -Platform Windows -TargetType allDevicesAssignmentTarget -Mode include -FilterId ([guid]::Empty.ToString())).Finding | Should -Be 'Unresolved assignment filter'
    }
    It 'identifies the preview build prefix in a simple conjunction' {
        Get-DynamicRuleEvidence '(device.deviceOSVersion -startsWith "10.0.2") and (device.deviceOSType -startsWith "Windows") and (device.managementType -eq "MDM")' On | Should -Match 'matches OS version prefix'
    }
    It 'does not generalize a nonmatching prefix to every server build' {
        Get-DynamicRuleEvidence '(device.deviceOSVersion -startsWith "10.0.1")' On | Should -Match 'does not match OS version prefix; other builds'
    }
    It 'does not evaluate compound OR expressions' {
        Get-DynamicRuleEvidence '(device.deviceOSVersion -startsWith "10.0.2") -or (device.deviceOSType -eq "Windows")' On | Should -Match 'Complex'
    }
    It 'flags enabled excluded compliance checks and missing fields separately' {
        $c = Get-ComplianceEvidence @{
            id                     = 'x'
            displayName            = 'demo'
            activeFirewallRequired = $true
            antivirusRequired      = $false
        }
        $c.Enabled | Should -Contain 'activeFirewallRequired'
        $c.Enabled | Should -Not -Contain 'antivirusRequired'
        $c.Missing | Should -Contain 'antiSpywareRequired'
    }
    It 'does not use policy display name to prove Autopilot type' {
        $e = @{
            SchemaVersion   = '0.2'
            Assignments     = @(@{
                    Name         = 'Device preparation policy'
                    Workload     = 'Settings catalog / modern security'
                    Severity     = 'High'
                    AssignmentId = 'a'
                    Platform     = 'Windows'
                })
            RoleAssignments = @()
            Coverage        = @()
            ScopeTags       = @()
        }
        $r = Update-AssessmentEvidence $e
        $r.Assignments[0].Severity | Should -Be 'Review'
        $r.Assignments[0].Finding | Should -Be 'Broad targeting; template metadata missing'
    }
    It 'classifies excluded feature update workloads as inventory' {
        $e = @{
            SchemaVersion   = '0.3'
            Assignments     = @(@{
                    Workload     = 'Feature updates'
                    Severity     = 'Review'
                    AssignmentId = 'a'
                    Platform     = 'Windows'
                })
            RoleAssignments = @()
            Coverage        = @()
            ScopeTags       = @()
        }
        (Update-AssessmentEvidence $e).Assignments[0].Severity | Should -Be 'Info'
    }
    It 'does not retain arbitrary original values in redacted evidence' {
        $e = @{
            TenantId        = 'SECRET'
            Assignments     = @(@{
                    Name           = 'SECRET'
                    ObjectId       = 'SECRET'
                    GroupId        = 'SECRET'
                    GroupName      = 'SECRET'
                    MembershipRule = 'SECRET'
                    Recommendation = 'SECRET'
                    Workload       = 'SECRET'
                })
            Coverage        = @(@{
                    Area   = 'SECRET'
                    Detail = 'SECRET'
                    Status = 'Failed'
                })
            RoleAssignments = @()
            Filters         = @()
            Compliance      = @()
            Enrollment      = @()
        }
        $r = New-ShareableEvidence $e
        ($r | ConvertTo-Json -Depth 20) | Should -Not -Match 'SECRET'
        $r.Assignments[0].GroupId | Should -Be 'Group-1'
    }
}
