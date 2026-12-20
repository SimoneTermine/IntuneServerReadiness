BeforeAll {
    . "$PSScriptRoot/../src/Analysis.ps1"
}
Describe 'Server SKU filter evaluation' {
    It 'recognizes exclusion of all five documented SKUs' {
        Get-ServerSkuAssessment '(device.operatingSystemSKU -in ["ServerStandard", "ServerDatacenter", "ServerStandardEval", "ServerDatacenterEval", "ServerTurbine"])' 'exclude' | Should -Be 'Documented server SKUs excluded'
    }
    It 'recognizes partial exclusions' {
        Get-ServerSkuAssessment '(device.operatingSystemSKU -eq "ServerStandard")' 'exclude' | Should -Be 'Some documented server SKUs pass filter'
    }
    It 'recognizes client-only inclusion' {
        Get-ServerSkuAssessment '(device.operatingSystemSKU -eq "Professional")' 'include' | Should -Be 'Documented server SKUs excluded'
    }
    It 'does not classify ServerRdsh as a server SKU' {
        Get-ServerSkuAssessment '(device.operatingSystemSKU -eq "ServerRdsh")' 'include' | Should -Be 'Documented server SKUs excluded'
    }
    It 'does not infer safety from compound expressions' {
        Get-ServerSkuAssessment '(device.operatingSystemSKU -eq "ServerStandard") -or (device.deviceOwnership -eq "Corporate")' 'exclude' | Should -Be 'Manual review required'
    }
    It 'handles inverted conditions' {
        Get-ServerSkuAssessment '(device.operatingSystemSKU -notIn ["ServerStandard"])' 'exclude' | Should -Be 'Some documented server SKUs pass filter'
    }
    It 'rejects malformed list' {
        Get-ServerSkuAssessment '(device.operatingSystemSKU -in ["ServerStandard",123])' 'exclude' | Should -Be 'Manual review required'
    }
    It 'requires a recognized filter mode' {
        Get-ServerSkuAssessment '(device.operatingSystemSKU -eq "ServerStandard")' 'none' | Should -Be 'Unknown filter mode'
    }
}
Describe 'Assignment exposure' {
    It 'flags broad Windows assignments' {
        (Get-AssignmentFinding Windows allDevicesAssignmentTarget).Severity | Should -Be 'High'
    }
    It 'leaves unknown platforms for review' {
        (Get-AssignmentFinding Unknown allDevicesAssignmentTarget).Severity | Should -Be 'Review'
    }
    It 'does not flag known non-Windows platforms' {
        (Get-AssignmentFinding Non-Windows allDevicesAssignmentTarget).Severity | Should -Be 'Info'
    }
    It 'does not treat unresolved filters as safe' {
        (Get-AssignmentFinding Windows allDevicesAssignmentTarget exclude 'missing').Finding | Should -Be 'Unresolved assignment filter'
    }
    It 'keeps exclusion evidence separate' {
        (Get-AssignmentFinding Windows exclusionGroupAssignmentTarget).Finding | Should -Be 'Exclusion evidence only'
    }
    It 'recognizes dynamic membership' {
        (Get-AssignmentFinding -Platform Windows -TargetType groupAssignmentTarget -Group @{
            groupTypes = @('DynamicMembership')
        }).Finding | Should -Be 'Dynamic membership review'
    }
    It 'recognizes known Android app type' {
        Get-PlatformEvidence @{
            '@odata.type' = '#microsoft.graph.androidManagedStoreApp'
        } | Should -Be 'Non-Windows'
    }
    It 'requires manual review of Server devices even with blockedSkus' {
        (Get-EnrollmentEvidence @{
            windowsRestriction = @{
                blockedSkus                     = @('ServerStandard')
                personalDeviceEnrollmentBlocked = $false
            }
        }).ServerDevices | Should -Be 'Manual review required'
    }
}
Describe 'RBAC scope evidence' {
    It 'flags documented all-device scopes' {
        Get-RoleScopeFinding 'allDevicesAndLicensedUsers' | Should -Be 'Broad administrative scope - review'
    }
    It 'does not certify scoped assignments' {
        Get-RoleScopeFinding 'resourceScope' | Should -Be 'Resource scope - review membership'
    }
}
