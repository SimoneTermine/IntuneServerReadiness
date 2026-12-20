BeforeAll {
    . "$PSScriptRoot/../src/Readiness.ps1"
    $script:preflightScript = Join-Path $PSScriptRoot '../Get-WindowsServerPreflight.ps1'
    # Windows-only commands may be absent on Linux. Stubs are replaced by Pester mocks.
    if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) {
        function Get-CimInstance { param($ClassName, $ErrorAction) }
    }
    if (-not (Get-Command Get-Service -ErrorAction SilentlyContinue)) {
        function Get-Service { param($ErrorAction) }
    }
    if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
        function Get-WindowsFeature { param($Name, $ErrorAction) }
    }
    function dsregcmd.exe { $global:LASTEXITCODE = 0; ' AzureAdJoined : NO'; ' DomainJoined : YES' }
    function Read-TestPreflight($Path) {
        & $script:preflightScript -OutputPath $Path -ConfirmNonProduction
        Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    }
}
Describe 'Local preflight collector' {
    BeforeEach {
        Mock Get-CimInstance { [pscustomobject]@{ BuildNumber='29706'; OperatingSystemSKU=7; ProductType=3 } }
        Mock Get-ItemProperty {
            if ($LiteralPath -like '*CurrentVersion') { [pscustomobject]@{ UBR=1000; InstallationType='Server' } }
            else { [pscustomobject]@{ PendingFileRenameOperations=@() } }
        }
        Mock Get-Service { @() }
        Mock Get-WindowsFeature { [pscustomobject]@{ Installed=$true } }
        Mock Test-Path { $false } -ParameterFilter { $LiteralPath -like 'HKLM:*' }
        # Do not invoke real dsregcmd in mocked scenarios; the test data must be synthetic.
        $output = Join-Path $TestDrive 'local.json'
    }
    It 'always supplies twelve unique checks and retains conservative build status' {
        $p = Read-TestPreflight $output
        $p.Checks.Count | Should -Be 12
        @($p.Checks.CheckId | Sort-Object -Unique).Count | Should -Be 12
        ($p.Checks | Where-Object CheckId -eq 'LOCAL-001').Status | Should -Be 'Manual'
        ($p.Checks | Where-Object CheckId -eq 'LOCAL-002').Status | Should -Be 'Passed'
        ($p.Checks | Where-Object CheckId -eq 'LOCAL-004').Status | Should -Be 'Passed'
    }
    It 'reports unsupported build and Server Core as blockers' {
        Mock Get-CimInstance { [pscustomobject]@{ BuildNumber='20348'; OperatingSystemSKU=7; ProductType=3 } }
        Mock Get-ItemProperty { [pscustomobject]@{ UBR=1000; InstallationType='Server Core' } }
        $p = Read-TestPreflight $output
        ($p.Checks | Where-Object CheckId -eq 'LOCAL-001').Status | Should -Be 'Blocker'
        ($p.Checks | Where-Object CheckId -eq 'LOCAL-002').Status | Should -Be 'Blocker'
    }
    It 'does not drop checks or expose exception text when queries fail' {
        Mock Get-CimInstance { throw 'PRIVATE-HOST' }
        Mock Get-ItemProperty { throw 'PRIVATE-HOST' }
        Mock Get-Service { throw 'PRIVATE-HOST' }
        Mock Get-WindowsFeature { throw 'PRIVATE-HOST' }
        $p = Read-TestPreflight $output
        $p.Checks.Count | Should -Be 12
        @($p.Checks | Where-Object CheckId -in @('LOCAL-001','LOCAL-002','LOCAL-003','LOCAL-007','LOCAL-008','LOCAL-009','LOCAL-010') | Where-Object Status -ne 'Manual').Count | Should -Be 0
        ($p.Checks | Where-Object CheckId -eq 'LOCAL-007').Evidence | Should -Be 'Service state unavailable'
        Get-Content -LiteralPath $output -Raw | Should -Not -Match 'PRIVATE-HOST'
    }
    It 'reports a known pending-file-rename marker without exporting its paths' {
        Mock Get-ItemProperty { [pscustomobject]@{ PendingFileRenameOperations=@('PRIVATE-PATH') } } -ParameterFilter { $LiteralPath -like '*Session Manager' }
        $p = Read-TestPreflight $output
        ($p.Checks | Where-Object CheckId -eq 'LOCAL-011').Status | Should -Be 'Warning'
        Get-Content -LiteralPath $output -Raw | Should -Not -Match 'PRIVATE-PATH'
    }
    It 'distinguishes a missing service from an unavailable query' {
        $p = Read-TestPreflight $output
        ($p.Checks | Where-Object CheckId -eq 'LOCAL-007').Evidence | Should -Be 'Service not detected'
    }
}
Describe 'Imported preflight validation' {
    BeforeEach {
        $check = @{ CheckId='LOCAL-002'; Status='Blocker'; Title='Server Core'; Evidence='Core'; Action='Review' }
        $p = @{ SchemaVersion='preflight-1'; Checks=@($check) }
    }
    It 'adds missing legacy observations as manual while retaining the blocker' {
        $result = ConvertTo-ValidatedPreflight $p
        $result.Checks.Count | Should -Be 12
        ($result.Checks | Where-Object CheckId -eq 'LOCAL-002').Status | Should -Be 'Blocker'
        @($result.Checks | Where-Object Status -eq 'Manual').Count | Should -Be 11
    }
    It 'rejects duplicate IDs' {
        $p.Checks = @($check, $check)
        { ConvertTo-ValidatedPreflight $p } | Should -Throw '*Duplicate*'
    }
    It 'rejects empty or malformed checks' {
        $p.Checks = @()
        { ConvertTo-ValidatedPreflight $p } | Should -Throw
        $p.Checks = @(@{ CheckId='LOCAL-001'; Status='Passed' })
        { ConvertTo-ValidatedPreflight $p } | Should -Throw
    }
    It 'removes GUIDs from imported text and rejects arbitrary version metadata' {
        $check.Evidence = 'a1111111222243338444555555555555b'
        $p.ToolVersion = 'PRIVATE-TENANT'
        $j = ConvertTo-ValidatedPreflight $p | ConvertTo-Json -Depth 20
        $j | Should -Not -Match '11111111222243338444555555555555|PRIVATE-TENANT'
    }
}
