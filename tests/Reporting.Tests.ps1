BeforeAll {
    . "$PSScriptRoot/../src/Reporting.ps1"
}
Describe 'Report output safety' {
    It 'neutralizes common spreadsheet formula prefixes' {
        Protect-CsvCell '=1+1' | Should -Be "'=1+1"
        Protect-CsvCell '  @SUM(1)' | Should -Be "'  @SUM(1)"
    }
    It 'encodes tenant-controlled HTML' {
        ConvertTo-SafeTable @([pscustomobject]@{
                Name = '<script>alert(1)</script>'
            }) @('Name') | Should -Match '&lt;script&gt;'
    }
    It 'writes headers for empty evidence' {
        $p = Join-Path $TestDrive 'empty.csv'
        Export-SafeCsv @() $p @('Name', 'Finding')
        Get-Content $p | Should -Be '"Name","Finding"'
    }
}
Describe 'Dashboard template' {
    It 'embeds evidence without injecting tenant strings into HTML markup' {
        $p = Join-Path $TestDrive 'report.html'
        Write-ReadinessReport -Path $p -Evidence @{
            TenantId    = '</script><script>alert(1)</script>'
            Assignments = @()
            Coverage    = @()
        }
        $html = Get-Content $p -Raw
        $html | Should -Not -Match '</script><script>alert\(1\)'
        $html | Should -Not -Match '__EVIDENCE_BASE64__'
        $html | Should -Match 'Assessment overview'
    }
}
