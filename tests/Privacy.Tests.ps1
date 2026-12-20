BeforeAll {
    . "$PSScriptRoot/../src/Reporting.ps1"
    . "$PSScriptRoot/../src/Analysis.ps1"
    . "$PSScriptRoot/../src/Assessment.ps1"
    . "$PSScriptRoot/../src/Readiness.ps1"
}
Describe 'Mandatory tenant identifier removal' {
    BeforeAll {
        $tid = '11111111-2222-4333-8444-555555555555'
        $compact = $tid.Replace('-', '')
    }
    It 'removes nested identifier fields and matching text while preserving other IDs' {
        $e = @{
            TenantId    = $tid
            Assignments = @(@{
                    ObjectId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
                    Name     = "name $tid"
                })
            Coverage    = @(@{
                    Detail = "error $compact"
                })
            Nested      = @{
                DirectoryId = $tid
                Message     = "UPPER $($tid.ToUpper())"
            }
        }
        $r = Remove-TenantIdentifiers $e
        $json = $r | ConvertTo-Json -Depth 20
        $json | Should -Not -Match ([regex]::Escape($tid))
        $json | Should -Not -Match ([regex]::Escape($compact))
        $json | Should -Not -Match '"TenantId"|"DirectoryId"'
        $r.Assignments[0].ObjectId | Should -Be 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    }
    It 'scrubs an explicitly provided authenticated tenant even if no tenant field exists' {
        $r = Remove-TenantIdentifiers @{
            Assignments = @(@{
                    Name = $tid
                })
        } -KnownTenantIds @($tid)
        $r.Assignments[0].Name | Should -Be '[redacted]'
    }
    It 'scrubs the decoded HTML payload even when called directly' {
        $p = Join-Path $TestDrive 'privacy.html'
        Write-ReadinessReport -Path $p -Evidence @{
            TenantId    = $tid
            Assignments = @(@{
                    Name = $tid
                })
            Coverage    = @()
        }
        $html = Get-Content $p -Raw
        $m = [regex]::Match($html, 'id="evidence" type="application/octet-stream">([^<]+)<')
        $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($m.Groups[1].Value.Trim()))
        $json | Should -Not -Match ([regex]::Escape($tid))
        $json | Should -Not -Match '"TenantId"'
    }
    It 'removes identifier fields without requiring a valid GUID' {
        $r = Remove-TenantIdentifiers @{
            TenantId = 'XYZ'
            Nested   = @{
                TenantId = 'XYZ'
            }
        }
        ($r | ConvertTo-Json -Depth 10) | Should -Not -Match 'TenantId|XYZ'
    }
    It 'does not convert single-element arrays into scalar objects' {
        $r = Remove-TenantIdentifiers @{
            Assignments = @(@{
                    Name = 'Demo'
                })
            Coverage    = @()
        }
        $r.Assignments.GetType().IsArray | Should -BeTrue
        $r.Coverage.Count | Should -Be 0
    }
    It 'sanitizes all exported artifacts in default offline mode' {
        $p = Join-Path $TestDrive 'run'
        $e = @{
            SchemaVersion   = '0.3'
            TenantId        = $tid
            Assignments     = @(@{
                    Name           = "Policy $tid"
                    ObjectId       = 'obj'
                    Severity       = 'High'
                    Workload       = 'Settings catalog / modern security'
                    AssignmentId   = 'a'
                    Platform       = 'Windows'
                    TemplateFamily = 'deviceConfigurationPolicies'
                })
            Coverage        = @(@{
                    Area   = 'Test'
                    Status = 'Failed'
                    Detail = "Error $tid"
                })
            RoleAssignments = @()
            Compliance      = @()
            Enrollment      = @()
            Filters         = @()
            ScopeTags       = @()
            RoleDefinitions = @()
        }
        Complete-ReadinessRun -Evidence $e -OutputPath $p -Offline
        foreach ($f in Get-ChildItem $p -Recurse -File) {
            $v = Get-Content $f.FullName -Raw
            $v | Should -Not -Match ([regex]::Escape($tid))
            if ($f.Extension -eq '.html') {
                $m = [regex]::Match($v, 'id="evidence" type="application/octet-stream">([^<]+)<')
                $v = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($m.Groups[1].Value.Trim()))
                $v | Should -Not -Match ([regex]::Escape($tid))
            }
        }
    }
}

Describe 'Validated output and imported privacy flags' {
    It 'does not expose raw fields from a falsely labeled anonymized snapshot' {
        $path = Join-Path $TestDrive 'anonymized'
        $evidence = @{ SchemaVersion='0.4'; Anonymized=$true; Assignments=@(@{ ObjectId='raw-id'; Name='PRIVATE-NAME'; Workload='Compliance' }); Coverage=@(); Unexpected='PRIVATE-NAME' }
        Complete-ReadinessRun -Evidence $evidence -OutputPath $path -Offline
        $run = Get-ChildItem -LiteralPath $path -Directory | Select-Object -First 1
        $json = Get-Content -LiteralPath (Join-Path $run.FullName 'Evidence.json') -Raw
        $json | Should -Not -Match 'PRIVATE-NAME|raw-id|Unexpected'
        ($json | ConvertFrom-Json).ToolVersion | Should -Be '0.4.2-preview'
    }
    It 'does not advertise a completed run when final validation fails' {
        $path = Join-Path $TestDrive 'failed'
        Mock Assert-SafeAssessmentArtifacts { throw 'Simulated output validation failure' }
        { Complete-ReadinessRun -Evidence @{ SchemaVersion='0.4'; Assignments=@(); Coverage=@() } -OutputPath $path -Offline } | Should -Throw '*Simulated output validation failure*'
        @(Get-ChildItem -LiteralPath $path -Force).Count | Should -Be 0
    }
    It 'rejects tenant IDs found only inside the generated HTML payload' {
        $path = Join-Path $TestDrive 'tampered'
        $tid = '11111111-2222-4333-8444-555555555555'
        Complete-ReadinessRun -Evidence @{ SchemaVersion='0.4'; Assignments=@(); Coverage=@() } -OutputPath $path -Offline
        $run = Get-ChildItem -LiteralPath $path -Directory | Select-Object -First 1
        $html = Join-Path $run.FullName 'Report.html'
        $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"Name":"' + $tid.Replace('-', '') + '"}'))
        $content = Get-Content -LiteralPath $html -Raw
        $content = [regex]::Replace($content, '(id="evidence" type="application/octet-stream">)[^<]+<', '${1}' + $payload + '<')
        Set-Content -LiteralPath $html -Value $content
        { Assert-SafeAssessmentArtifacts -Path $run.FullName -KnownTenantIds @($tid) } | Should -Throw '*Privacy validation*'
    }
}
