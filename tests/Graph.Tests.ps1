BeforeAll {
    . "$PSScriptRoot/../src/Graph.ps1"
    function Invoke-MgGraphRequest {
        param($Method, $Uri, $OutputType, $ErrorAction)
    }
}
Describe 'Graph collection safety' {
    It 'rejects non-Graph hosts' {
        {
            Invoke-ReadGraph 'https://example.com/beta/devices'
        } | Should -Throw
    }
    It 'returns empty collection' {
        Mock Invoke-ReadGraph {
            @{
                value = @()
            }
        }
        @(Get-GraphCollection 'deviceManagement/configurationPolicies').Count | Should -Be 0
    }
    It 'buffers all pages' {
        Mock Invoke-ReadGraph {
            if ($Uri -like '*page=2') {
                @{
                    value = @(@{
                            id = '2'
                        })
                }
            }
            else {
                @{
                    value             = @(@{
                            id = '1'
                        })
                    '@odata.nextLink' = 'https://graph.microsoft.com/beta/devices?page=2'
                }
            }
        }
        @(Get-GraphCollection 'devices').Count | Should -Be 2
    }
    It 'rejects pagination loops' {
        Mock Invoke-ReadGraph {
            @{
                value             = @()
                '@odata.nextLink' = 'https://graph.microsoft.com/beta/devices'
            }
        }
        {
            Get-GraphCollection 'devices'
        } | Should -Throw
    }
    It 'rejects foreign pagination endpoints' {
        Mock Invoke-ReadGraph {
            @{
                value             = @()
                '@odata.nextLink' = 'https://evil.example/beta/devices'
            }
        }
        {
            Get-GraphCollection 'devices'
        } | Should -Throw
    }
    It 'rejects incomplete collection on second page' {
        Mock Invoke-ReadGraph {
            if ($Uri -like '*page=2') {
                throw '403'
            }
            else {
                @{
                    value             = @(@{
                            id = '1'
                        })
                    '@odata.nextLink' = 'https://graph.microsoft.com/beta/devices?page=2'
                }
            }
        }
        {
            Get-GraphCollection 'devices'
        } | Should -Throw
    }
}
