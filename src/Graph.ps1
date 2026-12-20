function Invoke-ReadGraph {
    param([Parameter(Mandatory)][string]$Uri)
    $parsed = [uri]$Uri
    if (-not $parsed.IsAbsoluteUri -or $parsed.Scheme -ne 'https' -or $parsed.Host -ne 'graph.microsoft.com' -or -not $parsed.IsDefaultPort -or $parsed.UserInfo -or $parsed.Fragment -or $parsed.AbsolutePath -notmatch '^/(v1\.0|beta)/') {
        throw 'Rejected Graph URI'
    }
    # The Graph SDK has built-in retry handling. No automatic fallback to broader permissions.
    Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType Hashtable -ErrorAction Stop
}
function Get-GraphCollection {
    param([Parameter(Mandatory)][string]$Path, [ValidateSet('beta', 'v1.0')][string]$Version = 'beta')
    $uri = "https://graph.microsoft.com/$Version/$Path"
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $items = [System.Collections.Generic.List[object]]::new()
    do {
        if (-not $seen.Add($uri) -or $seen.Count -gt 10000) {
            throw 'Pagination loop or safety limit exceeded'
        }
        if (-not $uri.StartsWith("https://graph.microsoft.com/$Version/", [StringComparison]::Ordinal)) {
            throw 'Unexpected pagination endpoint'
        }
        $response = Invoke-ReadGraph -Uri $uri
        if (-not $response.ContainsKey('value') -or $null -eq $response.value) {
            throw 'Expected a collection response'
        }
        foreach ($item in $response.value) {
            $items.Add($item)
        }
        $uri = $response['@odata.nextLink']
    } while ($uri)
    # Buffer pages so an incomplete collection is never returned as complete.
    $items.ToArray()
}
