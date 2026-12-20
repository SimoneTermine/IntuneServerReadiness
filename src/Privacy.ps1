# Always remove tenant identifiers before any artifact is written.
function Get-TenantIdentifiers {
    param($Value)
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($k in $Value.Keys) {
            if ([string]$k -match '^(tenantId|tenantIdentifier|directoryId|aadTenantId|azureAdTenantId|tenant|tenantIds|directoryIds)$' ) {
                foreach ($candidate in @($Value[$k])) {
                    if ($candidate -is [string]) {
                        $g = [guid]::Empty
                        if ([guid]::TryParse($candidate, [ref]$g) -and $g -ne [guid]::Empty) {
                            $g.ToString()
                        }
                    }
                }
            }
            Get-TenantIdentifiers $Value[$k]
        }
    }
    elseif ($Value -is [array]) {
        foreach ($item in $Value) {
            Get-TenantIdentifiers $item
        }
    }
}
function Remove-TenantIdentifiers {
    param([System.Collections.IDictionary]$Evidence, [string[]]$KnownTenantIds = @())
    $ids = @($KnownTenantIds) + @(Get-TenantIdentifiers $Evidence)
    $patterns = @(foreach ($id in $ids) {
            $g = [guid]::Empty
            if ([guid]::TryParse([string]$id, [ref]$g) -and $g -ne [guid]::Empty) {
                [regex]::Escape($g.ToString())
                [regex]::Escape($g.ToString('N'))
            }
        }) | Sort-Object -Unique
    function CleanText([string]$Text) {
        foreach ($p in $patterns) {
            $Text = [regex]::Replace($Text, $p, '[redacted]', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        }
        return $Text
    }
    function CleanValue($Value) {
        if ($null -eq $Value) {
            return $null
        }
        if ($Value -is [System.Collections.IDictionary]) {
            $out = [ordered]@{}
            foreach ($key in $Value.Keys) {
                if ([string]$key -match '^(tenantId|tenantIdentifier|directoryId|aadTenantId|azureAdTenantId|tenant|tenantIds|directoryIds|error|errorMessage|exception|stackTrace|requestUrl|responseBody|@odata\.context|@odata\.nextLink|@odata\.deltaLink|authorization|accessToken|refreshToken|clientSecret)$') {
                    continue
                }
                $out[(CleanText ([string]$key))] = CleanValue $Value[$key]
            }
            return $out
        }
        if ($Value -is [array]) {
            $a = @(foreach ($item in $Value) {
                    CleanValue $item
                })
            return , $a
        }
        if ($Value -is [string]) {
            return (CleanText $Value)
        }
        return $Value
    }
    $clean = CleanValue $Evidence
    $json = $clean | ConvertTo-Json -Depth 100 -Compress
    foreach ($p in $patterns) {
        if ($json -match $p) {
            throw 'Privacy validation failed; no report was written.'
        }
    }
    return $clean
}
