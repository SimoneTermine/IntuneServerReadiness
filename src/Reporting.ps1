. "$PSScriptRoot/Privacy.ps1"
function Protect-CsvCell {
    param($Value)
    if ($Value -is [array]) { $Value=$Value -join '; ' }
    if ($Value -is [string] -and $Value -match '^[\s\x00-\x1f]*[=+@-]|^[\t\r\n]') { return "'$Value" }
    return $Value
}
function Export-SafeCsv {
    param($Rows,[string]$Path,[string[]]$Columns)
    $safe = foreach($r in $Rows) {
        $o=[ordered]@{}
        foreach($c in $Columns){ $o[$c]=Protect-CsvCell $r.$c }
        [pscustomobject]$o
    }
    if ($null -eq $safe) { Set-Content -LiteralPath $Path -Value (($Columns | ForEach-Object {'"'+($_ -replace '"','""')+'"'}) -join ',') -Encoding utf8BOM }
    else { $safe | Export-Csv -LiteralPath $Path -Encoding utf8BOM }
}
function ConvertTo-SafeTable {
    param($Rows,[string[]]$Columns)
    $b=[System.Text.StringBuilder]::new()
    [void]$b.Append('<div class="scroll"><table><thead><tr>')
    foreach($c in $Columns){ [void]$b.Append('<th>'+[System.Net.WebUtility]::HtmlEncode($c)+'</th>') }
    [void]$b.Append('</tr></thead><tbody>')
    foreach($r in $Rows){ [void]$b.Append('<tr>'); foreach($c in $Columns){ [void]$b.Append('<td>'+[System.Net.WebUtility]::HtmlEncode([string]$r.$c)+'</td>') }; [void]$b.Append('</tr>') }
    [void]$b.Append('</tbody></table></div>'); $b.ToString()
}
function Write-ReadinessReport {
    param([string]$Path,[string]$TenantId,$Rows,$Coverage,$Enrollment,$Rbac,$Evidence)
    if(-not $Evidence){$Evidence=[ordered]@{SchemaVersion='0.4';GeneratedUtc=[datetime]::UtcNow.ToString('o');Assignments=@($Rows);Coverage=@($Coverage);Enrollment=@($Enrollment);RoleAssignments=@($Rbac)}}
    $Evidence=Remove-TenantIdentifiers ($Evidence | ConvertTo-Json -Depth 100 | ConvertFrom-Json -AsHashtable -Depth 100) -KnownTenantIds @($TenantId)
    $template=Get-Content -LiteralPath "$PSScriptRoot/../templates/Report.html" -Raw
    # Encode JSON as base64 so no tenant-controlled value can terminate an HTML element.
    $payload=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($Evidence | ConvertTo-Json -Depth 100 -Compress)))
    $template.Replace('__EVIDENCE_BASE64__',$payload) | Set-Content -LiteralPath $Path -Encoding utf8
}
