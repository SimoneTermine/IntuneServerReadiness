@{
    IncludeRules = @(
        'PSAvoidTrailingWhitespace'
        'PSAvoidSemicolonsAsLineTerminators'
    )
    Rules = @{
        PSAvoidTrailingWhitespace = @{ Enable = $true }
        PSAvoidSemicolonsAsLineTerminators = @{ Enable = $true }
    }
}
