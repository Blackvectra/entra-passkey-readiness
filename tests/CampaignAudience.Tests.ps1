#Requires -Version 7.4
#Requires -Modules Pester

# Covers Get-EntraPasskeyCampaignAudience.ps1: who counts as an active user for the passkey
# registration campaign, and that everyone else is accounted for with a reason.
#
# The decision rules are unit-tested; the whole script is also run once against a stub
# Graph module in a child process, so the Execution section -- reconciliation, break-glass
# resolution, the refusal to run without sign-in activity -- is exercised, not just read.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:AudienceScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'Get-EntraPasskeyCampaignAudience.ps1'
    . (Import-ScriptFunction -Path $script:AudienceScript -Name @(
            'Get-PropertyValue', 'ConvertTo-UtcTimestamp', 'Get-CampaignAudienceDecision', 'Get-MethodMatch', 'Test-ExternalUser'))

    $script:Cutoff = [datetime]::SpecifyKind([datetime]'2026-11-10T00:00:00', [System.DateTimeKind]::Utc)
    $script:NoBreakGlass = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    function New-TestUser {
        param(
            [string]$Id = 'u-1', [string]$Upn = 'pat@contoso-example.com', [string]$UserType = 'Member',
            [bool]$Enabled = $true, [object[]]$Licenses = @([PSCustomObject]@{ skuId = 'sku' }),
            [object]$LastSuccess = '2026-12-01T09:00:00Z', [object]$LastInteractive = '2026-12-01T09:00:00Z',
            [switch]$NoActivity,
            [object[]]$Identities, [string]$ExternalUserState
        )
        $user = [ordered]@{ id = $Id; userPrincipalName = $Upn; userType = $UserType; accountEnabled = $Enabled; assignedLicenses = $Licenses }
        if ($PSBoundParameters.ContainsKey('Identities')) { $user.identities = $Identities }
        if ($ExternalUserState) { $user.externalUserState = $ExternalUserState }
        if (-not $NoActivity) {
            $user.signInActivity = [PSCustomObject]@{ lastSuccessfulSignInDateTime = $LastSuccess; lastSignInDateTime = $LastInteractive }
        }
        [PSCustomObject]$user
    }
}

Describe 'Get-CampaignAudienceDecision' {

    It 'includes an enabled, licensed member who signed in within the window' {
        $d = Get-CampaignAudienceDecision -User (New-TestUser) -CutoffUtc $script:Cutoff -BreakGlassIds $script:NoBreakGlass
        $d.Included | Should -BeTrue
        $d.Reasons | Should -BeNullOrEmpty
        $d.InteractiveSignInInWindow | Should -BeTrue
    }

    It 'excludes for <Case> with reason <Reason>' -TestCases @(
        @{ Case = 'a guest'; Reason = 'NotMember (Guest)'; Params = @{ UserType = 'Guest' } }
        @{ Case = 'a missing userType'; Reason = 'NotMember (userType not returned)'; Params = @{ UserType = '' } }
        @{ Case = 'a disabled account'; Reason = 'Disabled'; Params = @{ Enabled = $false } }
        @{ Case = 'no license'; Reason = 'Unlicensed'; Params = @{ Licenses = @() } }
        @{ Case = 'no sign-in recorded'; Reason = 'NoSuccessfulSignInRecorded'; Params = @{ NoActivity = $true } }
        @{ Case = 'a stale sign-in'; Reason = 'NoSuccessfulSignInInWindow'; Params = @{ LastSuccess = '2026-10-01T00:00:00Z' } }
        # A B2B member: userType Member, credentials from another tenant.
        @{ Case = 'an external member'; Reason = 'External (cannot register a passkey in this tenant)'
            Params = @{ Identities = @([PSCustomObject]@{ signInType = 'federated'; issuer = 'ExternalAzureAD' }) } }
        @{ Case = 'a pending B2B invitee'; Reason = 'External (cannot register a passkey in this tenant)'
            Params = @{ ExternalUserState = 'PendingAcceptance' } }
    ) {
        param($Case, $Reason, $Params)
        $null = $Case
        $d = Get-CampaignAudienceDecision -User (New-TestUser @Params) -CutoffUtc $script:Cutoff -BreakGlassIds $script:NoBreakGlass
        $d.Included | Should -BeFalse
        $d.Reasons | Should -BeExactly $Reason
    }

    It 'keeps a member whose identities say the tenant issued the credentials' {
        $user = New-TestUser -Identities @([PSCustomObject]@{ signInType = 'userPrincipalName'; issuer = 'contoso-example.com' })
        (Get-CampaignAudienceDecision -User $user -CutoffUtc $script:Cutoff -BreakGlassIds $script:NoBreakGlass).Included | Should -BeTrue
    }

    It 'keeps a member whose identities were not returned, as the assessment reads them: internal' {
        # Unknown is kept, the existing direction for this script: a nudge an external user
        # cannot complete costs nothing, an internal user dropped from the campaign does.
        (Get-CampaignAudienceDecision -User (New-TestUser) -CutoffUtc $script:Cutoff -BreakGlassIds $script:NoBreakGlass).Included | Should -BeTrue
    }

    It 'gives a guest from another tenant both reasons' {
        $user = New-TestUser -UserType 'Guest' -ExternalUserState 'Accepted'
        (Get-CampaignAudienceDecision -User $user -CutoffUtc $script:Cutoff -BreakGlassIds $script:NoBreakGlass).Reasons |
            Should -BeExactly 'NotMember (Guest); External (cannot register a passkey in this tenant)'
    }

    It 'does not count a failed sign-in attempt as activity' {
        # lastSignInDateTime records attempts; only the successful stamp decides.
        $user = New-TestUser -LastSuccess '2026-09-01T00:00:00Z' -LastInteractive '2026-12-09T00:00:00Z'
        (Get-CampaignAudienceDecision -User $user -CutoffUtc $script:Cutoff -BreakGlassIds $script:NoBreakGlass).Included | Should -BeFalse
    }

    It 'treats a sign-in exactly at the cutoff as inside the window' {
        $user = New-TestUser -LastSuccess '2026-11-10T00:00:00Z'
        (Get-CampaignAudienceDecision -User $user -CutoffUtc $script:Cutoff -BreakGlassIds $script:NoBreakGlass).Included | Should -BeTrue
    }

    It 'reads a DateTime the JSON parser already converted, in any Kind, as the same instant' {
        $local = ([datetime]::SpecifyKind([datetime]'2026-11-10T00:00:00', [System.DateTimeKind]::Utc)).ToLocalTime()
        (ConvertTo-UtcTimestamp $local) | Should -Be $script:Cutoff
        (ConvertTo-UtcTimestamp '2026-11-10T00:00:00Z') | Should -Be $script:Cutoff
        (ConvertTo-UtcTimestamp 'not a date') | Should -BeNullOrEmpty
    }

    It 'keeps an account that only signs in silently, flagged rather than dropped' {
        $user = New-TestUser -LastInteractive '2026-01-01T00:00:00Z'
        $d = Get-CampaignAudienceDecision -User $user -CutoffUtc $script:Cutoff -BreakGlassIds $script:NoBreakGlass
        $d.Included | Should -BeTrue
        $d.InteractiveSignInInWindow | Should -BeFalse
    }

    It 'excludes a break-glass account by object ID even though it is otherwise active' {
        $ids = [System.Collections.Generic.HashSet[string]]::new([string[]]@('U-BG'), [System.StringComparer]::OrdinalIgnoreCase)
        $d = Get-CampaignAudienceDecision -User (New-TestUser -Id 'u-bg') -CutoffUtc $script:Cutoff -BreakGlassIds $ids
        $d.Included | Should -BeFalse
        $d.Reasons | Should -BeExactly 'BreakGlass'
    }

    It 'excludes by exact UPN, case-insensitively, and by pattern' {
        (Get-CampaignAudienceDecision -User (New-TestUser -Upn 'Front.Desk@contoso-example.com') -CutoffUtc $script:Cutoff `
            -BreakGlassIds $script:NoBreakGlass -ExcludeUpn 'front.desk@contoso-example.com').Reasons | Should -BeExactly 'ExcludedByName'
        (Get-CampaignAudienceDecision -User (New-TestUser -Upn 'svc-backup@contoso-example.com') -CutoffUtc $script:Cutoff `
            -BreakGlassIds $script:NoBreakGlass -ExcludeUpnPattern '^svc-').Reasons | Should -BeExactly 'ExcludedByPattern (^svc-)'
    }

    It 'lists every reason that applies, not only the first' {
        $user = New-TestUser -Enabled $false -Licenses @() -NoActivity
        (Get-CampaignAudienceDecision -User $user -CutoffUtc $script:Cutoff -BreakGlassIds $script:NoBreakGlass).Reasons |
            Should -BeExactly 'Disabled; Unlicensed; NoSuccessfulSignInRecorded'
    }
}

Describe 'The audience classifies methods exactly as the assessment does' {

    It 'carries the assessment''s <Name> list unchanged' -TestCases @(
        @{ Name = 'phoneMethods'; Key = 'PhoneMethods' }
        @{ Name = 'passkeyMethods'; Key = 'PasskeyMethods' }
    ) {
        param($Name, $Key)
        $assessment = Get-MethodListsFromScript -Path (Get-AssessmentScriptPath)
        $mine = Get-ScriptArrayVariable -Path $script:AudienceScript -Name $Name
        ($mine | Sort-Object) -join ',' | Should -BeExactly (($assessment.$Key | Sort-Object) -join ',')
    }

    It 'decides who is external with the assessment''s Test-ExternalUser, unchanged' {
        # Both scripts must agree on who is external: the assessment holds the same people
        # out of its campaign exports.
        $normalize = { param($t) (($t -split "`n") | ForEach-Object { $_.TrimEnd() -replace '^\s+', '' }) -join "`n" }
        (& $normalize (Import-ScriptFunction -Path $script:AudienceScript -Name 'Test-ExternalUser').ToString()) |
            Should -Be (& $normalize (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name 'Test-ExternalUser').ToString())
    }

    It 'never counts Windows Hello or passwordless phone sign-in as a passkey' {
        $passkeys = Get-ScriptArrayVariable -Path $script:AudienceScript -Name 'passkeyMethods'
        Get-MethodMatch -Registered @('windowsHelloForBusiness', 'microsoftAuthenticatorPasswordless', 'passKeySynced') -List $passkeys |
            Should -BeExactly 'passKeySynced'
    }
}

Describe 'Get-EntraPasskeyCampaignAudience.ps1 against a stubbed tenant' {

    BeforeAll {
        $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "audience-$(New-Guid)"
        $moduleDir = Join-Path $script:Root 'Modules/Microsoft.Graph.Authentication'
        New-Item -ItemType Directory -Path $moduleDir -Force | Out-Null
        $script:Log = Join-Path $script:Root 'requests.log'

        @"
`$script:Connected = `$null
function Connect-MgGraph { param([string[]]`$Scopes, [string]`$TenantId, [switch]`$NoWelcome) `$script:Connected = `$Scopes }
function Get-MgContext {
    if (-not `$script:Connected) { return `$null }
    [PSCustomObject]@{ TenantId = 'c0ffee00-1111-4222-8333-444455556666'; Account = 'analyst@contoso-example.com'; Scopes = `$script:Connected }
}
function Invoke-MgGraphRequest {
    param([string]`$Method, [string]`$Uri, [string]`$OutputType, [Parameter(ValueFromRemainingArguments)]`$Rest)
    Add-Content -LiteralPath '$script:Log' -Value "`$Method `$Uri"
    `$recent = '2026-12-08T10:00:00Z'; `$stale = '2026-06-01T10:00:00Z'
    `$lic = @([PSCustomObject]@{ skuId = 'bp' })
    `$act = { param(`$s, `$i) [PSCustomObject]@{ lastSuccessfulSignInDateTime = `$s; lastSignInDateTime = `$i } }
    if (`$Uri -match '/users/bg01%40contoso-example.com') { return [PSCustomObject]@{ id = 'u-bg'; userPrincipalName = 'bg01@contoso-example.com' } }
    if (`$Uri -match '/users\?') {
        return [PSCustomObject]@{ value = @(
            [PSCustomObject]@{ id='u-ann'; userPrincipalName='ann@contoso-example.com'; displayName='Ann'; userType='Member'; accountEnabled=`$true; assignedLicenses=`$lic; onPremisesSyncEnabled=`$true; signInActivity=(& `$act `$recent `$recent) }
            [PSCustomObject]@{ id='u-ben'; userPrincipalName='ben@contoso-example.com'; displayName='=HYPERLINK("x")'; userType='Member'; accountEnabled=`$true; assignedLicenses=`$lic; signInActivity=(& `$act `$recent `$stale) }
            [PSCustomObject]@{ id='u-bg'; userPrincipalName='bg01@contoso-example.com'; displayName='Break Glass'; userType='Member'; accountEnabled=`$true; assignedLicenses=`$lic; signInActivity=(& `$act `$recent `$recent) }
            [PSCustomObject]@{ id='u-gst'; userPrincipalName='guest_ext#EXT#@contoso-example.com'; displayName='Guest'; userType='Guest'; accountEnabled=`$true; assignedLicenses=@(); signInActivity=(& `$act `$recent `$recent) }
            [PSCustomObject]@{ id='u-shr'; userPrincipalName='frontdesk@contoso-example.com'; displayName='Front Desk'; userType='Member'; accountEnabled=`$false; assignedLicenses=@() }
            [PSCustomObject]@{ id='u-old'; userPrincipalName='leaver@contoso-example.com'; displayName='Leaver'; userType='Member'; accountEnabled=`$true; assignedLicenses=`$lic; signInActivity=(& `$act `$stale `$stale) }
            [PSCustomObject]@{ id='u-svc'; userPrincipalName='svc-scan@contoso-example.com'; displayName='Scanner'; userType='Member'; accountEnabled=`$true; assignedLicenses=`$lic; signInActivity=(& `$act `$recent `$recent) }
            [PSCustomObject]@{ id='u-b2b'; userPrincipalName='kim_fabrikam-example.com#EXT#@contoso-example.com'; displayName='Kim'; userType='Member'; accountEnabled=`$true; assignedLicenses=`$lic; identities=@([PSCustomObject]@{ signInType='federated'; issuer='ExternalAzureAD' }); externalUserState='Accepted'; signInActivity=(& `$act `$recent `$recent) }
        ) }
    }
    if (`$Uri -match 'userRegistrationDetails') {
        return [PSCustomObject]@{ value = @(
            [PSCustomObject]@{ id='u-ann'; isAdmin=`$false; methodsRegistered=@('passKeySynced','mobilePhone','windowsHelloForBusiness') }
        ) }
    }
    throw "Stub Graph has no answer for `$Uri"
}
"@ | Set-Content -LiteralPath (Join-Path $moduleDir 'Microsoft.Graph.Authentication.psm1')
        @"
@{ ModuleVersion = '2.0.0'; RootModule = 'Microsoft.Graph.Authentication.psm1'; FunctionsToExport = '*' }
"@ | Set-Content -LiteralPath (Join-Path $moduleDir 'Microsoft.Graph.Authentication.psd1')

        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }
        $script:CsvPath = Join-Path $script:Root 'out/audience.csv'
        $summaryPath = Join-Path $script:Root 'summary.json'
        $stderr = Join-Path $script:Root 'stderr.txt'
        $command = @"
`$env:PSModulePath = '$(Join-Path $script:Root 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$summary = & '$script:AudienceScript' -TenantId 'c0ffee00-1111-4222-8333-444455556666' -BreakGlassUpn 'bg01@contoso-example.com' ``
    -ExcludeUpnPattern '^svc-' -OutputPath '$script:CsvPath' -Now ([datetime]'2026-12-10T12:00:00Z') -SkipAclHardening
`$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath '$summaryPath'
"@
        $process = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
            -RedirectStandardOutput (Join-Path $script:Root 'stdout.txt') -RedirectStandardError $stderr `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $command)
        $script:ExitCode = $process.ExitCode
        $script:StdErr = if (Test-Path $stderr) { Get-Content -LiteralPath $stderr -Raw } else { '' }
        $script:Summary = if (Test-Path $summaryPath) { Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json } else { $null }
        $script:Audience = if (Test-Path $script:CsvPath) { @(Import-Csv -LiteralPath $script:CsvPath) } else { @() }
        $excludedPath = Join-Path $script:Root 'out/audience_Excluded.csv'
        $script:Excluded = if (Test-Path $excludedPath) { @(Import-Csv -LiteralPath $excludedPath) } else { @() }
    }

    AfterAll { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }

    It 'completes' {
        $script:ExitCode | Should -Be 0 -Because $script:StdErr
    }

    It 'puts only the two active people in the audience' {
        @($script:Audience.UserId | Sort-Object) | Should -Be @('u-ann', 'u-ben')
    }

    It 'reconciles: every account read is in exactly one of the two files' {
        ($script:Audience.Count + $script:Excluded.Count) | Should -Be $script:Summary.DirectoryAccounts
        $script:Summary.AudienceCount | Should -Be 2
    }

    It 'excludes an active, licensed B2B member as external, with the reason on the excluded list' {
        ($script:Excluded | Where-Object UserId -eq 'u-b2b').ExclusionReasons | Should -BeExactly 'External (cannot register a passkey in this tenant)'
        $script:Summary.ExclusionReasonCounts.External | Should -Be 1
    }

    It 'reads the identity fields in the one users request, with no new call' {
        $usersReads = @(Get-Content -LiteralPath $script:Log | Where-Object { $_ -match '/users\?' })
        $usersReads.Count | Should -Be 1
        $usersReads[0] | Should -Match 'identities'
        $usersReads[0] | Should -Match 'externalUserState'
    }

    It 'gives every excluded account a reason, break-glass included' {
        ($script:Excluded | Where-Object UserId -eq 'u-bg').ExclusionReasons | Should -BeExactly 'BreakGlass'
        ($script:Excluded | Where-Object UserId -eq 'u-svc').ExclusionReasons | Should -Match '^ExcludedByPattern'
        @($script:Excluded | Where-Object { -not $_.ExclusionReasons }).Count | Should -Be 0
    }

    It 'shows registered passkeys and phones, and says when a user has no report row' {
        $ann = $script:Audience | Where-Object UserId -eq 'u-ann'
        $ann.PasskeyMethods | Should -BeExactly 'passKeySynced'
        $ann.PhoneMethods | Should -BeExactly 'mobilePhone'
        ($script:Audience | Where-Object UserId -eq 'u-ben').PasskeyMethods | Should -BeExactly '(no row in registration report)'
    }

    It 'flags an active account with no interactive sign-in in the window' {
        ($script:Audience | Where-Object UserId -eq 'u-ben').InteractiveSignInInWindow | Should -Be 'No'
    }

    It 'neutralizes a formula in a display name' {
        ($script:Audience | Where-Object UserId -eq 'u-ben').DisplayName | Should -BeExactly '''=HYPERLINK("x")'
    }

    It 'only reads' {
        @(Get-Content -LiteralPath $script:Log | Where-Object { $_ -notmatch '^GET ' }) | Should -BeNullOrEmpty
    }
}
