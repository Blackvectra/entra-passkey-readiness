#Requires -Version 7.4
#Requires -Modules Pester

# Covers Set-EntraPasskeyCampaign.ps1, the one script here that writes to a tenant
# (docs/adr/0003-passkey-campaign-writes.md).
#
# What has to hold, and what each block below proves:
#   - a preview signs in without write scopes and sends nothing but GET;
#   - every write sits behind -Apply and ShouldProcess, checked in the source;
#   - the campaign body keeps existing targets, excludes break-glass, targets fido2;
#   - the campaign step is skipped when the passkey policy would make the nudge a no-op;
#   - a break-glass account in the audience stops the run before anything is written.
# The script is run against a stub Graph module in a child process; it contacts nothing.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:CampaignScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'Set-EntraPasskeyCampaign.ps1'
    . (Import-ScriptFunction -Path $script:CampaignScript -Name @(
            'Get-PropertyValue', 'Get-CampaignMemberPlan', 'Split-IntoBatch', 'ConvertTo-GroupMailNickname',
            'Test-CampaignGroupUsable', 'Get-PasskeyPolicyReadiness', 'New-CampaignRegistrationEnforcement', 'Test-CampaignApplied'))

    function ConvertTo-TestObject { param($Value) $Value | ConvertTo-Json -Depth 10 | ConvertFrom-Json }
}

Describe 'New-CampaignRegistrationEnforcement' {

    BeforeAll {
        $script:Current = ConvertTo-TestObject @{
            state          = 'default'
            snoozeDurationInDays = 1
            includeTargets = @(@{ id = 'all_users'; targetType = 'group'; targetedAuthenticationMethod = 'microsoftAuthenticator' })
            excludeTargets = @(@{ id = 'g-pilot-out'; targetType = 'group' })
        }
    }

    It 'adds the group as a fido2 target and keeps existing targets, moved to fido2' {
        $plan = New-CampaignRegistrationEnforcement -CurrentCampaign $script:Current -GroupId 'g-camp' -BreakGlassIds @('u-bg')
        $campaign = $plan.Body.registrationEnforcement.authenticationMethodsRegistrationCampaign
        $campaign.state | Should -Be 'enabled'
        @($campaign.includeTargets.id) | Should -Be @('all_users', 'g-camp')
        @($campaign.includeTargets.targetedAuthenticationMethod | Sort-Object -Unique) | Should -Be @('fido2')
        $plan.Notes -join ' ' | Should -Match "moves from 'microsoftAuthenticator' to 'fido2'"
        $plan.Notes -join ' ' | Should -Match 'already includes All users'
    }

    It 'keeps existing excludes and excludes each break-glass account by user target' {
        $campaign = (New-CampaignRegistrationEnforcement -CurrentCampaign $script:Current -GroupId 'g-camp' -BreakGlassIds @('u-bg', 'u-bg2')).Body.registrationEnforcement.authenticationMethodsRegistrationCampaign
        @($campaign.excludeTargets | ForEach-Object { "$($_.id)/$($_.targetType)" }) | Should -Be @('g-pilot-out/group', 'u-bg/user', 'u-bg2/user')
    }

    It 'replaces include targets only when asked, and says so' {
        $plan = New-CampaignRegistrationEnforcement -CurrentCampaign $script:Current -GroupId 'g-camp' -BreakGlassIds @() -ReplaceIncludeTargets
        @($plan.Body.registrationEnforcement.authenticationMethodsRegistrationCampaign.includeTargets.id) | Should -Be @('g-camp')
        $plan.Notes -join ' ' | Should -Match 'all_users is removed'
    }

    It 'does not add the group twice or an existing exclude twice' {
        $current = ConvertTo-TestObject @{ state = 'enabled'; includeTargets = @(@{ id = 'g-camp'; targetType = 'group'; targetedAuthenticationMethod = 'fido2' }); excludeTargets = @(@{ id = 'u-bg'; targetType = 'user' }) }
        $campaign = (New-CampaignRegistrationEnforcement -CurrentCampaign $current -GroupId 'g-camp' -BreakGlassIds @('u-bg')).Body.registrationEnforcement.authenticationMethodsRegistrationCampaign
        @($campaign.includeTargets).Count | Should -Be 1
        @($campaign.excludeTargets).Count | Should -Be 1
    }

    It 'sends snooze settings as given, unlimited snoozes by default' {
        $campaign = (New-CampaignRegistrationEnforcement -CurrentCampaign $null -GroupId 'g' -BreakGlassIds @() -SnoozeDays 3).Body.registrationEnforcement.authenticationMethodsRegistrationCampaign
        $campaign.snoozeDurationInDays | Should -Be 3
        $campaign.enforceRegistrationAfterAllowedSnoozes | Should -BeFalse
        (New-CampaignRegistrationEnforcement -CurrentCampaign $null -GroupId 'g' -BreakGlassIds @() -LimitSnoozes).Body.registrationEnforcement.authenticationMethodsRegistrationCampaign.enforceRegistrationAfterAllowedSnoozes | Should -BeTrue
    }

    It 'is recognized as applied only with the group targeted for fido2 and every break-glass excluded' {
        $campaign = ConvertTo-TestObject (New-CampaignRegistrationEnforcement -CurrentCampaign $null -GroupId 'g' -BreakGlassIds @('u-bg')).Body.registrationEnforcement.authenticationMethodsRegistrationCampaign
        Test-CampaignApplied -Campaign $campaign -GroupId 'g' -BreakGlassIds @('u-bg') | Should -BeTrue
        Test-CampaignApplied -Campaign $campaign -GroupId 'g' -BreakGlassIds @('u-bg', 'u-other') | Should -BeFalse
        Test-CampaignApplied -Campaign $campaign -GroupId 'other' -BreakGlassIds @() | Should -BeFalse
    }

    It 'blocks, and does not count as applied, when the campaign group is also excluded (exclusions win)' {
        $current = ConvertTo-TestObject @{ state = 'enabled'; includeTargets = @(); excludeTargets = @(@{ id = 'g-camp'; targetType = 'group' }) }
        $plan = New-CampaignRegistrationEnforcement -CurrentCampaign $current -GroupId 'g-camp' -BreakGlassIds @()
        @($plan.Blockers).Count | Should -Be 1
        $plan.Blockers[0] | Should -Match 'exclusions override inclusions'
        @($plan.Body.registrationEnforcement.authenticationMethodsRegistrationCampaign.excludeTargets.id) | Should -Be @('g-camp')
        Test-CampaignApplied -Campaign (ConvertTo-TestObject $plan.Body.registrationEnforcement.authenticationMethodsRegistrationCampaign) -GroupId 'g-camp' -BreakGlassIds @() | Should -BeFalse
        @((New-CampaignRegistrationEnforcement -CurrentCampaign $script:Current -GroupId 'g-camp' -BreakGlassIds @()).Blockers) | Should -BeNullOrEmpty
    }
}

Describe 'Group membership planning' {

    It 'adds only who is missing, and reports members outside the audience without removing them' {
        $plan = Get-CampaignMemberPlan -AudienceIds @('a', 'b', 'c') -CurrentMemberIds @('B', 'z') -BreakGlassIds @()
        $plan.ToAdd | Should -Be @('a', 'c')
        $plan.AlreadyMembers | Should -Be @('b')
        $plan.NotInAudience | Should -Be @('z')
    }

    It 'refuses an audience that contains a break-glass account' {
        { Get-CampaignMemberPlan -AudienceIds @('a', 'u-bg') -CurrentMemberIds @() -BreakGlassIds @('U-BG') } | Should -Throw '*break-glass*'
    }

    It 'splits additions into batches of at most 20' {
        $batches = @(Split-IntoBatch -Item @(1..45 | ForEach-Object { "id$_" }) -Size 20)
        $batches.Count | Should -Be 3
        @($batches | ForEach-Object { $_.Count }) | Should -Be @(20, 20, 5)
        @(Split-IntoBatch -Item @('only') -Size 20)[0] | Should -Be @('only')
    }

    It 'makes a mail nickname Graph accepts' {
        ConvertTo-GroupMailNickname -Name 'Passkey Registration Campaign' | Should -BeExactly 'PasskeyRegistrationCampaign'
        ConvertTo-GroupMailNickname -Name '!!!' | Should -BeExactly 'passkeycampaign'
        (ConvertTo-GroupMailNickname -Name ('x' * 100)).Length | Should -Be 64
    }

    It 'refuses a group whose membership is not an ordinary cloud assignment: <Case>' -TestCases @(
        @{ Case = 'dynamic'; Group = @{ securityEnabled = $true; membershipRule = 'user.department -eq "x"' } }
        @{ Case = 'synced'; Group = @{ securityEnabled = $true; onPremisesSyncEnabled = $true } }
        @{ Case = 'role-assignable'; Group = @{ securityEnabled = $true; isAssignableToRole = $true } }
        @{ Case = 'Microsoft 365'; Group = @{ securityEnabled = $false; mailEnabled = $true } }
    ) {
        param($Case, $Group)
        $null = $Case
        @(Test-CampaignGroupUsable -Group ([PSCustomObject]$Group)).Count | Should -BeGreaterThan 0
    }

    It 'accepts an assigned cloud security group' {
        @(Test-CampaignGroupUsable -Group ([PSCustomObject]@{ securityEnabled = $true; mailEnabled = $false })).Count | Should -Be 0
    }
}

Describe 'Get-PasskeyPolicyReadiness' {

    It 'is ready when passkeys are enabled for All users with self-service setup, and reports the profiles' {
        $fido2 = ConvertTo-TestObject @{
            state = 'enabled'; isSelfServiceRegistrationAllowed = $true; excludeTargets = @()
            includeTargets = @(@{ id = 'all_users'; targetType = 'group'; allowedPasskeyProfiles = @('p-default') })
            passkeyProfiles = @(
                @{ id = 'p-default'; name = 'Default passkey profile'; passkeyTypes = 'deviceBound,synced'; attestationEnforcement = 'disabled'; keyRestrictions = @{ isEnforced = $false } }
                @{ id = 'p-other'; name = 'Admins'; passkeyTypes = 'deviceBound'; attestationEnforcement = 'registrationOnly'; keyRestrictions = @{ isEnforced = $true; enforcementType = 'allow'; aaGuids = @('a', 'b') } }
            )
        }
        $r = Get-PasskeyPolicyReadiness -Fido2 $fido2 -GroupId 'g'
        $r.Blockers | Should -BeNullOrEmpty
        $r.Coverage | Should -Be 'AllUsers'
        ($r.Profiles | Where-Object Name -eq 'Default passkey profile').AppliesToCampaignGroup | Should -BeTrue
        ($r.Profiles | Where-Object Name -eq 'Admins').AppliesToCampaignGroup | Should -BeFalse
        ($r.Profiles | Where-Object Name -eq 'Admins').KeyRestrictions | Should -Be 'allow 2 AAGUID(s)'
    }

    It 'blocks when <Case>' -TestCases @(
        @{ Case = 'passkeys are disabled'; Fido2 = @{ state = 'disabled'; isSelfServiceRegistrationAllowed = $true; includeTargets = @(@{ id = 'all_users' }) } }
        @{ Case = 'self-service setup is off'; Fido2 = @{ state = 'enabled'; isSelfServiceRegistrationAllowed = $false; includeTargets = @(@{ id = 'all_users' }) } }
        @{ Case = 'the group is not targeted'; Fido2 = @{ state = 'enabled'; isSelfServiceRegistrationAllowed = $true; includeTargets = @(@{ id = 'g-someone-else' }) } }
        @{ Case = 'the group is excluded'; Fido2 = @{ state = 'enabled'; isSelfServiceRegistrationAllowed = $true; includeTargets = @(@{ id = 'all_users' }); excludeTargets = @(@{ id = 'g' }) } }
    ) {
        param($Case, $Fido2)
        $null = $Case
        @((Get-PasskeyPolicyReadiness -Fido2 (ConvertTo-TestObject $Fido2) -GroupId 'g').Blockers).Count | Should -BeGreaterThan 0
    }

    It 'blocks, rather than passing, when the policy could not be read' {
        $r = Get-PasskeyPolicyReadiness -Fido2 $null -GroupId 'g'
        $r.Coverage | Should -Be 'Unknown'
        @($r.Blockers).Count | Should -Be 1
    }
}

Describe 'Every write in Set-EntraPasskeyCampaign.ps1 is behind -Apply and ShouldProcess' {

    BeforeAll {
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:CampaignScript, [ref]$null, [ref]$null)
    }

    It 'calls the write functions only from inside a ShouldProcess guard' {
        $calls = @($script:Ast.FindAll({
                    $args[0] -is [System.Management.Automation.Language.CommandAst] -and
                    $args[0].GetCommandName() -in @('Invoke-GraphPost', 'Invoke-GraphPatch')
                }, $true))
        $calls.Count | Should -BeGreaterOrEqual 3
        foreach ($call in $calls) {
            $guarded = $false
            for ($node = $call.Parent; $node; $node = $node.Parent) {
                if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) { break }
                if ($node -is [System.Management.Automation.Language.IfStatementAst] -and
                    @($node.Clauses | Where-Object { $_.Item1.Extent.Text -match '\$PSCmdlet\.ShouldProcess\(' }).Count) { $guarded = $true; break }
            }
            $guarded | Should -BeTrue -Because "line $($call.Extent.StartLineNumber) writes to the tenant"
        }
    }

    It 'returns before the first write unless -Apply was given' {
        $text = Get-Content -LiteralPath $script:CampaignScript -Raw
        $returnAt = $text.IndexOf('if (-not $Apply) {')
        $firstWrite = [regex]::Match($text, '(?m)^\s+\$group = Invoke-GraphPost').Index
        $returnAt | Should -BeGreaterThan 0
        $firstWrite | Should -BeGreaterThan $returnAt
    }

    It 'carries the assessment''s <_> unchanged' -ForEach @('Get-PropertyValue', 'Invoke-GraphGet', 'Get-GraphCollection', 'ConvertTo-ConsoleSafeText', 'Get-SafeFileLabel') {
        $normalize = { param($t) (($t -split "`n") | ForEach-Object { $_.TrimEnd() -replace '^\s+', '' }) -join "`n" }
        $lift = { param($path, $name) (Import-ScriptFunction -Path $path -Name $name).ToString() }
        foreach ($path in @($script:CampaignScript, (Join-Path (Split-Path -Parent $PSScriptRoot) 'Get-EntraPasskeyCampaignAudience.ps1'))) {
            (& $normalize (& $lift $path $_)) | Should -Be (& $normalize (& $lift (Get-AssessmentScriptPath) $_)) -Because "$path must read Graph exactly as the assessment does"
        }
    }

    It 'names the audience file by the same rule as the assessment''s' {
        # A copy, like the helpers above: a campaign audience dated by a different day from
        # the assessment it was cut beside would sit in the folder looking like a later run.
        $normalize = { param($t) (($t -split "`n") | ForEach-Object { $_.TrimEnd() -replace '^\s+', '' }) -join "`n" }
        $audience = Join-Path (Split-Path -Parent $PSScriptRoot) 'Get-EntraPasskeyCampaignAudience.ps1'
        (& $normalize (Import-ScriptFunction -Path $audience -Name 'Get-DefaultOutputPath').ToString()) |
            Should -Be (& $normalize (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name 'Get-DefaultOutputPath').ToString())
    }
}

Describe 'Set-EntraPasskeyCampaign.ps1 against a stubbed tenant' {

    BeforeAll {
        $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "campaign-$(New-Guid)"
        $moduleDir = Join-Path $script:Root 'Modules/Microsoft.Graph.Authentication'
        New-Item -ItemType Directory -Path $moduleDir -Force | Out-Null

        # The stub reads its tenant shape from environment variables so one module serves
        # every scenario: STUB_GROUP_EXISTS, STUB_FIDO2_STATE, STUB_CAMPAIGN_EXCLUDES_GROUP
        # (the existing campaign excludes g-old) and STUB_MEMBER_TIMEOUT (the first member add
        # is applied, then answered 504, as a gateway timeout can). Group membership is kept
        # as state, and adding an existing member is answered 400, as Graph documents. It logs
        # every request and the scopes of every sign-in to STUB_LOG.
        @'
$script:Connected = $null
$script:Campaign = [PSCustomObject]@{
    state = 'default'; snoozeDurationInDays = 1
    includeTargets = @([PSCustomObject]@{ id = 'all_users'; targetType = 'group'; targetedAuthenticationMethod = 'microsoftAuthenticator' })
    excludeTargets = @(if ($env:STUB_CAMPAIGN_EXCLUDES_GROUP -eq '1') { [PSCustomObject]@{ id = 'g-old'; targetType = 'group' } })
}
$script:GroupCreated = $false
$script:Members = @{ 'g-old' = [System.Collections.Generic.List[string]]@('aaaaaaaa-0000-4000-8000-000000000001'); 'g-new' = [System.Collections.Generic.List[string]]::new() }
$script:TimedOut = $false
function New-StubHttpError {
    param([int]$Status, [string]$Message)
    $exception = [System.Exception]::new($Message)
    $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([PSCustomObject]@{ StatusCode = $Status })
    return $exception
}
function Connect-MgGraph {
    param([string[]]$Scopes, [string]$TenantId, [switch]$NoWelcome)
    $script:Connected = $Scopes
    Add-Content -LiteralPath $env:STUB_LOG -Value ("CONNECT " + ($Scopes -join ','))
}
function Get-MgContext {
    if (-not $script:Connected) { return $null }
    [PSCustomObject]@{ TenantId = 'c0ffee00-1111-4222-8333-444455556666'; Account = 'tech@contoso-example.com'; Scopes = $script:Connected }
}
function Invoke-MgGraphRequest {
    param([string]$Method, [string]$Uri, [string]$Body, [string]$ContentType, [string]$OutputType)
    Add-Content -LiteralPath $env:STUB_LOG -Value "$Method $Uri $Body"
    if ($Method -eq 'POST' -and $Uri -match '/groups$') { $script:GroupCreated = $true; return [PSCustomObject]@{ id = 'g-new' } }
    if ($Method -eq 'PATCH' -and $Uri -match '/groups/([^/?]+)$') {
        $members = $script:Members[$Matches[1]]
        $ids = @(($Body | ConvertFrom-Json).'members@odata.bind' | ForEach-Object { ($_ -split '/')[-1].ToLowerInvariant() })
        if (@($ids | Where-Object { $members.Contains($_) }).Count -gt 0) {
            throw (New-StubHttpError -Status 400 -Message 'One or more added object references already exist for the following modified properties: members.')
        }
        foreach ($id in $ids) { $members.Add($id) }
        if ($env:STUB_MEMBER_TIMEOUT -eq '1' -and -not $script:TimedOut) {
            $script:TimedOut = $true
            throw (New-StubHttpError -Status 504 -Message 'Gateway Timeout')
        }
        return $null
    }
    if ($Method -eq 'PATCH' -and $Uri -match '/authenticationMethodsPolicy$') {
        $script:Campaign = ($Body | ConvertFrom-Json).registrationEnforcement.authenticationMethodsRegistrationCampaign
        return $null
    }
    if ($Method -ne 'GET') { throw "Stub Graph has no $Method for $Uri" }
    if ($Uri -match '/users/bg01%40contoso-example.com') { return [PSCustomObject]@{ id = 'bbbbbbbb-0000-4000-8000-0000000000bb' } }
    if ($Uri -match '/groups\?') {
        if ($env:STUB_GROUP_EXISTS -eq '1') { return [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 'g-old'; displayName = 'Passkey Registration Campaign'; securityEnabled = $true; mailEnabled = $false }) } }
        return [PSCustomObject]@{ value = @() }
    }
    if ($Uri -match '/groups/([^/?]+)/members') {
        # Upper case on purpose: the script must compare IDs without regard to case.
        return [PSCustomObject]@{ value = @($script:Members[$Matches[1]] | ForEach-Object { [PSCustomObject]@{ id = $_.ToUpperInvariant() } }) }
    }
    if ($Uri -match '/authenticationMethodConfigurations/fido2') {
        return [PSCustomObject]@{
            state = $env:STUB_FIDO2_STATE; isSelfServiceRegistrationAllowed = $true; excludeTargets = @()
            includeTargets = @([PSCustomObject]@{ id = 'all_users'; targetType = 'group'; allowedPasskeyProfiles = @('p1') })
            passkeyProfiles = @([PSCustomObject]@{ id = 'p1'; name = 'Default passkey profile'; passkeyTypes = 'deviceBound,synced'; attestationEnforcement = 'disabled'; keyRestrictions = [PSCustomObject]@{ isEnforced = $false } })
        }
    }
    if ($Uri -match '/authenticationMethodsPolicy$') { return [PSCustomObject]@{ registrationEnforcement = [PSCustomObject]@{ authenticationMethodsRegistrationCampaign = $script:Campaign } } }
    throw "Stub Graph has no answer for $Uri"
}
'@ | Set-Content -LiteralPath (Join-Path $moduleDir 'Microsoft.Graph.Authentication.psm1')
        "@{ ModuleVersion = '2.0.0'; RootModule = 'Microsoft.Graph.Authentication.psm1'; FunctionsToExport = '*' }" |
            Set-Content -LiteralPath (Join-Path $moduleDir 'Microsoft.Graph.Authentication.psd1')

        $script:Audience = Join-Path $script:Root 'audience.csv'
        @(
            [PSCustomObject]@{ UserId = 'aaaaaaaa-0000-4000-8000-000000000001'; UserPrincipalName = 'ann@contoso-example.com' }
            [PSCustomObject]@{ UserId = 'aaaaaaaa-0000-4000-8000-000000000002'; UserPrincipalName = 'ben@contoso-example.com' }
        ) | Export-Csv -LiteralPath $script:Audience -NoTypeInformation

        function Invoke-CampaignRun {
            param([string]$Name, [string]$Arguments, [hashtable]$Environment = @{}, [string]$AudiencePath = $script:Audience)
            $log = Join-Path $script:Root "$Name.log"
            $out = Join-Path $script:Root $Name
            New-Item -ItemType Directory -Path $out -Force | Out-Null
            $envLines = ($Environment.GetEnumerator() | ForEach-Object { "`$env:$($_.Key) = '$($_.Value)'" }) -join "`n"
            $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
            if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }
            $command = @"
`$env:PSModulePath = '$(Join-Path $script:Root 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$env:STUB_LOG = '$log'
$envLines
& '$script:CampaignScript' -TenantId 'c0ffee00-1111-4222-8333-444455556666' -AudiencePath '$AudiencePath' ``
    -BreakGlassUpn 'bg01@contoso-example.com' -OutputDirectory '$out' -SkipAclHardening $Arguments
"@
            $stderr = Join-Path $script:Root "$Name.err"
            $process = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
                -RedirectStandardOutput (Join-Path $script:Root "$Name.out") -RedirectStandardError $stderr `
                -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $command)
            [PSCustomObject]@{
                ExitCode = $process.ExitCode
                StdErr   = $(if (Test-Path $stderr) { Get-Content -LiteralPath $stderr -Raw } else { '' })
                Log      = $(if (Test-Path $log) { @(Get-Content -LiteralPath $log) } else { @() })
                Plan     = $(Get-ChildItem -LiteralPath $out -Filter '*_CampaignPlan.json' | Select-Object -First 1 | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json })
                Change   = $(Get-ChildItem -LiteralPath $out -Filter '*_CampaignChange.json' | Select-Object -First 1 | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json })
            }
        }

        $script:Preview = Invoke-CampaignRun -Name 'preview' -Arguments '' -Environment @{ STUB_GROUP_EXISTS = '1'; STUB_FIDO2_STATE = 'enabled' }
        $script:Applied = Invoke-CampaignRun -Name 'apply' -Arguments '-Apply -Confirm:$false' -Environment @{ STUB_GROUP_EXISTS = '0'; STUB_FIDO2_STATE = 'enabled' }
        $script:Excluded = Invoke-CampaignRun -Name 'excluded' -Arguments '-Apply -Confirm:$false' -Environment @{ STUB_GROUP_EXISTS = '1'; STUB_FIDO2_STATE = 'enabled'; STUB_CAMPAIGN_EXCLUDES_GROUP = '1' }
        $script:Timeout = Invoke-CampaignRun -Name 'timeout' -Arguments '-Apply -Confirm:$false' -Environment @{ STUB_GROUP_EXISTS = '0'; STUB_FIDO2_STATE = 'enabled'; STUB_MEMBER_TIMEOUT = '1' }
        $script:Blocked = Invoke-CampaignRun -Name 'blocked' -Arguments '-Apply -Confirm:$false' -Environment @{ STUB_GROUP_EXISTS = '1'; STUB_FIDO2_STATE = 'disabled' }

        $script:BadAudience = Join-Path $script:Root 'bad-audience.csv'
        @([PSCustomObject]@{ UserId = 'u-bg' }) | Export-Csv -LiteralPath $script:BadAudience -NoTypeInformation
        $script:BreakGlassAudience = Join-Path $script:Root 'bg-audience.csv'
        @([PSCustomObject]@{ UserId = 'bbbbbbbb-0000-4000-8000-0000000000bb' }) | Export-Csv -LiteralPath $script:BreakGlassAudience -NoTypeInformation
        $script:WithBreakGlass = Invoke-CampaignRun -Name 'withbg' -Arguments '-Apply -Confirm:$false' -AudiencePath $script:BreakGlassAudience -Environment @{ STUB_GROUP_EXISTS = '1'; STUB_FIDO2_STATE = 'enabled' }
        $script:NotGuid = Invoke-CampaignRun -Name 'notguid' -Arguments '-Apply -Confirm:$false' -AudiencePath $script:BadAudience -Environment @{ STUB_GROUP_EXISTS = '1'; STUB_FIDO2_STATE = 'enabled' }
    }

    AfterAll { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }

    Context 'preview (no -Apply)' {
        It 'completes' { $script:Preview.ExitCode | Should -Be 0 -Because $script:Preview.StdErr }

        It 'signs in without any write scope' {
            $connect = @($script:Preview.Log | Where-Object { $_ -like 'CONNECT *' })
            $connect.Count | Should -Be 1
            $connect[0] | Should -Not -Match 'ReadWrite'
        }

        It 'sends nothing but GET' {
            @($script:Preview.Log | Where-Object { $_ -notlike 'CONNECT *' -and $_ -notlike 'GET *' }) | Should -BeNullOrEmpty
        }

        It 'saves a plan that adds only the missing member and keeps the existing campaign target' {
            $script:Preview.Plan.Mode | Should -Be 'Preview'
            $script:Preview.Plan.Group.Action | Should -Be 'Reuse'
            @($script:Preview.Plan.MembersToAdd) | Should -Be @('aaaaaaaa-0000-4000-8000-000000000002')
            @($script:Preview.Plan.CampaignAfter.includeTargets.id) | Should -Be @('all_users', 'g-old')
            @($script:Preview.Plan.CampaignAfter.excludeTargets.id) | Should -Be @('bbbbbbbb-0000-4000-8000-0000000000bb')
        }
    }

    Context '-Apply with a new group' {
        It 'completes' { $script:Applied.ExitCode | Should -Be 0 -Because $script:Applied.StdErr }

        It 'asks for the write scopes only now' {
            @($script:Applied.Log | Where-Object { $_ -like 'CONNECT *' })[0] | Should -Match 'Group\.ReadWrite\.All.*Policy\.ReadWrite\.AuthenticationMethod'
        }

        It 'creates the group, adds both members, then sets the campaign, in that order' {
            $writes = @($script:Applied.Log | Where-Object { $_ -match '^(POST|PATCH) ' })
            $writes.Count | Should -Be 3
            $writes[0] | Should -Match '^POST https://graph.microsoft.com/v1.0/groups '
            $writes[0] | Should -Match '"securityEnabled":true'
            $writes[0] | Should -Match '"mailEnabled":false'
            $writes[1] | Should -Match '^PATCH https://graph.microsoft.com/v1.0/groups/g-new .*000000000001.*000000000002'
            $writes[2] | Should -Match '^PATCH https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy '
            $writes[2] | Should -Match '"targetedAuthenticationMethod":"fido2"'
        }

        It 'verifies the campaign by reading it back and records what it did' {
            $script:Applied.Change.CampaignVerified | Should -BeTrue
            $script:Applied.Change.GroupCreated | Should -BeTrue
            @($script:Applied.Change.MembersAdded).Count | Should -Be 2
            $script:Applied.Change.CampaignBefore.state | Should -Be 'default'
        }
    }

    Context '-Apply while passkeys are disabled' {
        It 'adds the members but leaves the campaign alone, and says why' {
            $script:Blocked.ExitCode | Should -Be 0 -Because $script:Blocked.StdErr
            @($script:Blocked.Log | Where-Object { $_ -match '^PATCH .*/authenticationMethodsPolicy' }) | Should -BeNullOrEmpty
            @($script:Blocked.Log | Where-Object { $_ -match '^PATCH .*/groups/g-old' }).Count | Should -Be 1
            ($script:Blocked.Change.Skipped -join ' ') | Should -Match 'not enabled'
        }
    }

    Context '-Apply when the campaign already excludes the campaign group' {
        It 'leaves the campaign alone and names the exclusion as the blocker' {
            $script:Excluded.ExitCode | Should -Be 0 -Because $script:Excluded.StdErr
            @($script:Excluded.Log | Where-Object { $_ -match '^PATCH .*/authenticationMethodsPolicy' }) | Should -BeNullOrEmpty
            ($script:Excluded.Change.Skipped -join ' ') | Should -Match 'exclude targets'
            $script:Excluded.Change.CampaignVerified | Should -BeFalse
        }
    }

    Context '-Apply when a member add times out after Graph applied it' {
        It 'records both members as added, none as failed, by re-reading the group' {
            $script:Timeout.ExitCode | Should -Be 0 -Because $script:Timeout.StdErr
            @($script:Timeout.Change.MembersFailed) | Should -BeNullOrEmpty
            @($script:Timeout.Change.MembersAdded | Sort-Object) | Should -Be @('aaaaaaaa-0000-4000-8000-000000000001', 'aaaaaaaa-0000-4000-8000-000000000002')
            @($script:Timeout.Log | Where-Object { $_ -match '^GET .*/groups/g-new/members' }).Count | Should -BeGreaterThan 0
        }
    }

    Context 'an audience that contains a break-glass account' {
        It 'stops with nothing written' {
            $script:WithBreakGlass.ExitCode | Should -Not -Be 0
            $script:WithBreakGlass.StdErr | Should -Match 'break-glass'
            @($script:WithBreakGlass.Log | Where-Object { $_ -match '^(POST|PATCH) ' }) | Should -BeNullOrEmpty
        }
    }

    Context 'an audience file that is not the audience export' {
        It 'stops before signing in or writing' {
            $script:NotGuid.ExitCode | Should -Not -Be 0
            $script:NotGuid.Log | Should -BeNullOrEmpty
        }
    }
}
