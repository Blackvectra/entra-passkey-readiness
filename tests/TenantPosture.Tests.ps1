#Requires -Version 7.4
#Requires -Modules Pester

# Covers the tenant-wide posture reads: policy migration state, authentication strengths,
# the Conditional Access MFA inventory, and CA policies on security-info registration.
#
# These three exist to answer "did this run check every area SMS and voice can live in".
# The failure mode they guard against is the quiet one: a strength or a portal page the
# assessment never looked at, on a tenant that then reports as safe. So the tests care
# most about the edges -- a missing property, an empty tenant, a strength with nothing
# left after the retirement -- because those are where a check silently becomes a pass.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @(
            'Get-PropertyValue'
            'Get-AuthenticationMethodsPolicyInfo'
            'Get-AuthenticationStrengthReport'
            'Get-ConditionalAccessMfaReport'
            'Get-RegistrationConditionalAccessReport'
        ))

    $script:GraphBase = 'https://graph.microsoft.com/v1.0'

    # Mock Graph. Tests set these, then call the real functions against them.
    $script:MockPolicy = $null
    $script:MockStrengths = @()

    function Invoke-GraphGet {
        param([string]$Uri)
        if ($Uri -match '/policies/authenticationMethodsPolicy$') { return $script:MockPolicy }
        throw "Unexpected Graph GET in test: $Uri"
    }

    function Get-GraphCollection {
        param([string]$Uri)
        if ($Uri -match '/policies/authenticationStrengthPolicies') { return @($script:MockStrengths) }
        throw "Unexpected Graph collection GET in test: $Uri"
    }

    function New-Strength {
        param([string]$Name, [string[]]$Combinations, [string]$Type = 'custom', [string]$Id = 'strength-id')
        [PSCustomObject]@{ id = $Id; displayName = $Name; policyType = $Type; allowedCombinations = $Combinations }
    }

    function New-CaPolicy {
        param([string]$Name, [string]$State = 'enabled', [string[]]$BuiltIn = @(), $Strength = $null,
            [string]$Operator = 'AND', [string[]]$TermsOfUse = @())
        [PSCustomObject]@{
            displayName = $Name; state = $State
            grantControls = [PSCustomObject]@{ operator = $Operator; builtInControls = $BuiltIn
                authenticationStrength = $Strength; termsOfUse = $TermsOfUse }
        }
    }
}

Describe 'Get-AuthenticationMethodsPolicyInfo' {

    It 'reads both facts from the one policy object' {
        $script:MockPolicy = [PSCustomObject]@{
            policyMigrationState = 'migrationComplete'
            registrationEnforcement = [PSCustomObject]@{
                authenticationMethodsRegistrationCampaign = [PSCustomObject]@{ state = 'enabled' } }
        }

        $info = Get-AuthenticationMethodsPolicyInfo
        $info.PolicyMigrationState | Should -Be 'migrationComplete'
        $info.RegistrationCampaignState | Should -Be 'enabled'
    }

    It 'translates the campaign default into the portal wording' {
        $script:MockPolicy = [PSCustomObject]@{
            policyMigrationState = 'premigration'
            registrationEnforcement = [PSCustomObject]@{
                authenticationMethodsRegistrationCampaign = [PSCustomObject]@{ state = 'default' } }
        }

        (Get-AuthenticationMethodsPolicyInfo).RegistrationCampaignState | Should -Be 'default (Microsoft managed)'
    }

    It 'says unknown for a payload missing either property, never guessing a clean state' {
        # A migration state that fails to read must not present as migrationComplete,
        # because migrationComplete is the one value that cancels a manual check.
        $script:MockPolicy = [PSCustomObject]@{ someOtherProperty = $true }

        $info = Get-AuthenticationMethodsPolicyInfo
        $info.PolicyMigrationState | Should -Be 'unknown'
        $info.RegistrationCampaignState | Should -Be 'unknown'
    }
}

Describe 'Get-AuthenticationStrengthReport' {

    It 'flags a strength whose combinations include sms or voice' {
        $script:MockStrengths = @(
            New-Strength -Name 'Mixed' -Combinations @('password,sms', 'fido2')
            New-Strength -Name 'Clean' -Combinations @('fido2', 'windowsHelloForBusiness')
        )

        $findings = @(Get-AuthenticationStrengthReport)
        $findings.Count | Should -Be 1
        $findings[0].DisplayName | Should -Be 'Mixed'
        $findings[0].RetiringCombinations | Should -Be 'password,sms'
        $findings[0].OnlyRetiringCombinations | Should -BeFalse
    }

    It 'marks a strength with nothing left after the retirement' {
        # This is the lockout shape: every allowed combination names a retiring method,
        # so no user can satisfy the strength at all after 2027-02-01.
        $script:MockStrengths = @(New-Strength -Name 'Phone only' -Combinations @('password,sms', 'password,voice', 'voice'))

        $findings = @(Get-AuthenticationStrengthReport)
        $findings[0].OnlyRetiringCombinations | Should -BeTrue
    }

    It 'does not confuse sms or voice with methods that merely contain the letters' {
        # 'smsSignIn' or a future 'voiceprint' method must not match on substring; the
        # combination grammar is comma-separated whole tokens.
        $script:MockStrengths = @(New-Strength -Name 'Odd' -Combinations @('password,microsoftAuthenticatorPush'))

        @(Get-AuthenticationStrengthReport).Count | Should -Be 0
    }

    It 'returns empty for a tenant with no strengths at all' {
        $script:MockStrengths = @()
        @(Get-AuthenticationStrengthReport).Count | Should -Be 0
    }
}

Describe 'AllowsPhoneNotPasskey on a strength' {

    # Microsoft names this shape: a strength accepting SMS or voice but not FIDO2 is not
    # satisfied by a passkey, so a user who registers one is still refused. It is a
    # different question from OnlyRetiringCombinations, and the cases below are where the
    # two disagree.

    It 'is true for a phone-only strength' {
        $script:MockStrengths = @(New-Strength -Name 'Phone only' -Combinations @('password,sms', 'password,voice'))
        (@(Get-AuthenticationStrengthReport))[0].AllowsPhoneNotPasskey | Should -BeTrue
    }

    It 'is true for phone plus Authenticator, which survives the retirement but takes no passkey' {
        $script:MockStrengths = @(New-Strength -Name 'Phone or push' -Combinations @('password,sms', 'password,microsoftAuthenticatorPush'))
        $finding = (@(Get-AuthenticationStrengthReport))[0]
        $finding.OnlyRetiringCombinations | Should -BeFalse
        $finding.AllowsPhoneNotPasskey | Should -BeTrue
    }

    It 'is false when any combination is fido2' {
        $script:MockStrengths = @(New-Strength -Name 'Phone or passkey' -Combinations @('password,sms', 'fido2'))
        (@(Get-AuthenticationStrengthReport))[0].AllowsPhoneNotPasskey | Should -BeFalse
    }

    It 'matches fido2 as a whole token, not a substring' {
        # A hypothetical 'fido2Something' method must not stand in for a passkey.
        $script:MockStrengths = @(New-Strength -Name 'Lookalike' -Combinations @('password,sms', 'fido2Lookalike'))
        (@(Get-AuthenticationStrengthReport))[0].AllowsPhoneNotPasskey | Should -BeTrue
    }
}

Describe 'Get-RegistrationConditionalAccessReport' {

    BeforeAll {
        # A policy shaped the way Graph returns it: conditions.applications always present.
        function New-RegistrationPolicy {
            param(
                [string]$Name,
                [string]$State = 'enabled',
                [string[]]$UserActions = @('urn:user:registersecurityinfo'),
                [string[]]$BuiltIn = @('block'),
                $Strength = $null,
                [string[]]$IncludeLocations = @(),
                [string[]]$IncludeUsers = @('All'),
                [string[]]$ExcludeGroups = @(),
                [switch]$NoGrant
            )
            [PSCustomObject]@{
                id = "id-$Name"; displayName = $Name; state = $State
                conditions = [PSCustomObject]@{
                    applications = [PSCustomObject]@{ includeApplications = @(); includeUserActions = $UserActions }
                    users = [PSCustomObject]@{ includeUsers = $IncludeUsers; excludeGroups = $ExcludeGroups }
                    clientAppTypes = @('all')
                    locations = if ($IncludeLocations) { [PSCustomObject]@{ includeLocations = $IncludeLocations; excludeLocations = @('AllTrusted') } } else { $null }
                }
                grantControls = if ($NoGrant) { $null } else {
                    [PSCustomObject]@{ operator = 'OR'; builtInControls = $BuiltIn; authenticationStrength = $Strength } }
            }
        }
    }

    It 'reads nothing from Graph itself' {
        { Get-RegistrationConditionalAccessReport -Policies @(New-RegistrationPolicy -Name 'Block') } | Should -Not -Throw
    }

    It 'calls an unconditional enabled block what it is' {
        $finding = (@(Get-RegistrationConditionalAccessReport -Policies @(New-RegistrationPolicy -Name 'Block all')))[0]
        $finding.Effect | Should -Be 'BlocksRegistration'
        $finding.GrantKind | Should -Be 'Block'
        $finding.UserScope | Should -Be 'All users'
        $finding.Conditions | Should -BeNullOrEmpty
    }

    It 'names the condition on a block rather than calling it absolute' {
        # Block outside trusted locations is the common real-world shape. It stops users
        # off-network only, which a static read cannot decide.
        $policy = New-RegistrationPolicy -Name 'Block off-network' -IncludeLocations @('All') -ExcludeGroups @('g-1', 'g-2')
        $finding = (@(Get-RegistrationConditionalAccessReport -Policies @($policy)))[0]
        $finding.Effect | Should -Be 'BlocksRegistrationUnderConditions'
        $finding.Conditions | Should -Be 'locations'
        $finding.UserScope | Should -Be 'All users; excludes 2 groups'
    }

    It 'separates a grant requirement from a block' {
        $policies = @(
            New-RegistrationPolicy -Name 'Require MFA' -BuiltIn @('mfa')
            New-RegistrationPolicy -Name 'Require strength' -BuiltIn @() -Strength ([PSCustomObject]@{ id = 's-1'; displayName = 'Phishing-resistant MFA' })
            New-RegistrationPolicy -Name 'Require compliant' -BuiltIn @('mfa', 'compliantDevice')
        )
        $findings = @(Get-RegistrationConditionalAccessReport -Policies $policies)
        $findings.Effect | Should -Be @('RequiresGrantToRegister', 'RequiresGrantToRegister', 'RequiresGrantToRegister')
        $findings[0].GrantKind | Should -Be 'Mfa'
        $findings[1].GrantKind | Should -Be "AuthStrength 'Phishing-resistant MFA'"
        $findings[2].GrantKind | Should -Be 'Controls: mfa, compliantDevice (OR)'
    }

    It 'lists report-only and disabled blocks without calling them blocks' {
        $policies = @(
            New-RegistrationPolicy -Name 'Pilot' -State 'enabledForReportingButNotEnforced'
            New-RegistrationPolicy -Name 'Old' -State 'disabled'
        )
        (@(Get-RegistrationConditionalAccessReport -Policies $policies)).Effect | Should -Be @('ReportOnly', 'Disabled')
    }

    It 'ignores policies on other targets, including the register-device action' {
        $policies = @(
            New-RegistrationPolicy -Name 'Device join' -UserActions @('urn:user:registerdevice')
            New-RegistrationPolicy -Name 'App policy' -UserActions @()
        )
        @(Get-RegistrationConditionalAccessReport -Policies $policies).Count | Should -Be 0
    }

    It 'lists a policy whose target cannot be read as undetermined, not as absent' {
        # Unknown must make the tenant look more exposed, never less.
        $policy = [PSCustomObject]@{ id = 'p-x'; displayName = 'No conditions'; state = 'enabled'; grantControls = $null }
        $finding = (@(Get-RegistrationConditionalAccessReport -Policies @($policy)))[0]
        $finding.Effect | Should -Be 'TargetUndetermined'
    }

    It 'says when an enabled policy carries no grant control at all' {
        $finding = (@(Get-RegistrationConditionalAccessReport -Policies @(New-RegistrationPolicy -Name 'Session only' -NoGrant)))[0]
        $finding.Effect | Should -Be 'NoGrantControl'
    }

    It 'describes a scoped assignment by what it includes' {
        $policy = New-RegistrationPolicy -Name 'Guests' -IncludeUsers @('GuestsOrExternalUsers')
        (@(Get-RegistrationConditionalAccessReport -Policies @($policy)))[0].UserScope | Should -Be 'guests/external users'
    }

    It 'names a single excluded group in the singular' {
        $policy = New-RegistrationPolicy -Name 'One exclusion' -ExcludeGroups @('g-breakglass')
        (@(Get-RegistrationConditionalAccessReport -Policies @($policy)))[0].UserScope | Should -Be 'All users; excludes 1 group'
    }

    It 'returns empty for a tenant with no CA policies' {
        @(Get-RegistrationConditionalAccessReport -Policies @()).Count | Should -Be 0
    }
}

Describe 'Get-ConditionalAccessMfaReport' {

    It 'reads nothing from Graph itself' {
        # The Execution section reads CA once and hands every CA report the same
        # collection. A report that fetched its own copy could disagree with the others,
        # or succeed where the shared read failed. The Graph stub has no CA route, so any
        # read here throws.
        { Get-ConditionalAccessMfaReport -Policies @(New-CaPolicy -Name 'Require MFA' -BuiltIn @('mfa')) } |
            Should -Not -Throw
    }

    It 'keeps a policy requiring MFA and drops one that does not' {
        $policies = @(
            New-CaPolicy -Name 'Require MFA' -BuiltIn @('mfa')
            New-CaPolicy -Name 'Block legacy' -BuiltIn @('block')
        )

        $findings = @(Get-ConditionalAccessMfaReport -Policies $policies)
        $findings.Count | Should -Be 1
        $findings[0].DisplayName | Should -Be 'Require MFA'
        $findings[0].State | Should -Be 'enabled'
    }

    It 'treats an authentication strength grant as requiring MFA' {
        $policies = @(
            New-CaPolicy -Name 'Strength grant' -Strength ([PSCustomObject]@{ id = 's-1'; displayName = 'Phone only' })
        )

        $findings = @(Get-ConditionalAccessMfaReport -Policies $policies)
        $findings[0].AuthStrengthId | Should -Be 's-1'
        $findings[0].AuthStrengthName | Should -Be 'Phone only'
    }

    It 'marks a strength as mandatory when it is the only grant control' {
        $policy = New-CaPolicy -Name 'Strength only' -Operator 'OR' -Strength ([PSCustomObject]@{ id = 's-1'; displayName = 'Phone only' })
        (@(Get-ConditionalAccessMfaReport -Policies @($policy)))[0].StrengthIsMandatory | Should -BeTrue
    }

    It 'marks a strength as mandatory when every selected control is required' {
        $policy = New-CaPolicy -Name 'Strength and device' -Operator 'AND' -BuiltIn @('compliantDevice') `
            -Strength ([PSCustomObject]@{ id = 's-1'; displayName = 'Phone only' })
        (@(Get-ConditionalAccessMfaReport -Policies @($policy)))[0].StrengthIsMandatory | Should -BeTrue
    }

    It 'does not mark a strength mandatory when "require one of" offers another control' {
        # A compliant device satisfies this policy without the strength, so registering a
        # passkey is not the only way through and the policy must not be called a blocker.
        $policy = New-CaPolicy -Name 'Strength or device' -Operator 'OR' -BuiltIn @('compliantDevice') `
            -Strength ([PSCustomObject]@{ id = 's-1'; displayName = 'Phone only' })
        $finding = (@(Get-ConditionalAccessMfaReport -Policies @($policy)))[0]
        $finding.StrengthIsMandatory | Should -BeFalse
        $finding.GrantAlternatives | Should -Be 'compliantDevice'
    }

    It 'counts terms of use as an alternative under "require one of"' {
        $policy = New-CaPolicy -Name 'Strength or ToU' -Operator 'or' -TermsOfUse @('tou-1') `
            -Strength ([PSCustomObject]@{ id = 's-1'; displayName = 'Phone only' })
        $finding = (@(Get-ConditionalAccessMfaReport -Policies @($policy)))[0]
        $finding.StrengthIsMandatory | Should -BeFalse
        $finding.GrantAlternatives | Should -Be 'termsOfUse'
    }

    It 'treats a missing operator as AND, the Conditional Access default' {
        $policy = [PSCustomObject]@{ displayName = 'No operator'; state = 'enabled'
            grantControls = [PSCustomObject]@{ builtInControls = @('compliantDevice')
                authenticationStrength = [PSCustomObject]@{ id = 's-1'; displayName = 'Phone only' } } }
        (@(Get-ConditionalAccessMfaReport -Policies @($policy)))[0].StrengthIsMandatory | Should -BeTrue
    }

    It 'keeps a report-only policy with its state visible, because it enforces nothing' {
        # The caller counts enforcement by state. Dropping report-only rows here would
        # hide the difference between "no policy" and "a policy nobody switched on".
        $policies = @(New-CaPolicy -Name 'Pilot' -State 'enabledForReportingButNotEnforced' -BuiltIn @('mfa'))

        $findings = @(Get-ConditionalAccessMfaReport -Policies $policies)
        $findings[0].State | Should -Be 'enabledForReportingButNotEnforced'
    }

    It 'survives a policy with no grant controls at all' {
        # Session-control-only policies carry grantControls = null.
        $policies = @(
            [PSCustomObject]@{ displayName = 'Session only'; state = 'enabled'; grantControls = $null }
            New-CaPolicy -Name 'Require MFA' -BuiltIn @('mfa')
        )

        @(Get-ConditionalAccessMfaReport -Policies $policies).Count | Should -Be 1
    }

    It 'returns empty for a tenant with no CA policies' {
        @(Get-ConditionalAccessMfaReport -Policies @()).Count | Should -Be 0
    }
}
