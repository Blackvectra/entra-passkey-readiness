#Requires -Version 7.4
#Requires -Modules Pester

# Covers New-EntraSmsVoiceAiNarrative.ps1, the one script that sends anything to a third party.
#
# Every other script reads Graph and writes files. This one POSTs a description of a customer
# tenant to the Claude API, so the tests below pin what that description may contain: a fixed
# allowlist of counts, flags, policy states and day-precision dates, copied field by field from
# the summary. Nothing here contacts the network; Invoke-RestMethod is mocked throughout.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    $script:NarrativePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'New-EntraSmsVoiceAiNarrative.ps1'
    . (Import-ScriptFunction -Path $script:NarrativePath -Name @(
            'Get-PropertyValue', 'ConvertTo-SafeHtml', 'New-NarrativePayload', 'New-NarrativeRequestBody',
            'ConvertFrom-NarrativeResponse', 'New-NarrativeHtml', 'Get-NarrativeApiKey', 'Get-NarrativeDataCheck'))

    foreach ($name in 'NarrativeCountFields', 'NarrativeFlagFields', 'NarrativeStateFields', 'NarrativeDateFields') {
        Set-Variable -Scope Script -Name $name -Value (Get-ScriptArrayVariable -Path $script:NarrativePath -Name $name)
    }
    $script:AllowedFields = @($script:NarrativeCountFields + $script:NarrativeFlagFields +
        $script:NarrativeStateFields + $script:NarrativeDateFields)

    # Identifiers that must never leave the workstation. Each is planted in a field of the
    # fixture summary below; the payload tests search for all of them.
    $script:Identifiers = @(
        'c0ffee00-1111-4222-8333-444455556666'
        'contoso-example.com'
        'All Staff (Sydney)'
        'Require MFA for Contoso Board'
        'Phone Approvals Only'
        'priya.natarajan'
        'Break Glass Accounts'
        'C:\Evidence'
    )

    function New-FixtureSummary {
        # The shape the assessment emits, with an identifier in every field that can carry one.
        [PSCustomObject][ordered]@{
            TenantId                         = 'c0ffee00-1111-4222-8333-444455556666'
            AssessmentTimeUtc                = '2026-12-08T09:14:22.1234567Z'
            DirectoryUsersReturned           = 212
            EnabledUsersAssessed             = 198
            UsersSkippedNotEnabled           = 14
            RegistrationCampaignState        = 'enabled'
            PolicyMigrationState             = 'migrationInProgress'
            SmsPolicyState                   = 'enabled'
            VoicePolicyState                 = 'disabled'
            SmsPolicyInclude                 = 'group: All Staff (Sydney)'
            SmsPolicyExclude                 = 'group: Break Glass Accounts'
            VoicePolicyInclude               = ''
            VoicePolicyExclude               = ''
            InSmsPolicyScope                 = 150
            InVoicePolicyScope               = 0
            UnresolvedPolicyTargets          = 'group 7f1c... (Contoso Board)'
            SmsSignInEnabledFor              = 'group: All Staff (Sydney)'
            AuthStrengthsAllowingSmsVoice    = 'Phone Approvals Only [custom] combos: sms'
            AuthStrengthsOnlySmsVoice        = 'Phone Approvals Only'
            CaPoliciesRequiringMfa           = 'Require MFA for Contoso Board [enabled]'
            CaMfaPoliciesEnabled             = 3
            CaPoliciesOnSmsVoiceStrength     = "Require MFA for Contoso Board [enabled] via strength 'Phone Approvals Only'"
            AuthStrengthsPhoneNotPasskey     = 'Phone Approvals Only'
            CaPhoneNotPasskeyStrengthEnabled = 1
            CaPoliciesOnRegistration         = 'Register from contoso-example.com offices [enabled] BlocksRegistrationUnderConditions'
            CaRegistrationBlockingEnabled    = 1
            LegacyPerUserMfaChecked          = $true
            LegacyPerUserMfaInForce          = 4
            LegacyPerUserMfaUnreadable       = 0
            MigrationCandidates              = 150
            Critical                         = 12
            High                             = 30
            Moderate                         = 60
            Low                              = 48
            PasswordlessCapableInScope       = 20
            UsersWithPasskey                 = 41
            UsersWithoutPasskey              = 150
            BlockedAtRetirement              = 27
            BlockedAdminsAtRetirement        = 2
            BlockedFromJul1                  = 3
            ExternalPhoneOnly                = 2
            PasskeyPolicyState               = 'enabled'
            AuthenticatorPolicyState         = 'enabled'
            UsersInPasskeyScope              = 198
            UsersInAuthenticatorScope        = 198
            BlockedOutsidePasskeyScope       = 0
            BlockedOutsideAuthenticatorScope = 0
            BlockedWithNoDestination         = 0
            UsersDefaultingToPhonePrompt     = 33
            UnrecognizedMethods              = ''
            UsersExcludedByPattern           = 3
            ExcludeUpnPattern                = 'svc-*@contoso-example.com'
            UsersMissingFromReport           = 7
            StaleAccountsInActionList        = 5
            NeverSignedInInActionList        = 2
            OldestReportRowUtc               = '2026-12-07T22:01:00Z'
            OutputPath                       = 'C:\Evidence\Contoso'
            ActionListPath                   = 'C:\Evidence\Contoso\priya.natarajan_ActionList.csv'
            CampaignCandidates               = 90
            NoPasskeyNonprivileged           = 145
            CampaignPrivilegedOmitted        = 1
            NoPasskeyPrivilegedOmitted       = 3
            NoPasskeyExternalOmitted         = 2
            CampaignExternalOmitted          = 2
            CampaignGroupImportCount         = 130
            CampaignGroupUnlicensedOmitted   = 10
            CampaignGroupLicenseUnknownOmitted = 5
            CampaignGroupImportPath          = 'C:\Evidence\Contoso\priya.natarajan_CampaignGroup_Import.csv'
            PrivilegeDiscoveryComplete       = $true
            PrivilegedUsersFound             = 9
            PrivilegeDiscoveryGaps           = ''
            PrivilegeCoverageNote            = 'Azure RBAC and app roles are not assessed for contoso-example.com.'
        }
    }

    function New-ModelReply {
        # A Messages API response carrying a narrative as its text block.
        param([string]$StopReason = 'end_turn', $Narrative)
        if (-not $PSBoundParameters.ContainsKey('Narrative')) {
            $Narrative = [ordered]@{
                headline = 'Twenty-seven people lose their only sign-in method on 2027-02-01.'
                summary  = 'Of 198 enabled users assessed, 27 hold nothing but a phone that satisfies MFA.'
                actions  = @(
                    [ordered]@{ title = 'Move the 27 first'; detail = 'Register a passkey or Authenticator for each.'; population = 'BlockedAtRetirement' }
                    [ordered]@{ title = 'Campaign the rest'; detail = 'Send the passkey campaign.'; population = 'NoPasskeyNonprivileged' }
                )
                caveats  = @('Registration is not use.')
                data_checks = @()
            }
        }
        [PSCustomObject]@{
            stop_reason = $StopReason
            content     = @([PSCustomObject]@{ type = 'text'; text = ($Narrative | ConvertTo-Json -Depth 6) })
        }
    }

    $script:Now = [datetime]::new(2026, 12, 10, 0, 0, 0, [System.DateTimeKind]::Utc)
}

Describe 'The allowlist of what may leave the workstation' {

    It 'names only fields the assessment summary actually emits' {
        # A misspelt entry would silently send nothing, and a reader would trust a list that
        # does not match the summary. Read the field names from the assessment itself.
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Get-AssessmentScriptPath), [ref]$null, [ref]$null)
        $summaryAssign = $ast.FindAll({
                $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $args[0].Left.Extent.Text -eq '$summary' -and $args[0].Right.Extent.Text -match '^\[PSCustomObject\]'
            }, $true) | Select-Object -First 1
        $hashtable = $summaryAssign.Right.Find({ $args[0] -is [System.Management.Automation.Language.HashtableAst] }, $true)
        $emitted = @($hashtable.KeyValuePairs | ForEach-Object { $_.Item1.Value })
        $emitted += [regex]::Matches((Get-Content -LiteralPath (Get-AssessmentScriptPath) -Raw),
            'Add-Member -NotePropertyName (\w+)') | ForEach-Object { $_.Groups[1].Value }

        $emitted.Count | Should -BeGreaterThan 40
        foreach ($field in $script:AllowedFields) { $field | Should -BeIn $emitted }
    }

    It 'contains no field that carries a name, a path or the tenant ID' {
        # UsersExcludedByPattern is a count; the pattern itself is ExcludeUpnPattern.
        $nameBearing = 'TenantId|Include$|Exclude$|^CaPolicies|^AuthStrengths|Unresolved|SignInEnabledFor|Unrecognized|UpnPattern$|Gaps$|Note$|Path$'
        @($script:AllowedFields | Where-Object { $_ -match $nameBearing }) | Should -BeNullOrEmpty
    }

    It 'carries the licensed group-import counts the campaign is sized by' {
        # The import file is who the campaign actually reaches: licensed users of the
        # no-passkey list. Without these the draft sized the campaign off the wider list and
        # its caveats could not say why the two numbers differ.
        foreach ($field in 'CampaignGroupImportCount', 'CampaignGroupUnlicensedOmitted', 'CampaignGroupLicenseUnknownOmitted') {
            $field | Should -BeIn $script:AllowedFields
        }
    }

    It 'carries the headline figures a narrative cannot be written without' {
        foreach ($field in 'BlockedAtRetirement', 'EnabledUsersAssessed', 'UsersWithPasskey', 'UsersMissingFromReport', 'BlockedWithNoDestination') {
            $field | Should -BeIn $script:AllowedFields
        }
    }
}

Describe 'New-NarrativePayload' {

    BeforeAll {
        $script:Payload = New-NarrativePayload -Summary (New-FixtureSummary) -Now $script:Now
        $script:PayloadJson = $script:Payload | ConvertTo-Json -Depth 6
    }

    It 'sends no identifier planted in the summary' {
        foreach ($identifier in $script:Identifiers) {
            $script:PayloadJson | Should -Not -BeLike "*$identifier*" -Because "'$identifier' names the customer"
        }
        # No GUID of any kind, and no address-shaped text.
        $script:PayloadJson | Should -Not -Match '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
        $script:PayloadJson | Should -Not -Match '@'
    }

    It 'copies only allowlisted fields' {
        $sent = @($script:Payload.Assessment.Keys)
        $sent.Count | Should -BeGreaterThan 0
        foreach ($key in $sent) { $key | Should -BeIn $script:AllowedFields }
    }

    It 'keeps a field added to the summary later out until someone allowlists it' {
        $summary = New-FixtureSummary
        $summary | Add-Member -NotePropertyName FutureCount -NotePropertyValue 5
        $summary | Add-Member -NotePropertyName FutureCustomerName -NotePropertyValue 'Contoso Pty Ltd'
        $json = New-NarrativePayload -Summary $summary -Now $script:Now | ConvertTo-Json -Depth 6
        $json | Should -Not -Match 'FutureCount|FutureCustomerName|Contoso Pty'
    }

    It 'sends a count as a number and an unassessed count as null, never zero' {
        $script:Payload.Assessment.BlockedAtRetirement | Should -Be 27
        $summary = New-FixtureSummary
        $summary.CaPhoneNotPasskeyStrengthEnabled = $null
        $payload = New-NarrativePayload -Summary $summary -Now $script:Now
        $payload.Assessment.Contains('CaPhoneNotPasskeyStrengthEnabled') | Should -BeTrue
        $payload.Assessment.CaPhoneNotPasskeyStrengthEnabled | Should -BeNullOrEmpty
    }

    It 'withholds a count that is not a whole number rather than sending the text' {
        $summary = New-FixtureSummary
        $summary.BlockedAtRetirement = 'see Contoso note'
        $payload = New-NarrativePayload -Summary $summary -Now $script:Now
        $payload.Assessment.BlockedAtRetirement | Should -BeNullOrEmpty
        ($payload | ConvertTo-Json -Depth 6) | Should -Not -Match 'Contoso'
    }

    It 'withholds a policy state that is not a bare state word' {
        $summary = New-FixtureSummary
        $summary.SmsPolicyState = 'enabled for Contoso Board'
        $payload = New-NarrativePayload -Summary $summary -Now $script:Now
        $payload.Assessment.SmsPolicyState | Should -BeNullOrEmpty
        $script:Payload.Assessment.PolicyMigrationState | Should -Be 'migrationInProgress'
    }

    It 'reduces timestamps to the day' {
        $script:Payload.Assessment.AssessmentTimeUtc | Should -Be '2026-12-08'
        $script:Payload.Assessment.OldestReportRowUtc | Should -Be '2026-12-07'
    }

    It 'states the two dates, today from the injected clock, and the days left from the count date' {
        $script:Payload.Dates.PasskeyAutoEnablement | Should -Be '2026-09-01'
        $script:Payload.Dates.SmsVoiceRetirement | Should -Be '2027-02-01'
        $script:Payload.Dates.Today | Should -Be '2026-12-10'
        $script:Payload.Dates.DaysUntilRetirement |
            Should -Be ([datetime]'2027-02-01' - [datetime]$script:Payload.Dates.CountedFrom).Days
    }

    It 'counts from the assessment date, not the day the narrative is drafted' {
        # A Local-kind time keeps the expected date the same in every time zone.
        $summary = New-FixtureSummary
        $summary.AssessmentTimeUtc = [datetime]::new(2026, 12, 10, 15, 30, 0, [System.DateTimeKind]::Local)
        $payload = New-NarrativePayload -Summary $summary -Now ([datetime]::new(2026, 12, 17, 9, 0, 0))
        $payload.Dates.Today | Should -Be '2026-12-17'
        $payload.Dates.CountedFrom | Should -Be '2026-12-10'
        $payload.Dates.DaysUntilRetirement | Should -Be 53
    }

    It 'counts from -Now when the summary carries no assessment time' {
        $summary = New-FixtureSummary
        $summary.PSObject.Properties.Remove('AssessmentTimeUtc')
        $payload = New-NarrativePayload -Summary $summary -Now ([datetime]::new(2026, 12, 10, 18, 0, 0))
        $payload.Dates.CountedFrom | Should -Be '2026-12-10'
        $payload.Dates.DaysUntilRetirement | Should -Be 53
        $payload.Dates.RetirementPassed | Should -BeFalse
    }

    It 'says the retirement has passed, and counts no negative days, for a run after it' {
        # A negative count invited "-14 days until retirement" in a client summary.
        $summary = New-FixtureSummary
        $summary.AssessmentTimeUtc = [datetime]::new(2027, 2, 15, 10, 0, 0, [System.DateTimeKind]::Local)
        $payload = New-NarrativePayload -Summary $summary -Now ([datetime]::new(2027, 2, 16, 9, 0, 0))
        $payload.Dates.CountedFrom | Should -Be '2027-02-15'
        $payload.Dates.DaysUntilRetirement | Should -Be 0
        $payload.Dates.RetirementPassed | Should -BeTrue
    }

    It 'counts the retirement day itself as passed' {
        $summary = New-FixtureSummary
        $summary.AssessmentTimeUtc = [datetime]::new(2027, 2, 1, 8, 0, 0, [System.DateTimeKind]::Local)
        $payload = New-NarrativePayload -Summary $summary -Now ([datetime]::new(2027, 2, 1, 9, 0, 0))
        $payload.Dates.DaysUntilRetirement | Should -Be 0
        $payload.Dates.RetirementPassed | Should -BeTrue
    }
}

Describe 'New-NarrativeRequestBody' {

    BeforeAll {
        $script:Body = New-NarrativeRequestBody -Payload (New-NarrativePayload -Summary (New-FixtureSummary) -Now $script:Now)
    }

    It 'asks for structured output against a closed schema' {
        $script:Body.output_config.format.type | Should -Be 'json_schema'
        $script:Body.output_config.format.schema.additionalProperties | Should -BeFalse
        $script:Body.output_config.format.schema.properties.actions.items.additionalProperties | Should -BeFalse
        $script:Body.output_config.effort | Should -Not -BeNullOrEmpty
    }

    It 'restricts an action''s population to allowlisted fields' {
        $enum = @($script:Body.output_config.format.schema.properties.actions.items.properties.population.enum)
        $enum.Count | Should -BeGreaterThan 0
        foreach ($value in $enum) { $value | Should -BeIn $script:AllowedFields }
    }

    It 'carries the payload as data in the user turn and the rules in the system prompt' {
        $script:Body.messages.Count | Should -Be 1
        $script:Body.messages[0].role | Should -Be 'user'
        $script:Body.messages[0].content | Should -Match '"BlockedAtRetirement": 27'
        $script:Body.system | Should -Match 'not assessed'
        $script:Body.system | Should -Match 'Registered is not used|registration is not use'
    }

    It 'opts into the server-side refusal fallback' {
        $script:Body.fallbacks | Should -Be 'default'
    }

    # Each rule below was added after a live draft got it wrong. The prompt cannot guarantee
    # the model obeys; these pin that the rule is at least stated.
    It 'tells the model a tenant with no Conditional Access MFA policy is the lead finding' {
        $script:Body.system | Should -Match 'CaMfaPoliciesEnabled'
        $script:Body.system | Should -Match 'Security defaults were not assessed'
    }

    It 'forbids advising that legacy per-user MFA be turned off without a Conditional Access policy in place' {
        # On a tenant with no CA MFA policy, per-user MFA may be the only MFA anybody has.
        $script:Body.system | Should -Match 'Never advise turning off legacy per-user MFA unless CaMfaPoliciesEnabled is above zero'
    }

    It 'tells the model to write in the past tense once the retirement has passed' {
        # Without it, a run in March drafted "users will be stopped on 1 February".
        $script:Body.system | Should -Match 'When RetirementPassed is true'
        $script:Body.system | Should -Match 'past tense'
    }

    It 'forbids calling the stopped users locked out, which Microsoft says they are not' {
        # Microsoft's retirement FAQ answers "Are customers going to get locked out?" with
        # "No": the user meets a registration prompt they cannot skip. A client summary that
        # says "locked out" contradicts the page a client may already have read.
        $script:Body.system | Should -Match 'never locked out'
        $script:Body.system | Should -Not -Match 'not locked out'
    }

    It 'forbids inventing a cause for a check that did not complete' {
        $script:Body.system | Should -Match 'never give a cause'
    }

    It 'names enabled accounts as enabled, not active, and scope as scope' {
        $script:Body.system | Should -Match 'enabled, never "active"'
        $script:Body.system | Should -Match 'MigrationCandidates'
    }

    It 'sizes the campaign by the licensed group-import count' {
        # A live draft said the lists held 5 + 1 while 7 users had no passkey, and could not
        # explain the gap. The campaign reaches the licensed import file; the prompt says so.
        $script:Body.system | Should -Match 'CampaignGroupImportCount'
        $script:Body.system | Should -Match 'CampaignGroupUnlicensedOmitted'
    }

    It 'asks for a technician-only data_checks list and keeps failed figures out of the client text' {
        $schema = $script:Body.output_config.format.schema
        'data_checks' | Should -BeIn @($schema.required)
        $schema.properties.data_checks.type | Should -Be 'array'
        $script:Body.system | Should -Match 'DataChecks'
        $script:Body.system | Should -Match 'technician'
    }

    It 'defines the external group apart from the stopped headline, with advice that is not a passkey' {
        # External users cannot register a passkey in the resource tenant yet, so a draft that
        # folds them into BlockedAtRetirement, or tells the client to give them a passkey,
        # sends the client after a fix that does not exist.
        $script:Body.system | Should -Match 'ExternalPhoneOnly'
        $script:Body.system | Should -Match 'NOT in BlockedAtRetirement'
        $script:Body.system | Should -Match 'Never tell the client to have them register a passkey'
        $script:Body.system | Should -Match 'cross-tenant access settings'
        $script:Body.system | Should -Not -Match 'Global Administrators or\s+external users'
    }

    It 'sends the data check results in the user turn' {
        $script:Body.messages[0].content | Should -Match '"DataChecks"'
    }
}

Describe 'Get-NarrativeDataCheck' {
    # Identities that hold by construction in the assessment. A failure means the counts
    # disagree with each other -- a bug or a mixed-up input -- and the client text must not
    # repeat them. Checked in code, not left to the model's arithmetic.

    BeforeAll {
        function script:Get-CheckFor {
            param([hashtable]$Change, [string]$Name)
            $summary = New-FixtureSummary
            foreach ($key in $Change.Keys) { $summary.$key = $Change[$key] }
            $payload = New-NarrativePayload -Summary $summary -Now $script:Now
            @($payload.DataChecks | Where-Object Check -eq $Name)[0]
        }
    }

    It 'passes every check on a consistent summary' {
        $payload = New-NarrativePayload -Summary (New-FixtureSummary) -Now $script:Now
        @($payload.DataChecks).Count | Should -BeGreaterOrEqual 6
        @($payload.DataChecks | Where-Object Result -ne 'passed') | Should -BeNullOrEmpty
    }

    It 'fails the passkey split when the three parts do not sum to the enabled users' {
        (Get-CheckFor @{ UsersMissingFromReport = 9 } 'PasskeySplit').Result | Should -Be 'failed'
    }

    It 'fails the no-passkey list when it holds fewer people than the passkey count allows' {
        # The shape a live run produced: 7 enabled users without a passkey, none excluded by
        # pattern, but only 5 + 1 on the list -- a user with nothing registered was dropped.
        $check = Get-CheckFor @{ UsersWithoutPasskey = 7; UsersExcludedByPattern = 0; NoPasskeyNonprivileged = 5; NoPasskeyPrivilegedOmitted = 1 } 'NoPasskeyList'
        $check.Result | Should -Be 'failed'
        $check.Detail | Should -Match '7' -Because 'the technician needs the figures that disagree'
    }

    It 'counts the external users held back as part of the no-passkey list' {
        # 145 kept + 3 privileged + 3 external = 151, more than the 150 without a passkey.
        # Without the external count in the sum this reads as 148 and passes.
        $script:AllowedFields | Should -Contain 'NoPasskeyExternalOmitted'
        $check = Get-CheckFor @{ NoPasskeyExternalOmitted = 3 } 'NoPasskeyList'
        $check.Result | Should -Be 'failed'
        $check.Detail | Should -Match 'NoPasskeyExternalOmitted 3'
    }

    It 'counts the external users held back as part of the SMS/voice subset' {
        # 90 kept + 1 privileged + 60 external = 151 against 145 + 3 + 2 = 150 on the list.
        $script:AllowedFields | Should -Contain 'CampaignExternalOmitted'
        (Get-CheckFor @{ CampaignExternalOmitted = 60 } 'SmsVoiceSubset').Result | Should -Be 'failed'
    }

    It 'still checks both lists for a summary that predates the external counts' {
        # Before the hold-back, external users were on the lists, so a missing count is none
        # held back -- not a figure the check cannot read.
        (Get-CheckFor @{ NoPasskeyExternalOmitted = $null; CampaignExternalOmitted = $null } 'NoPasskeyList').Result | Should -Be 'passed'
        (Get-CheckFor @{ NoPasskeyExternalOmitted = $null; CampaignExternalOmitted = $null } 'SmsVoiceSubset').Result | Should -Be 'passed'
    }

    It 'fails the group import when its three parts do not sum to the no-passkey list' {
        (Get-CheckFor @{ CampaignGroupImportCount = 131 } 'GroupImport').Result | Should -Be 'failed'
    }

    It 'fails when the SMS/voice subset is larger than the list it is cut from' {
        (Get-CheckFor @{ CampaignCandidates = 200 } 'SmsVoiceSubset').Result | Should -Be 'failed'
    }

    It 'fails when the risk bands hold more people than the candidates' {
        (Get-CheckFor @{ Critical = 100 } 'RiskBands').Result | Should -Be 'failed'
    }

    It 'fails when more people are on the later date than are blocked at all' {
        (Get-CheckFor @{ BlockedFromJul1 = 28 } 'BlockedLater').Result | Should -Be 'failed'
    }

    It 'carries the later-date count, and reports it as not checked when the assessment could not tell' {
        $script:AllowedFields | Should -Contain 'BlockedFromJul1'
        (Get-CheckFor @{ BlockedFromJul1 = $null } 'BlockedLater').Result | Should -Be 'not checked'
    }

    It 'fails when a policy scope holds more people than the candidates and pattern exclusions explain' {
        # Every in-scope user is a candidate unless excluded by pattern. A live narrative run
        # caught 180 in SMS scope against 150 candidates and 3 exclusions in the model's own
        # notes; this check is what should have caught it first.
        $check = Get-CheckFor @{ InSmsPolicyScope = 180; MigrationCandidates = 150; UsersExcludedByPattern = 3 } 'PolicyScope'
        $check.Result | Should -Be 'failed'
        $check.Detail | Should -Match '180' -Because 'the technician needs the figures that disagree'
        (Get-CheckFor @{ InVoicePolicyScope = 154; MigrationCandidates = 150; UsersExcludedByPattern = 3 } 'PolicyScope').Result |
            Should -Be 'failed' -Because 'the voice scope obeys the same rule'
    }

    It 'passes a policy scope larger than the candidates by no more than the pattern exclusions' {
        (Get-CheckFor @{ InSmsPolicyScope = 153; InVoicePolicyScope = 153; MigrationCandidates = 150; UsersExcludedByPattern = 3 } 'PolicyScope').Result |
            Should -Be 'passed'
    }

    It 'carries the external phone-only count and fails when it and the stopped count exceed the candidates' {
        $script:AllowedFields | Should -Contain 'ExternalPhoneOnly'
        (Get-CheckFor @{ BlockedAtRetirement = 27; ExternalPhoneOnly = 124 } 'BlockedWithExternal').Result | Should -Be 'failed'
        (Get-CheckFor @{ BlockedAtRetirement = 27; ExternalPhoneOnly = 123 } 'BlockedWithExternal').Result | Should -Be 'passed'
    }

    It 'reports the external check as not checked for a summary that predates the field, and keeps the blocked check' {
        (Get-CheckFor @{ ExternalPhoneOnly = $null } 'BlockedWithExternal').Result | Should -Be 'not checked'
        (Get-CheckFor @{ ExternalPhoneOnly = $null } 'Blocked').Result | Should -Be 'passed'
    }

    It 'fails when more people are blocked than are candidates' {
        (Get-CheckFor @{ BlockedAtRetirement = 151 } 'Blocked').Result | Should -Be 'failed'
    }

    It 'reports a check as not checked, never passed, when a figure it needs was not assessed' {
        # Privilege discovery incomplete: the lists were withheld and their counts are null.
        $check = Get-CheckFor @{ NoPasskeyNonprivileged = $null; NoPasskeyPrivilegedOmitted = $null } 'NoPasskeyList'
        $check.Result | Should -Be 'not checked'
    }

    It 'reads only the allowlisted figures it is given' {
        # The checks run over the payload, so nothing outside the allowlist can reach them.
        $payload = New-NarrativePayload -Summary (New-FixtureSummary) -Now $script:Now
        $json = $payload.DataChecks | ConvertTo-Json -Depth 4
        foreach ($identifier in $script:Identifiers) { $json | Should -Not -Match ([regex]::Escape($identifier)) }
    }
}

Describe 'ConvertFrom-NarrativeResponse' {

    It 'returns the narrative on a normal stop' {
        $narrative = ConvertFrom-NarrativeResponse -Response (New-ModelReply)
        $narrative.headline | Should -Match 'Twenty-seven'
        @($narrative.actions).Count | Should -Be 2
    }

    It 'refuses to use a reply that stopped for <_>' -ForEach @('refusal', 'max_tokens', 'pause_turn') {
        { ConvertFrom-NarrativeResponse -Response (New-ModelReply -StopReason $_) } | Should -Throw "*$_*"
    }

    It 'rejects a reply missing a required field' {
        $bad = New-ModelReply -Narrative ([ordered]@{ headline = 'x'; summary = 'y'; caveats = @() })
        { ConvertFrom-NarrativeResponse -Response $bad } | Should -Throw '*actions*'
    }

    It 'rejects a reply without the data_checks list' {
        $bad = New-ModelReply -Narrative ([ordered]@{
                headline = 'x'; summary = 'y'; caveats = @()
                actions  = @([ordered]@{ title = 't'; detail = 'd'; population = 'BlockedAtRetirement' })
            })
        { ConvertFrom-NarrativeResponse -Response $bad } | Should -Throw '*data_checks*'
    }

    It 'rejects an action that cites a population outside the allowlist' {
        $bad = New-ModelReply -Narrative ([ordered]@{
                headline = 'x'; summary = 'y'; caveats = @()
                actions  = @([ordered]@{ title = 't'; detail = 'd'; population = 'TenantId' })
                data_checks = @()
            })
        { ConvertFrom-NarrativeResponse -Response $bad } | Should -Throw '*TenantId*'
    }

    It 'reads past a fallback marker to the text block' {
        $reply = New-ModelReply
        $reply.content = @([PSCustomObject]@{ type = 'fallback' }) + @($reply.content)
        (ConvertFrom-NarrativeResponse -Response $reply).headline | Should -Match 'Twenty-seven'
    }
}

Describe 'New-NarrativeHtml' {

    It 'escapes markup in anything the model wrote' {
        $narrative = [PSCustomObject]@{
            headline = '<script>alert(1)</script>'
            summary  = '<img src=x onerror=alert(2)>'
            actions  = @([PSCustomObject]@{ title = '<b>t</b>'; detail = '<i>d</i>'; population = 'BlockedAtRetirement' })
            caveats  = @('<iframe>')
            data_checks = @('<svg onload=alert(3)>')
        }
        $payload = New-NarrativePayload -Summary (New-FixtureSummary) -Now $script:Now
        $html = New-NarrativeHtml -Narrative $narrative -Payload $payload
        $html | Should -Not -Match '<script>alert|<img src|<b>t</b>|<iframe>|<svg onload'
        $html | Should -Match '&lt;script&gt;'
    }

    It 'carries the review banner and the figures that were sent' {
        $payload = New-NarrativePayload -Summary (New-FixtureSummary) -Now $script:Now
        $html = New-NarrativeHtml -Narrative (ConvertFrom-NarrativeResponse -Response (New-ModelReply)) -Payload $payload
        $html | Should -Match 'AI-drafted from aggregate counts\. Review before sending\.'
        # The population figure comes from the payload, not from the model's prose.
        $html | Should -Match 'BlockedAtRetirement.{0,40}27'
    }

    It 'shows a failed data check to the technician, marked not for the client, even when the model saw nothing' {
        $summary = New-FixtureSummary
        $summary.CampaignGroupImportCount = 131
        $payload = New-NarrativePayload -Summary $summary -Now $script:Now
        $html = New-NarrativeHtml -Narrative (ConvertFrom-NarrativeResponse -Response (New-ModelReply)) -Payload $payload
        $html | Should -Match 'For the technician'
        $html | Should -Match 'not for the client'
        $html | Should -Match 'GroupImport.{0,80}failed'
    }

    It 'shows what the model flagged in the technician section' {
        $narrative = ConvertFrom-NarrativeResponse -Response (New-ModelReply)
        $narrative.data_checks = @('Moderate is unusually high for a tenant with no per-user MFA.')
        $payload = New-NarrativePayload -Summary (New-FixtureSummary) -Now $script:Now
        $html = New-NarrativeHtml -Narrative $narrative -Payload $payload
        $html | Should -Match 'Moderate is unusually high'
    }
}

Describe 'Get-NarrativeApiKey' {

    BeforeEach { $script:SavedKey = $env:EP_ANTHROPIC_API_KEY; $script:SavedGeneric = $env:ANTHROPIC_API_KEY }
    AfterEach { $env:EP_ANTHROPIC_API_KEY = $script:SavedKey; $env:ANTHROPIC_API_KEY = $script:SavedGeneric }

    It 'reads EP_ANTHROPIC_API_KEY' {
        $env:EP_ANTHROPIC_API_KEY = 'sk-test-ep'
        Get-NarrativeApiKey | Should -Be 'sk-test-ep'
    }

    It 'never falls back to the generic ANTHROPIC_API_KEY' {
        # A key set for another tool must not be picked up, and billed, by this one.
        $env:EP_ANTHROPIC_API_KEY = $null
        $env:ANTHROPIC_API_KEY = 'sk-test-generic'
        { Get-NarrativeApiKey } | Should -Throw '*EP_ANTHROPIC_API_KEY*'
    }

    It 'reads a named SecretManagement secret first' {
        $env:EP_ANTHROPIC_API_KEY = 'sk-test-ep'
        function Get-Secret { param($Name, [switch]$AsPlainText) if ($Name -eq 'claude' -and $AsPlainText) { 'sk-test-vault' } }
        Get-NarrativeApiKey -ApiKeyName 'claude' | Should -Be 'sk-test-vault'
    }

    It 'falls back to the vault secret EP_ANTHROPIC_API_KEY when the variable is unset' {
        $env:EP_ANTHROPIC_API_KEY = $null
        function Get-Secret { param($Name, [switch]$AsPlainText) if ($Name -ceq 'EP_ANTHROPIC_API_KEY' -and $AsPlainText) { 'sk-test-default-vault' } }
        Get-NarrativeApiKey | Should -Be 'sk-test-default-vault'
    }

    It 'prefers the environment variable over the default vault secret' {
        # A key set for this session is a deliberate choice; the stored one is the standing default.
        $env:EP_ANTHROPIC_API_KEY = 'sk-test-ep'
        function Get-Secret { 'sk-test-default-vault' }
        Get-NarrativeApiKey | Should -Be 'sk-test-ep'
    }

    It 'treats a missing or locked vault secret as no key, and says where to put one' {
        $env:EP_ANTHROPIC_API_KEY = $null
        function Get-Secret { throw 'The secret EP_ANTHROPIC_API_KEY was not found.' }
        { Get-NarrativeApiKey } | Should -Throw '*Set-Secret -Name EP_ANTHROPIC_API_KEY*'
    }

    It 'never reads a generic ANTHROPIC_API_KEY secret from the vault' {
        $env:EP_ANTHROPIC_API_KEY = $null
        function Get-Secret { param($Name) if ($Name -eq 'ANTHROPIC_API_KEY') { 'sk-test-generic' } else { throw 'not found' } }
        { Get-NarrativeApiKey } | Should -Throw '*EP_ANTHROPIC_API_KEY*'
    }
}

Describe 'The script end to end, with the API mocked' {

    BeforeAll {
        $script:Out = Join-Path ([System.IO.Path]::GetTempPath()) "narrative-$(New-Guid)"
        New-Item -ItemType Directory -Path $script:Out | Out-Null
    }
    AfterAll { Remove-Item -LiteralPath $script:Out -Recurse -Force -ErrorAction SilentlyContinue }

    BeforeEach { $script:SavedKey = $env:EP_ANTHROPIC_API_KEY }
    AfterEach { $env:EP_ANTHROPIC_API_KEY = $script:SavedKey }

    It 'posts once to the Messages API with the key in its header and writes the page' {
        # The mock runs in the script's scope, not the test's, so the request is checked with
        # parameter filters rather than captured into a test variable.
        $env:EP_ANTHROPIC_API_KEY = 'sk-test-e2e'
        Mock Invoke-RestMethod { New-ModelReply }
        $target = Join-Path $script:Out 'narrative.html'

        New-FixtureSummary | & $script:NarrativePath -OutputPath $target -SkipAclHardening -Now $script:Now 6>$null

        Should -Invoke Invoke-RestMethod -Times 1 -Exactly
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'POST' -and $Uri -ceq 'https://api.anthropic.com/v1/messages' -and
            $Headers['x-api-key'] -eq 'sk-test-e2e' -and $Headers['anthropic-version'] -and
            $Headers['anthropic-beta'] -match 'server-side-fallback' -and $Body -notmatch 'sk-test-e2e'
        }
        foreach ($identifier in $script:Identifiers) {
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly -ParameterFilter { $Body.Contains($identifier) }
        }

        Test-Path -LiteralPath $target | Should -BeTrue
        Get-Content -LiteralPath $target -Raw | Should -Match 'Twenty-seven'
    }

    It 'shows the payload and makes no request with -ShowPayload' {
        $env:EP_ANTHROPIC_API_KEY = $null
        Mock Invoke-RestMethod { throw 'no request expected' }
        $shown = New-FixtureSummary | & $script:NarrativePath -ShowPayload -Now $script:Now 6>$null
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
        $request = ($shown -join "`n") | ConvertFrom-Json
        $request.messages[0].content | Should -Match '"BlockedAtRetirement": 27'
    }

    It 'dates Today from the local clock when -Now is not given, either side of UTC' -Skip:$IsWindows {
        # The default was the UTC clock, so an evening run west of UTC was dated tomorrow.
        # CI runners keep UTC, where local and UTC agree and the old default would pass, so
        # each zone runs in its own pwsh (TZ is read at process start). Between UTC+14 and
        # UTC-12 the local date is off the UTC date at every hour, so one of them always
        # tells the two defaults apart. TZ does not set the zone on Windows; Ubuntu CI runs it.
        $summaryPath = Join-Path $TestDrive 'summary.json'
        New-FixtureSummary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $summaryPath
        $probe = Join-Path $TestDrive 'probe.ps1'
        Set-Content -LiteralPath $probe -Value @'
param([string]$Narrative, [string]$Summary)
$env:EP_ANTHROPIC_API_KEY = $null
$before = (Get-Date).ToString('yyyy-MM-dd')
$shown = Get-Content -Raw -LiteralPath $Summary | ConvertFrom-Json | & $Narrative -ShowPayload 6>$null
$after = (Get-Date).ToString('yyyy-MM-dd')
$content = (($shown -join "`n") | ConvertFrom-Json).messages[0].content
$today = [regex]::Match($content, '"Today": "(\d{4}-\d{2}-\d{2})"').Groups[1].Value
[pscustomobject]@{ Today = $today; Local = @($before, $after); Utc = [datetime]::UtcNow.ToString('yyyy-MM-dd') } |
    ConvertTo-Json -Compress
'@
        $previousTz = $env:TZ
        $offUtc = 0
        try {
            foreach ($zone in 'Pacific/Kiritimati', 'Etc/GMT+12') {
                $env:TZ = $zone
                $result = pwsh -NoProfile -NonInteractive -File $probe -Narrative $script:NarrativePath -Summary $summaryPath |
                    ConvertFrom-Json
                $result.Today | Should -BeIn $result.Local -Because "Today in $zone is the local date"
                if ($result.Today -ne $result.Utc) { $offUtc++ }
            }
        }
        finally { $env:TZ = $previousTz }
        $offUtc | Should -BeGreaterThan 0 -Because 'one zone must put the local date off UTC, or this proves nothing'
    }

    It 'stops before any request when no key is set, and names where to put one' {
        $env:EP_ANTHROPIC_API_KEY = $null
        # Stands in for the default vault, so a key stored on the machine running the tests
        # cannot turn this into a passing request.
        function Get-Secret { throw 'not found' }
        Mock Invoke-RestMethod { throw 'no request expected' }
        { New-FixtureSummary | & $script:NarrativePath -OutputPath (Join-Path $script:Out 'nokey.html') -SkipAclHardening -Now $script:Now 6>$null } |
            Should -Throw '*EP_ANTHROPIC_API_KEY*'
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
        Test-Path -LiteralPath (Join-Path $script:Out 'nokey.html') | Should -BeFalse
    }

    It 'writes no page when the model refuses' {
        $env:EP_ANTHROPIC_API_KEY = 'sk-test-e2e'
        Mock Invoke-RestMethod { New-ModelReply -StopReason 'refusal' }
        $target = Join-Path $script:Out 'refused.html'
        { New-FixtureSummary | & $script:NarrativePath -OutputPath $target -SkipAclHardening -Now $script:Now 6>$null } |
            Should -Throw '*refusal*'
        Test-Path -LiteralPath $target | Should -BeFalse
    }

    It 'never puts the key into an error, even when the request fails' {
        $env:EP_ANTHROPIC_API_KEY = 'sk-test-secret-value'
        Mock Invoke-RestMethod { throw "401 Unauthorized for header x-api-key=$($Headers['x-api-key'])" }
        $caught = $null
        try {
            New-FixtureSummary | & $script:NarrativePath -OutputPath (Join-Path $script:Out 'fail.html') -SkipAclHardening -Now $script:Now 6>$null
        } catch { $caught = $_ }
        $caught | Should -Not -BeNullOrEmpty
        ($caught | Out-String) | Should -Not -Match 'sk-test-secret-value'
    }

    It 'picks the summary out of a -PassThru stream that also carries user rows' {
        $env:EP_ANTHROPIC_API_KEY = 'sk-test-e2e'
        Mock Invoke-RestMethod { New-ModelReply }
        $row = [PSCustomObject]@{ UserPrincipalName = 'priya.natarajan@contoso-example.com'; Risk = 'Critical' }
        @($row, (New-FixtureSummary)) | & $script:NarrativePath -OutputPath (Join-Path $script:Out 'rows.html') -SkipAclHardening -Now $script:Now 6>$null
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Body -notmatch 'priya|contoso' -and $Body -match 'BlockedAtRetirement' }
    }
}

Describe 'The narrative is opt-in' {

    It 'is never called by the assessment, the sweep or the GUI' {
        foreach ($path in (Get-AssessmentScriptPath), (Get-SweepScriptPath), (Get-SweepGuiScriptPath)) {
            Get-Content -LiteralPath $path -Raw | Should -Not -Match 'AiNarrative|api\.anthropic\.com'
        }
    }

    It 'reads no Graph data' {
        $text = Get-Content -LiteralPath $script:NarrativePath -Raw
        $text | Should -Not -Match 'Invoke-MgGraphRequest|Connect-MgGraph|graph\.microsoft\.com'
    }
}
