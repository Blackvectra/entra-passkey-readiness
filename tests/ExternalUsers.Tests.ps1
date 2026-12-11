#Requires -Version 7.4
#Requires -Modules Pester

# Cover for reporting external users with only a phone as a separate group.
#
# Passkey (FIDO2) registration "isn't supported for external users in the resource tenant"
# (https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues),
# and Microsoft plans to add passkey support for B2B users (Q1 2027 as of December 2026)
# (https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-faq).
# The stopped headline's instruction is "register a passkey", so an external user counted in
# it is a person the campaign cannot clear. They are counted beside it as ExternalPhoneOnly,
# over the same candidate rows, and every surface that names the headline names them apart.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @(
            'Get-PropertyValue'
            'ConvertTo-SafeHtml'
            'Protect-OutputFile'
            'Get-RemediationStep'
            'Get-MfaEnforcementStatement'
            'Get-RetirementWording'
            'Get-ExecutiveSummary'
            'New-HtmlReport'
            'New-ProtectedDirectory', 'Write-ProtectedFile'
        ))
    . (Import-ScriptFunction -Path (Get-EstateReportScriptPath) -Name @('Get-Column', 'ConvertTo-Count', 'Get-EstateRollup', 'New-EstateReportHtml'))

    $script:SkipAclHardening = $true
    $script:AssessmentText = Get-Content -LiteralPath (Get-AssessmentScriptPath) -Raw
    $script:SweepText = Get-Content -LiteralPath (Get-SweepScriptPath) -Raw
    $script:Columns = Get-ScriptArrayVariable -Path (Get-AssessmentScriptPath) -Name 'AssessmentColumns'
    $script:SweepColumns = Get-ScriptArrayVariable -Path (Get-SweepScriptPath) -Name 'columns'
    $script:Before = [datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local)
    $script:After = [datetime]::new(2027, 8, 1, 9, 0, 0, [System.DateTimeKind]::Local)

    function New-ExternalSummary {
        param([hashtable]$Override = @{})
        $base = [ordered]@{
            TenantId = 'c0ffee00-1111-4222-8333-444455556666'; EnabledUsersAssessed = 48
            RegistrationCampaignState = 'default (Microsoft managed)'
            PolicyMigrationState = 'migrationComplete'
            CaPoliciesRequiringMfa = 'Require MFA for all users [enabled]'
            SmsPolicyState = 'enabled'; VoicePolicyState = 'enabled'
            SmsPolicyInclude = 'All enabled users (members and guests)'; SmsPolicyExclude = ''
            VoicePolicyInclude = ''; VoicePolicyExclude = ''
            InSmsPolicyScope = 7; InVoicePolicyScope = 4; MigrationCandidates = 10
            Critical = 2; High = 3; Moderate = 2; Low = 3; PasswordlessCapableInScope = 2
            BlockedAtRetirement = 4; BlockedAdminsAtRetirement = 2; UsersDefaultingToPhonePrompt = 1
            ExternalPhoneOnly = 3
            UnrecognizedMethods = ''
            UsersMissingFromReport = 0; OldestReportRowUtc = '2026-08-15T03:12:44Z'
            OutputPath = 'C:\evidence\contoso.csv'
        }
        foreach ($key in $Override.Keys) { $base[$key] = $Override[$key] }
        [PSCustomObject]$base
    }
}

Describe 'The row says who is external' {

    It 'writes ExternalUser right after RetirementDate, in a 22-column CSV' {
        $index = [array]::IndexOf([string[]]$script:Columns, 'RetirementDate')
        $script:Columns[$index + 1] | Should -BeExactly 'ExternalUser'
        $script:Columns.Count | Should -Be 22
    }

    It 'gives an external user with only a phone the external next step, not the passkey one' {
        $script:AssessmentText | Should -Match '\$externalPhoneOnly = \$onlyPhoneBasedMfa -and \$isExternal -and -not \$isExcluded'
        $script:AssessmentText | Should -Match 'elseif \(\$externalPhoneOnly\) \{ \(Get-RetirementWording -Now \$assessmentStartUtc\)\.ExternalNextStep \}'
    }
}

Describe 'The summary counts the external group apart, over the same population' {

    It 'leaves external users out of BlockedAtRetirement and its parts' {
        foreach ($field in 'BlockedAtRetirement', 'BlockedAdminsAtRetirement') {
            $script:AssessmentText | Should -Match "$field\s+= @\(\`$candidateRows \| Where-Object \{ \`$_\.BlockedAtRetirement -and -not \`$_\.ExternalUser"
        }
        foreach ($field in 'BlockedFromFeb1', 'BlockedFromJul1') {
            $script:AssessmentText | Should -Match "$field\s+= \`$\(if \(\`$privilegeSet\.GlobalAdminComplete\) \{ @\(\`$candidateRows \| Where-Object \{ \`$_\.BlockedAtRetirement -and -not \`$_\.ExternalUser"
        }
    }

    It 'counts ExternalPhoneOnly over $candidateRows, the population BlockedAtRetirement is counted over' {
        # Same rows, same flag, split by ExternalUser: the two add up to every candidate row
        # flagged BlockedAtRetirement, and neither depends on the Global Administrator read.
        $script:AssessmentText | Should -Match 'ExternalPhoneOnly\s+= @\(\$candidateRows \| Where-Object \{ \$_\.BlockedAtRetirement -and \$_\.ExternalUser \}\)\.Count'
    }

    It 'leaves external users out of the scope counts that hang off the headline' {
        $script:AssessmentText | Should -Match '\$blockedRows = @\(\$rows \| Where-Object \{ \$_\.BlockedAtRetirement -and -not \$_\.ExternalUser \}\)'
    }

    It 'carries the count through the sweep: on the row and in the columns written' {
        $script:SweepText | Should -Match "ExternalPhoneOnly\s+= & \`$get 'ExternalPhoneOnly'"
        $script:SweepColumns | Should -Contain 'ExternalPhoneOnly'
    }
}

Describe 'Sentences about the external group' {

    It 'has external sentences in both tenses of the later date' {
        foreach ($at in $script:Before, $script:After) {
            $wording = Get-RetirementWording -Now $at
            foreach ($name in 'ExternalLine', 'ExternalNextStep', 'ExternalSummary') {
                $wording.$name | Should -Not -BeNullOrEmpty -Because "$name is read on $at"
            }
        }
    }

    It 'gives the surviving-method advice and never asks for a passkey, <When>' -ForEach @(
        @{ When = 'before 1 July'; At = [datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local) }
        @{ When = 'after 1 July'; At = [datetime]::new(2027, 8, 1, 9, 0, 0, [System.DateTimeKind]::Local) }
    ) {
        $wording = Get-RetirementWording -Now $At
        foreach ($name in 'ExternalLine', 'ExternalNextStep') {
            $wording.$name | Should -Match 'Microsoft Authenticator or another surviving method in this tenant'
            $wording.$name | Should -Match 'cross-tenant access settings'
            $wording.$name | Should -Not -Match 'have (them|each) register a passkey|register a passkey or'
        }
        foreach ($name in 'ExternalLine', 'ExternalNextStep', 'ExternalSummary', 'LaterTile', 'LaterBlockedLine') {
            $wording.$name | Should -Not -Match 'locked out'
        }
    }

    It 'speaks of 1 July in the future before it, and as passed after it' {
        (Get-RetirementWording -Now $script:Before).ExternalNextStep | Should -Match 'Before 2027-07-01'
        $after = Get-RetirementWording -Now $script:After
        foreach ($name in 'ExternalLine', 'ExternalNextStep', 'ExternalSummary') {
            $after.$name | Should -Match 'has passed'
            $after.$name | Should -Not -Match 'Before 2027-07-01|gives them until'
        }
    }

    It 'cites no planned quarter, and points at the known-issues page instead, <When>' -ForEach @(
        @{ When = 'before 1 July'; At = [datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local) }
        @{ When = 'after 1 July'; At = [datetime]::new(2027, 8, 1, 9, 0, 0, [System.DateTimeKind]::Local) }
    ) {
        # A ticket stays open for weeks and a CSV is reread months later. "Planned for Q1
        # 2027" in either reads as stale the day that quarter ends, and as wrong the day
        # Microsoft ships early or late. The known-issues page is the one that changes.
        $wording = Get-RetirementWording -Now $At
        foreach ($name in @($wording.PSObject.Properties.Name)) {
            [string]$wording.$name | Should -Not -Match '\bQ[1-4]\b|quarter' -Because "$name is printed on reports and tickets"
        }
        $wording.ExternalNextStep | Should -Match ([regex]::Escape('how-to-authentication-passkeys-fido2#known-issues'))
    }

    It 'has privileged external advice that keeps the surviving method and asks for no passkey, <When>' -ForEach @(
        @{ When = 'before 1 July'; At = [datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local) }
        @{ When = 'after 1 July'; At = [datetime]::new(2027, 8, 1, 9, 0, 0, [System.DateTimeKind]::Local) }
    ) {
        $step = (Get-RetirementWording -Now $At).ExternalPrivilegedNextStep
        $step | Should -Not -BeNullOrEmpty
        $step | Should -Match 'passkeys-fido2#known-issues'
        $step | Should -Match 'already hold'
        $step | Should -Match 'trust MFA from their home tenant'
        $step | Should -Match 'still needs'
        $step | Should -Not -Match 'Direct the user to register a passkey|FIDO2 security key'
    }

    It 'gives every privileged external row that advice as its NextStep, not the passkey one' {
        $script:AssessmentText | Should -Match "elseif \(\`$isExternal -and \`$rowRisk -eq 'Critical'\) \{ \(Get-RetirementWording -Now \`$assessmentStartUtc\)\.ExternalPrivilegedNextStep \}"
    }

    It 'has external advice for everyone else in scope that keeps them out of the campaign, <When>' -ForEach @(
        @{ When = 'before 1 July'; At = [datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local) }
        @{ When = 'after 1 July'; At = [datetime]::new(2027, 8, 1, 9, 0, 0, [System.DateTimeKind]::Local) }
    ) {
        $step = (Get-RetirementWording -Now $At).ExternalOtherNextStep
        $step | Should -Not -BeNullOrEmpty
        $step | Should -Match 'passkeys-fido2#known-issues'
        $step | Should -Match 'Leave them out of the passkey registration campaign'
        $step | Should -Match 'trust MFA from their home tenant'
        $step | Should -Not -Match 'Include in the passkey registration campaign|Direct the user to register a passkey'
    }

    It 'gives every other High-band external row that advice as its NextStep' {
        $script:AssessmentText | Should -Match "elseif \(\`$isExternal -and \`$rowRisk -eq 'High'\) \{ \(Get-RetirementWording -Now \`$assessmentStartUtc\)\.ExternalOtherNextStep \}"
    }

    It 'gives Moderate external advice a method they can confirm, whatever the legacy state, <State> <When>' -ForEach @(
        foreach ($state in 'disabled', '', '(unreadable)', 'enabled') {
            @{ State = $(if ($state) { $state } else { '(not read)' }); Value = $state; When = 'before 1 July'; At = [datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local); Tense = 'cannot be registered for external users in this tenant yet' }
            @{ State = $(if ($state) { $state } else { '(not read)' }); Value = $state; When = 'after 1 July'; At = [datetime]::new(2027, 8, 1, 9, 0, 0, [System.DateTimeKind]::Local); Tense = 'could not be registered for external users in this tenant when assessed' }
        }
    ) {
        # The Moderate advice is "confirm a phishing-resistant method, then remove the
        # phone". For an external user that is a passkey they cannot register here.
        $script:PerUserMfaUnreadable = '(unreadable)'
        $script:PerUserMfaNotChecked = '(not checked)'
        $step = Get-RemediationStep -Risk 'Moderate' -HasPhoneMethodRegistered $true -UserType 'Guest' `
            -PhoneMethodsRegistered 'mobilePhone' -PerUserMfaState $Value -ExternalUser -Now $At
        $step | Should -Not -Match 'phishing-resistant'
        $step | Should -Match 'confirm Microsoft Authenticator or another surviving method in this tenant, or MFA trusted from their home tenant'
        $step | Should -Match "a passkey $Tense"
        $step | Should -Match 'passkeys-fido2#known-issues'
        $step | Should -Match 'then remove mobilePhone\.'
    }

    It 'keeps the phishing-resistant advice for internal Moderate users' {
        $script:PerUserMfaUnreadable = '(unreadable)'
        $script:PerUserMfaNotChecked = '(not checked)'
        foreach ($state in 'disabled', '', '(unreadable)') {
            $step = Get-RemediationStep -Risk 'Moderate' -HasPhoneMethodRegistered $true -UserType 'Member' `
                -PhoneMethodsRegistered 'mobilePhone' -PerUserMfaState $state -Now $script:Before
            $step | Should -Match 'confirm a phishing-resistant method, then remove mobilePhone\.'
            $step | Should -Not -Match 'external'
        }
    }

    It 'passes the external flag from the row, and from older rows on the fallback paths' {
        $script:AssessmentText | Should -Match '-PerUserMfaState \$perUserMfaState -ExternalUser:\$isExternal -Now \$assessmentStartUtc'
        ([regex]::Matches($script:AssessmentText, "-ExternalUser:\(Test-RowFlag \(Get-PropertyValue \`$[Rr]ow 'ExternalUser'\)\)")).Count | Should -Be 2
    }

    It 'cites no planned quarter in the external ticket body' {
        $script:AssessmentText | Should -Not -Match 'plans passkey support for external users for Q'
        $script:AssessmentText | Should -Match 'known-issues page no longer lists external users'
    }

    It 'no longer puts external users in the later stopped count' {
        foreach ($at in $script:Before, $script:After) {
            (Get-RetirementWording -Now $at).LaterBlockedLine | Should -Not -Match 'external'
        }
    }
}

Describe 'Reports name the external group beside the headline, not in it' {

    It 'adds a separate paragraph to the executive summary, in the singular for one' {
        $text = (Get-ExecutiveSummary -Summary (New-ExternalSummary) -InScopeCount 7 -Now $script:Before) -join "`n"
        $text | Should -Match 'Separately, 3 are external users'
        $one = (Get-ExecutiveSummary -Summary (New-ExternalSummary @{ ExternalPhoneOnly = 1 }) -InScopeCount 7 -Now $script:Before) -join "`n"
        $one | Should -Match 'Separately, 1 is an external user whose'
    }

    It 'says nothing about external users for a summary that predates the field' {
        $summary = New-ExternalSummary
        $summary.PSObject.Properties.Remove('ExternalPhoneOnly')
        $text = (Get-ExecutiveSummary -Summary $summary -InScopeCount 7 -Now $script:Before) -join "`n"
        $text | Should -Not -Match 'external users'
    }

    It 'shows a note under the headline in the HTML report' {
        $path = Join-Path ([System.IO.Path]::GetTempPath()) "$([guid]::NewGuid().ToString('n')).html"
        try {
            New-HtmlReport -Summary (New-ExternalSummary) -Rows @() -Path $path -SkipAclHardening -Now $script:Before | Out-Null
            $html = Get-Content -LiteralPath $path -Raw
            $html | Should -Match '<strong>3</strong> are external users whose only MFA method here is a phone'
            $html | Should -Match 'They are not in the number above'
        }
        finally { Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue }
    }

    It 'shows the group beside the stranded count in the estate report, and nothing for an older sweep' {
        $rows = @(
            [PSCustomObject]@{ Customer = 'Contoso'; Status = 'Success'; AssessmentConfidence = 'Complete'; PolicyMigrationState = 'migrationComplete'
                BlockedAtRetirement = 4; BlockedAdminsAtRetirement = 0; ExternalPhoneOnly = 2; Critical = 0; High = 4; MigrationCandidates = 10; EnabledUsersAssessed = 20; Error = '' }
            [PSCustomObject]@{ Customer = 'Northwind'; Status = 'Success'; AssessmentConfidence = 'Complete'; PolicyMigrationState = 'migrationComplete'
                BlockedAtRetirement = 0; BlockedAdminsAtRetirement = 0; ExternalPhoneOnly = 1; Critical = 0; High = 1; MigrationCandidates = 5; EnabledUsersAssessed = 9; Error = '' }
            [PSCustomObject]@{ Customer = 'Fabrikam'; Status = 'Success'; AssessmentConfidence = 'Complete'; PolicyMigrationState = 'migrationComplete'
                BlockedAtRetirement = 3; BlockedAdminsAtRetirement = 0; Critical = 0; High = 3; MigrationCandidates = 6; EnabledUsersAssessed = 8; Error = '' }
        )
        $html = New-EstateReportHtml -Rollup (Get-EstateRollup -Rows $rows) -Heading 'Estate' -GeneratedAt ([datetime]'2026-12-11T12:00:00') -SourceName 's.csv'
        $html | Should -Match "<strong>4</strong> <span class='sub'>\(\+2 external\)</span>"
        $html | Should -Match "0 <span class='sub'>\(\+1 external\)</span>"
        $html | Should -Match '<strong>3</strong></td>' -Because 'a sweep from an older build has no column and shows no note'
    }
}
