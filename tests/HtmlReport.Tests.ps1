#Requires -Version 7.4
#Requires -Modules Pester

# Covers the client-facing HTML report.
#
# Two things are worth regression-testing here. The executive summary states numbers a
# client will quote back, so an arithmetic slip becomes a factual error in a deliverable.
# And the report's security posture is a property of the generated file, not of the
# generator: no scripts, no outbound requests, everything encoded.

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

    # New-HtmlReport reads this when deciding whether to harden the output file. It is
    # resolved dynamically from the enclosing scope by the dot-sourced function, which the
    # analyzer cannot see, hence the explicit scope qualifier.
    $script:SkipAclHardening = $true

    function New-TestSummary {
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
            UnrecognizedMethods = ''
            UsersMissingFromReport = 0; OldestReportRowUtc = '2026-08-15T03:12:44Z'
            OutputPath = 'C:\evidence\contoso.csv'
        }
        foreach ($key in $Override.Keys) { $base[$key] = $Override[$key] }
        return [PSCustomObject]$base
    }

    function New-TestRow {
        param(
            [string]$Risk = 'High', [string]$Name = 'Rowan Ellis',
            [string]$Upn = 'rowan.ellis@contoso.com', [bool]$Admin = $false,
            [bool]$Sms = $true, [bool]$Voice = $false, [bool]$Passwordless = $false,
            [string]$Phone = 'mobilePhone', [string]$Type = 'Member'
        )
        return [PSCustomObject]@{
            Risk = $Risk; Reason = 'Test reason.'
            NextStep = (Get-RemediationStep -Risk $Risk -HasPhoneMethodRegistered ([bool]$Phone) `
                    -UserType $Type -PhoneMethodsRegistered $Phone)
            DisplayName = $Name
            UserPrincipalName = $Upn; UserId = '11111111-1111-4111-8111-111111111111'
            UserType = $Type; IsAdmin = $Admin
            InSmsPolicyScope = $Sms; InVoicePolicyScope = $Voice
            HasPhoneMethodRegistered = [bool]$Phone; PhoneMethodsRegistered = $Phone
            AllMethodsRegistered = $Phone; IsPasswordlessCapable = $Passwordless
        }
    }
}

Describe 'Get-ExecutiveSummary' {

    It 'leads with the candidate count against the assessed population' {
        $text = (Get-ExecutiveSummary -Summary (New-TestSummary) -InScopeCount 7) -join ' '
        $text | Should -Match '10 of 48 enabled users are migration candidates'
    }

    It 'states how many cannot satisfy MFA after retirement, as Critical plus High' {
        $text = (Get-ExecutiveSummary -Summary (New-TestSummary) -InScopeCount 7) -join ' '
        $text | Should -Match '5 of them have no phishing-resistant method'
    }

    It 'computes the readiness percentage against distinct in-scope users, not the sum of both policies' {
        # SMS scope 7 + voice scope 4 sums to 11, but only 7 distinct users are in scope.
        # Summing them reports a tenant as having more users in scope than it has users.
        $text = (Get-ExecutiveSummary -Summary (New-TestSummary) -InScopeCount 7) -join ' '

        $text | Should -Match '2 of the 7 users in policy scope \(29%\)'
        $text | Should -Not -Match 'of the 11 users in policy scope'
    }

    It 'calls out privileged accounts as the first priority when Critical is non-zero' {
        $text = (Get-ExecutiveSummary -Summary (New-TestSummary) -InScopeCount 7) -join ' '
        $text | Should -Match '2 of those accounts hold a privileged role'
        $text | Should -Match 'emergency-access'
    }

    It 'omits the privileged paragraph when there are no Critical findings' {
        $summary = New-TestSummary @{ Critical = 0 }
        $text = (Get-ExecutiveSummary -Summary $summary -InScopeCount 7) -join ' '
        $text | Should -Not -Match 'privileged role'
    }

    It 'flags the Moderate population as likely legacy per-user MFA' {
        $text = (Get-ExecutiveSummary -Summary (New-TestSummary) -InScopeCount 7) -join ' '
        $text | Should -Match 'legacy per-user MFA'
    }

    It 'does not report a clean tenant as finished when only the modern policy is clear' {
        # Zero candidates is the result most likely to be misread as "nothing to do".
        # Legacy per-user MFA is unreadable here and must be named in that case.
        $summary = New-TestSummary @{
            MigrationCandidates = 0; Critical = 0; High = 0; Moderate = 0; Low = 0
            InSmsPolicyScope = 0; InVoicePolicyScope = 0; PasswordlessCapableInScope = 0
        }
        $text = (Get-ExecutiveSummary -Summary $summary -InScopeCount 0) -join ' '

        $text | Should -Match 'no measurable exposure'
        $text | Should -Match 'not the same as no exposure'
        $text | Should -Match 'legacy MFA portal'
    }

    It 'explains users missing from the registration report when there are any' {
        $summary = New-TestSummary @{ UsersMissingFromReport = 6 }
        $text = (Get-ExecutiveSummary -Summary $summary -InScopeCount 7) -join ' '
        $text | Should -Match '6 enabled user\(s\) had no row'
    }

    It 'does not divide by zero when nothing is in policy scope but candidates exist' {
        $summary = New-TestSummary @{ InSmsPolicyScope = 0; InVoicePolicyScope = 0; PasswordlessCapableInScope = 0 }
        { Get-ExecutiveSummary -Summary $summary -InScopeCount 0 } | Should -Not -Throw
    }
}

Describe 'The report states what this run read about MFA enforcement' {

    # The report once said legacy per-user MFA "cannot be read by this assessment" and that
    # Conditional Access "is not evaluated here" after the tool had started reading both. On
    # a live tenant with neither in force it sent the client to the legacy MFA portal and
    # never said that nothing required MFA at all. A summary that predates those fields
    # keeps the old caveat, which the tests above hold.

    BeforeAll {
        $script:Clean = @{
            MigrationCandidates = 0; Critical = 0; High = 0; Moderate = 0; Low = 0
            InSmsPolicyScope = 0; InVoicePolicyScope = 0; PasswordlessCapableInScope = 0
            LegacyPerUserMfaChecked = $true; LegacyPerUserMfaUnreadable = 0
        }
    }

    It 'leads a clean tenant with no MFA requirement anywhere, and drops the stale caveat' {
        $o = $script:Clean.Clone(); $o.CaMfaPoliciesEnabled = 0; $o.LegacyPerUserMfaInForce = 0
        $text = (Get-ExecutiveSummary -Summary (New-TestSummary $o) -InScopeCount 0) -join ' '

        $text | Should -Match 'No enabled Conditional Access policy requires MFA'
        $text | Should -Match 'security defaults'
        $text | Should -Not -Match 'cannot be read'
        $text | Should -Not -Match 'legacy MFA portal'
    }

    It 'warns against turning per-user MFA off when it is the only MFA in force' {
        $o = $script:Clean.Clone(); $o.CaMfaPoliciesEnabled = 0; $o.LegacyPerUserMfaInForce = 3
        $text = (Get-ExecutiveSummary -Summary (New-TestSummary $o) -InScopeCount 0) -join ' '

        $text | Should -Match '3 users have legacy per-user MFA turned on'
        $text | Should -Match 'only once that policy covers'
    }

    It 'states the per-user count without alarm when Conditional Access requires MFA' {
        $o = $script:Clean.Clone(); $o.CaMfaPoliciesEnabled = 2; $o.LegacyPerUserMfaInForce = 0
        $text = (Get-ExecutiveSummary -Summary (New-TestSummary $o) -InScopeCount 0) -join ' '

        $text | Should -Match '2 enabled Conditional Access policies require MFA'
        $text | Should -Not -Match 'cannot be read'
        $text | Should -Not -Match 'password alone'
    }

    It 'puts the missing MFA requirement first on a tenant that also has candidates' {
        $summary = New-TestSummary @{ CaMfaPoliciesEnabled = 0; LegacyPerUserMfaChecked = $true
                                      LegacyPerUserMfaInForce = 0; LegacyPerUserMfaUnreadable = 0 }
        $paragraphs = @(Get-ExecutiveSummary -Summary $summary -InScopeCount 7)
        $paragraphs[0] | Should -Match 'No enabled Conditional Access policy requires MFA'
    }

    It 'says nothing about enforcement it was not given' {
        (Get-MfaEnforcementStatement -Summary (New-TestSummary)).Paragraph | Should -BeNullOrEmpty
    }

    It 'renders no stale "cannot read" or "not evaluated" claims in the HTML' {
        $o = $script:Clean.Clone(); $o.CaMfaPoliciesEnabled = 0; $o.LegacyPerUserMfaInForce = 0
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ("mfa-" + [guid]::NewGuid() + '.html')
        try {
            New-HtmlReport -Summary (New-TestSummary $o) -Rows @() -Path $path -SkipAclHardening | Out-Null
            $html = Get-Content -LiteralPath $path -Raw
            $html | Should -Not -Match 'cannot read legacy per-user MFA'
            $html | Should -Not -Match 'not readable from the Graph surface'
            $html | Should -Not -Match 'Reading them requires beta endpoints'
            $html | Should -Not -Match 'Conditional Access is not evaluated here'
            $html | Should -Match 'No enabled Conditional Access policy requires MFA'
            $html | Should -Match 'Legacy per-user MFA state for every user'
        }
        finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }

    It 'keeps the old caveats in the HTML for a summary that predates the fields' {
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ("mfa-old-" + [guid]::NewGuid() + '.html')
        try {
            New-HtmlReport -Summary (New-TestSummary) -Rows @() -Path $path -SkipAclHardening | Out-Null
            $html = Get-Content -LiteralPath $path -Raw
            $html | Should -Match 'Reading them requires beta endpoints'
        }
        finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'The passkey cards show a measured zero as zero' {
    # A card blanked a 0 to 'not available' because PowerShell compares 0 -eq '' as true,
    # so a tenant with nobody missing from the report read as one the tool could not assess.

    It 'prints <_> as 0 when it is 0, and not available only when it is null' -ForEach @('UsersMissingFromReport', 'CampaignCandidates', 'UsersWithoutPasskey') {
        $field = $_
        foreach ($case in @(@{ Value = 0; Expect = '>0<' }, @{ Value = $null; Expect = '>not available<' })) {
            $path = Join-Path ([System.IO.Path]::GetTempPath()) ("zero-" + [guid]::NewGuid() + '.html')
            try {
                New-HtmlReport -Summary (New-TestSummary @{ $field = $case.Value; UsersWithPasskey = 1 }) -Rows @() -Path $path -SkipAclHardening | Out-Null
                $html = Get-Content -LiteralPath $path -Raw
                $card = [regex]::Match($html, '<div class="n">([^<]*)</div><div class="l">' + [regex]::Escape(@{
                            UsersMissingFromReport = 'Unknown status'; CampaignCandidates = 'SMS/voice, no passkey'; UsersWithoutPasskey = 'No passkey' }[$field]))
                $card.Success | Should -BeTrue
                ">$($card.Groups[1].Value)<" | Should -Be $case.Expect -Because "$field = $($case.Value)"
            }
            finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
        }
    }
}

Describe 'New-HtmlReport' {

    BeforeAll {
        # A folder of the test's own, never the shared temp root: Write-ProtectedFile refuses
        # a destination folder owned by another account, and /tmp is root's on a CI runner.
        $script:ReportDir = Join-Path ([System.IO.Path]::GetTempPath()) "report-test-$(New-Guid)"
        New-Item -ItemType Directory -Path $script:ReportDir | Out-Null
        $script:ReportPath = Join-Path $script:ReportDir 'report.html'
    }

    AfterAll {
        Remove-Item -LiteralPath $script:ReportDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    Context 'Security posture of the generated file' {

        BeforeAll {
            $rows = @(
                New-TestRow -Risk 'Critical' -Name 'Dale Hendricks' -Admin $true
                New-TestRow -Risk 'High' -Name 'Ingrid Solberg' -Type 'Guest'
                New-TestRow -Risk 'Moderate' -Name 'Rosalind Achebe' -Sms $false
                New-TestRow -Risk 'Low' -Name 'Safe Person' -Passwordless $true
            )
            New-HtmlReport -Summary (New-TestSummary) -Rows $rows -Path $script:ReportPath -Customer 'Contoso' | Out-Null
            $script:Html = Get-Content -LiteralPath $script:ReportPath -Raw
        }

        It 'contains no script tags' {
            $script:Html | Should -Not -Match '(?i)<script'
        }

        It 'makes no request to an external host' {
            # Self-contained is the promise: the report has to render identically when it
            # is opened offline from an archive in five years.
            $script:Html | Should -Not -Match '(?i)(src|href)\s*=\s*["'']?https?://'
            $script:Html | Should -Not -Match '(?i)@import'
        }

        It 'declares a content security policy that blocks execution and exfiltration' {
            # Read the policy from the meta tag in <head>, not from anywhere in the file: the
            # same text in a display name in the body would enforce nothing.
            $head = [regex]::Match($script:Html, '(?is)<head>(.*?)</head>').Groups[1].Value
            $meta = [regex]::Matches($head, '(?i)<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"')
            $meta.Count | Should -Be 1 -Because 'exactly one policy, so no second tag can widen it'

            $policy = @{}
            foreach ($d in $meta[0].Groups[1].Value -split ';') {
                $parts = $d.Trim() -split '\s+'
                if ($parts[0]) { $policy[$parts[0].ToLowerInvariant()] = @($parts | Select-Object -Skip 1) }
            }
            $policy['default-src'] | Should -Be @("'none'") -Because 'scripts, fetches, frames and fonts all fall back to it'
            $policy['form-action'] | Should -Be @("'none'") -Because 'form-action does not fall back to default-src'
            $policy['base-uri'] | Should -Be @("'none'") -Because 'base-uri does not fall back to default-src'
            foreach ($widening in 'script-src', 'script-src-elem', 'script-src-attr', 'connect-src', 'frame-src', 'object-src') {
                $policy.ContainsKey($widening) | Should -BeFalse -Because "$widening would override default-src 'none'"
            }
            $meta[0].Groups[1].Value | Should -Not -Match "(?i)'unsafe-eval'|https?:|\*"

            $head | Should -Match '(?i)<meta\s+name="referrer"\s+content="no-referrer"'
        }

        It 'encodes a display name containing markup instead of emitting it' {
            $hostile = New-TestRow -Risk 'Critical' -Name '<img src=x onerror=alert(1)>' -Admin $true
            New-HtmlReport -Summary (New-TestSummary) -Rows @($hostile) -Path $script:ReportPath -Customer 'Contoso' | Out-Null
            $html = Get-Content -LiteralPath $script:ReportPath -Raw

            $html | Should -Not -Match '<img src=x'
            $html | Should -Match '&lt;img src=x'
        }

        It 'encodes a hostile customer name supplied on the command line' {
            New-HtmlReport -Summary (New-TestSummary) -Rows @(New-TestRow) -Path $script:ReportPath `
                -Customer '</title><script>alert(1)</script>' | Out-Null
            $html = Get-Content -LiteralPath $script:ReportPath -Raw

            $html | Should -Not -Match '(?i)<script>alert'
        }
    }

    Context 'Content' {

        It 'groups findings into one section per actionable band' {
            $rows = @(
                New-TestRow -Risk 'Critical' -Admin $true
                New-TestRow -Risk 'High'
                New-TestRow -Risk 'Moderate' -Sms $false
            )
            New-HtmlReport -Summary (New-TestSummary) -Rows $rows -Path $script:ReportPath | Out-Null
            $html = Get-Content -LiteralPath $script:ReportPath -Raw

            ([regex]::Matches($html, 'class="band"')).Count | Should -Be 3
        }

        It 'excludes Low and Informational rows from the tables' {
            # They are in the CSV. Putting them here buries the accounts that matter.
            $rows = @(
                New-TestRow -Risk 'Critical' -Name 'Should Appear' -Admin $true
                New-TestRow -Risk 'Low' -Name 'ShouldNotAppearLow' -Passwordless $true
                New-TestRow -Risk 'Informational' -Name 'ShouldNotAppearInfo' -Sms $false -Phone ''
            )
            New-HtmlReport -Summary (New-TestSummary) -Rows $rows -Path $script:ReportPath | Out-Null
            $html = Get-Content -LiteralPath $script:ReportPath -Raw

            $html | Should -Match 'Should Appear'
            $html | Should -Not -Match 'ShouldNotAppearLow'
            $html | Should -Not -Match 'ShouldNotAppearInfo'
        }

        It 'renders an explicit empty state rather than a bare table when nothing is actionable' {
            $rows = @(New-TestRow -Risk 'Low' -Passwordless $true)
            New-HtmlReport -Summary (New-TestSummary) -Rows $rows -Path $script:ReportPath | Out-Null
            $html = Get-Content -LiteralPath $script:ReportPath -Raw

            $html | Should -Match 'No Critical, High, or Moderate findings'
            $html | Should -Match 'legacy per-user MFA'
        }

        It 'survives an empty row set' {
            { New-HtmlReport -Summary (New-TestSummary) -Rows @() -Path $script:ReportPath } | Should -Not -Throw
        }

        It 'marks privileged accounts in the table' {
            New-HtmlReport -Summary (New-TestSummary) -Rows @(New-TestRow -Risk 'Critical' -Admin $true) `
                -Path $script:ReportPath | Out-Null
            (Get-Content -LiteralPath $script:ReportPath -Raw) | Should -Match 'class="admin">ADMIN'
        }

        It 'prints both deadline dates with the correct meaning' {
            New-HtmlReport -Summary (New-TestSummary) -Rows @(New-TestRow) -Path $script:ReportPath | Out-Null
            $html = Get-Content -LiteralPath $script:ReportPath -Raw

            $html | Should -Match '1 September 2026'
            $html | Should -Match '1 February 2027'
            # 2027-01-28 is not published by Microsoft and must not reappear.
            $html | Should -Not -Match '28 January 2027'
        }

        It 'repeats table headers across printed pages' {
            # Without this a multi-page band table is unreadable from page two onward, and
            # this report is routinely printed to PDF for client delivery.
            New-HtmlReport -Summary (New-TestSummary) -Rows @(New-TestRow) -Path $script:ReportPath | Out-Null
            (Get-Content -LiteralPath $script:ReportPath -Raw) | Should -Match 'thead \{ display: table-header-group'
        }
    }
}

Describe 'The countdown tiles count whole calendar days' {
    # The retirement tile rounded a fractional day count: an afternoon run on 10 December
    # 2026 read 52.25 days and printed 52, a morning run printed 53, and the narrative
    # drafted from the same summary said 53. A countdown to a date counts dates.

    It 'shows 53 days on 10 December 2026 at <_>:30 local time' -ForEach @(0, 6, 11, 13, 18, 23) {
        $hour = $_
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ("countdown-" + [guid]::NewGuid() + '.html')
        try {
            $at = [datetime]::new(2026, 12, 10, $hour, 30, 0, [System.DateTimeKind]::Local)
            New-HtmlReport -Summary (New-TestSummary @{ AssessmentTimeUtc = $at }) -Rows @() -Path $path -SkipAclHardening | Out-Null
            $html = Get-Content -LiteralPath $path -Raw
            $html | Should -Match '<div class="d">53 days</div><div class="t"><strong>1 February 2027</strong>'
        }
        finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }

    It 'shows 1 day on the evening before retirement, not 0' {
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ("countdown-" + [guid]::NewGuid() + '.html')
        try {
            $at = [datetime]::new(2027, 1, 31, 20, 0, 0, [System.DateTimeKind]::Local)
            New-HtmlReport -Summary (New-TestSummary @{ AssessmentTimeUtc = $at }) -Rows @() -Path $path -SkipAclHardening | Out-Null
            (Get-Content -LiteralPath $path -Raw) | Should -Match '<div class="d">1 day</div><div class="t"><strong>1 February 2027</strong>'
        }
        finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Sentences about the retirement change tense once it has passed' {
    # Written once in the future tense, the report and console went on warning about
    # 1 February 2027 on every run after it. The tense follows the assessment's date.

    BeforeAll {
        # Future-tense phrasing about the date: a verb that has not happened yet, a deadline
        # still to beat, or "stopped ... on" the date as an event to come.
        $script:FutureTense = '\b(will|lose|loses|disappears|stop working|is retired|retires)\b[^.]*(2027-02-01|1 February 2027)|zero before the date|before (2027-02-01|1 February 2027)|\bis retired\b|stopped at sign-in on (2027-02-01|1 February 2027)'
    }

    It 'gives both tenses the same set of sentences' {
        $before = Get-RetirementWording -Now ([datetime]::new(2027, 1, 31, 23, 0, 0, [System.DateTimeKind]::Local))
        $after = Get-RetirementWording -Now ([datetime]::new(2027, 2, 1, 0, 30, 0, [System.DateTimeKind]::Local))
        $before.Passed | Should -BeFalse
        $after.Passed | Should -BeTrue
        @($after.PSObject.Properties.Name) | Should -Be @($before.PSObject.Properties.Name)
    }

    It 'tells nobody after the date that something still happens on it' {
        $after = Get-RetirementWording -Now ([datetime]::new(2027, 3, 1, 9, 0, 0, [System.DateTimeKind]::Local))
        foreach ($property in $after.PSObject.Properties | Where-Object Name -ne 'Passed') {
            $property.Value | Should -Not -Match $script:FutureTense -Because "$($property.Name) is read after the date"
        }
    }

    It 'says <When> the date that users are stopped at sign-in, never locked out' -ForEach @(
        @{ When = 'before'; At = [datetime]::new(2026, 12, 10, 9, 0, 0, [System.DateTimeKind]::Local) }
        @{ When = 'after'; At = [datetime]::new(2027, 3, 1, 9, 0, 0, [System.DateTimeKind]::Local) }
    ) {
        # Microsoft's retirement FAQ: "Are customers going to get locked out of their accounts
        # on the retirement date? No." They meet a registration prompt they cannot skip.
        # StrengthLine is the one exception and is meant: a Conditional Access policy whose
        # authentication strength holds only retiring methods cannot be satisfied at all.
        $wording = Get-RetirementWording -Now $At
        foreach ($property in $wording.PSObject.Properties | Where-Object Name -notin 'Passed', 'StrengthLine') {
            $property.Value | Should -Not -Match 'lock(ed|s)? ?out|lockout|lose(s)? their sign-in' -Because "$($property.Name) describes the retirement"
        }
    }

    It 'names both conditions for keeping SMS and voice in the timeline tile, <When> the date' -ForEach @(
        @{ When = 'before'; At = [datetime]::new(2026, 12, 10, 9, 0, 0, [System.DateTimeKind]::Local) }
        @{ When = 'after'; At = [datetime]::new(2027, 3, 1, 9, 0, 0, [System.DateTimeKind]::Local) }
    ) {
        # The same FAQ: the prompt is avoided only if a telephony provider is configured and
        # the users are migrated to it before the date. The tile once named configuration alone
        # as "the deadline", which no Learn page says.
        $tile = (Get-RetirementWording -Now $At).RetirementTile
        $tile | Should -Match 'telephony provider'
        $tile | Should -Match '\busers\b'
        $tile | Should -Match '\bmoved\b'
        $tile | Should -Not -Match 'deadline'
    }

    It 'reads a UTC instant on the operator''s calendar' {
        # 23:30 UTC on 31 January is already 1 February east of UTC.
        $instant = [datetime]::new(2027, 1, 31, 23, 30, 0, [System.DateTimeKind]::Utc)
        (Get-RetirementWording -Now $instant).Passed | Should -Be ($instant.ToLocalTime().Date -ge [datetime]'2027-02-01')
    }

    It 'writes the report <When> the retirement in the matching tense' -ForEach @(
        @{ When = 'before'; At = [datetime]::new(2026, 12, 10, 9, 0, 0, [System.DateTimeKind]::Local)
           Expect = 'Stopped at sign-in on 1 February 2027', 'stop working on 1 February 2027', 'disappears on 2027-02-01'
           Reject = 'since 1 February 2027' }
        @{ When = 'after'; At = [datetime]::new(2027, 2, 15, 9, 0, 0, [System.DateTimeKind]::Local)
           Expect = 'Stopped at sign-in since 1 February 2027', 'have been stopped since 1 February 2027', 'stopped arriving on 2027-02-01'
           Reject = 'future' }
    ) {
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ("tense-" + [guid]::NewGuid() + '.html')
        try {
            New-HtmlReport -Summary (New-TestSummary @{ AssessmentTimeUtc = $At }) -Rows @() -Path $path -SkipAclHardening | Out-Null
            $html = Get-Content -LiteralPath $path -Raw
            foreach ($text in $Expect) { $html | Should -Match ([regex]::Escape($text)) }
            # The timeline tile names the date as a label in both tenses; check the prose only.
            $prose = $html -replace '<strong>1 February 2027</strong>', ''
            $prose | Should -Not -Match $(if ($Reject -eq 'future') { $script:FutureTense } else { $Reject })
        }
        finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'The report and the narrative give one count for one summary' {
    # The two were fixed separately and can drift separately. This drafts both from the same
    # summary, written as the assessment writes it (a UTC round-trip string) and read back
    # from JSON as the narrative reads it, with the narrative drafted a week later.
    BeforeAll {
        $narrativePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'New-EntraSmsVoiceAiNarrative.ps1'
        . (Import-ScriptFunction -Path $narrativePath -Name @('New-NarrativePayload', 'Get-NarrativeDataCheck'))
        foreach ($name in 'NarrativeCountFields', 'NarrativeFlagFields', 'NarrativeStateFields', 'NarrativeDateFields') {
            Set-Variable -Scope Script -Name $name -Value (Get-ScriptArrayVariable -Path $narrativePath -Name $name)
        }
    }

    It 'agrees for a run at <_>:30 local time on 10 December 2026' -ForEach @(0, 6, 11, 13, 18, 23) {
        $hour = $_
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ("agree-" + [guid]::NewGuid() + '.html')
        try {
            $at = [datetime]::new(2026, 12, 10, $hour, 30, 0, [System.DateTimeKind]::Local).ToUniversalTime().ToString('o')
            $summary = New-TestSummary @{ AssessmentTimeUtc = $at }
            New-HtmlReport -Summary $summary -Rows @() -Path $path -SkipAclHardening | Out-Null
            $html = Get-Content -LiteralPath $path -Raw
            $tile = [regex]::Match($html, '<div class="d">(\d+) days?</div><div class="t"><strong>1 February 2027</strong>')
            $tile.Success | Should -BeTrue -Because 'the retirement tile shows a count of days'

            $fromJson = $summary | ConvertTo-Json -Depth 6 | ConvertFrom-Json
            $payload = New-NarrativePayload -Summary $fromJson -Now ([datetime]::new(2026, 12, 17, 9, 0, 0, [System.DateTimeKind]::Local))
            $payload.Dates.DaysUntilRetirement | Should -Be ([int]$tile.Groups[1].Value)
        }
        finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }
}
