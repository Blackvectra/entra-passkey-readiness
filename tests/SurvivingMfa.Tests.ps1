#Requires -Version 7.4
#Requires -Modules Pester

# Cover for "who has MFA beyond SMS and voice": the SurvivingMfaMethods column and the
# UsersWithSurvivingMfa / UsersWithoutSurvivingMfa counts.
#
# The column is the subset of AllMethodsRegistered that both survives the retirement and
# satisfies MFA alone ($survivingMfaMethods), blank when the user holds none. The counts run
# over every enabled user ($rows) and, with UsersMissingFromReport, account for all of them:
# a user with no registration-report row is unknown, never "without".

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @(
            'Get-SurvivingMfaMethodList'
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
    $script:Lists = Get-MethodListsFromScript -Path (Get-AssessmentScriptPath)
    $script:AssessmentText = Get-Content -LiteralPath (Get-AssessmentScriptPath) -Raw
    $script:SweepText = Get-Content -LiteralPath (Get-SweepScriptPath) -Raw
    $script:Columns = Get-ScriptArrayVariable -Path (Get-AssessmentScriptPath) -Name 'AssessmentColumns'
    $script:SweepColumns = Get-ScriptArrayVariable -Path (Get-SweepScriptPath) -Name 'columns'
    $script:SkipAclHardening = $true
    $script:HtmlDir = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('n'))
    New-Item -ItemType Directory -Path $script:HtmlDir | Out-Null
}

AfterAll {
    if ($script:HtmlDir -and (Test-Path $script:HtmlDir)) { Remove-Item -LiteralPath $script:HtmlDir -Recurse -Force }
}

Describe 'Get-SurvivingMfaMethodList' {

    It 'lists only the methods that survive and satisfy MFA, sorted, without repeats' {
        $cell = Get-SurvivingMfaMethodList -MethodsRegistered @('mobilePhone', 'softwareOneTimePasscode', 'email', 'microsoftAuthenticatorPush', 'softwareOneTimePasscode') `
            -SurvivingMfaMethods $script:Lists.SurvivingMfaMethods
        $cell | Should -BeExactly 'microsoftAuthenticatorPush; softwareOneTimePasscode'
    }

    It 'includes passkeys, which survive too' {
        Get-SurvivingMfaMethodList -MethodsRegistered @('passKeyDeviceBound', 'mobilePhone') -SurvivingMfaMethods $script:Lists.SurvivingMfaMethods |
            Should -BeExactly 'passKeyDeviceBound'
    }

    It 'is blank for a phone-only user, and for one holding only methods that do not satisfy MFA' {
        Get-SurvivingMfaMethodList -MethodsRegistered @('mobilePhone', 'officePhone') -SurvivingMfaMethods $script:Lists.SurvivingMfaMethods | Should -BeExactly ''
        Get-SurvivingMfaMethodList -MethodsRegistered @('email', 'temporaryAccessPass') -SurvivingMfaMethods $script:Lists.SurvivingMfaMethods | Should -BeExactly ''
    }

    It 'is blank, not an error, for a user with no registration-report row' {
        Get-SurvivingMfaMethodList -MethodsRegistered $null -SurvivingMfaMethods $script:Lists.SurvivingMfaMethods | Should -BeExactly ''
    }

    It 'treats an unrecognized method as not surviving' {
        Get-SurvivingMfaMethodList -MethodsRegistered @('someFutureMethod') -SurvivingMfaMethods $script:Lists.SurvivingMfaMethods | Should -BeExactly ''
    }
}

Describe 'The column and the counts' {

    It 'writes SurvivingMfaMethods right after AllMethodsRegistered, in a 22-column CSV' {
        $index = [array]::IndexOf([string[]]$script:Columns, 'AllMethodsRegistered')
        $script:Columns[$index + 1] | Should -BeExactly 'SurvivingMfaMethods'
        $script:Columns.Count | Should -Be 22
    }

    It 'fills the column from the script''s own surviving list, not a copy' {
        $script:AssessmentText | Should -Match 'SurvivingMfaMethods\s+=\s+\$survivingMfaMethodList'
        $script:AssessmentText | Should -Match 'Get-SurvivingMfaMethodList -MethodsRegistered \(\[string\[\]\]\$methods\) `\s+-SurvivingMfaMethods \$survivingMfaMethods'
    }

    It 'counts over every enabled user, and leaves unknown users out of both counts' {
        # Both counts now come from Get-MfaCoverage, which also writes the two coverage files
        # (tests/MfaCoverage.Tests.ps1 covers its split); here, that it is given every
        # enabled user ($rows) and that it keeps unknown users out of both lists.
        $script:AssessmentText | Should -Match '\$mfaCoverage = Get-MfaCoverage -Rows \$rows\b'
        $script:AssessmentText | Should -Match 'UsersWithSurvivingMfa\s+= \$mfaCoverage\.Satisfied\.Count'
        $script:AssessmentText | Should -Match 'UsersWithoutSurvivingMfa\s+= \$mfaCoverage\.NeedsSetup\.Count'
        $script:AssessmentText | Should -Match 'if \(\$all -eq \$script:NoReportRowMarker\) \{ \$unknown\+\+; continue \}'
    }

    It 'carries both counts through the sweep: on the row and in the columns written' {
        $script:SweepText | Should -Match "UsersWithSurvivingMfa\s+=\s+& \`$get 'UsersWithSurvivingMfa'"
        $script:SweepText | Should -Match "UsersWithoutSurvivingMfa\s+=\s+& \`$get 'UsersWithoutSurvivingMfa'"
        $script:SweepColumns | Should -Contain 'UsersWithSurvivingMfa'
        $script:SweepColumns | Should -Contain 'UsersWithoutSurvivingMfa'
    }
}

Describe 'The HTML report shows the counts' {

    BeforeAll {
        function New-Summary {
            param([hashtable]$Override = @{})
            $base = [ordered]@{
                TenantId = 'c0ffee00-1111-4222-8333-444455556666'; EnabledUsersAssessed = 48
                RegistrationCampaignState = 'default (Microsoft managed)'; PolicyMigrationState = 'migrationComplete'
                CaPoliciesRequiringMfa = 'Require MFA for all users [enabled]'
                SmsPolicyState = 'enabled'; VoicePolicyState = 'enabled'
                SmsPolicyInclude = 'All enabled users (members and guests)'; SmsPolicyExclude = ''
                VoicePolicyInclude = ''; VoicePolicyExclude = ''
                InSmsPolicyScope = 7; InVoicePolicyScope = 4; MigrationCandidates = 10
                Critical = 2; High = 3; Moderate = 2; Low = 3; PasswordlessCapableInScope = 2
                BlockedAtRetirement = 4; BlockedAdminsAtRetirement = 2; UsersDefaultingToPhonePrompt = 1
                UnrecognizedMethods = ''; UsersMissingFromReport = 2; OldestReportRowUtc = '2026-08-15T03:12:44Z'
                UsersWithSurvivingMfa = 39; UsersWithoutSurvivingMfa = 7
                OutputPath = 'C:\evidence\contoso.csv'
            }
            foreach ($key in $Override.Keys) { $base[$key] = $Override[$key] }
            [PSCustomObject]$base
        }
    }

    It 'shows both counts as cards' {
        $path = Join-Path $script:HtmlDir 'with.html'
        $null = New-HtmlReport -Summary (New-Summary) -Rows @() -Path $path -SkipAclHardening -Now ([datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local))
        $html = Get-Content -LiteralPath $path -Raw
        $html | Should -Match '<div class="n">39</div><div class="l">MFA beyond SMS/voice</div>'
        $html | Should -Match '<div class="n">7</div><div class="l">No MFA beyond SMS/voice</div>'
    }

    It 'reads "not available" for a summary that predates the counts, rather than throwing' {
        $old = New-Summary
        $old.PSObject.Properties.Remove('UsersWithSurvivingMfa')
        $old.PSObject.Properties.Remove('UsersWithoutSurvivingMfa')
        $path = Join-Path $script:HtmlDir 'older.html'
        $null = New-HtmlReport -Summary $old -Rows @() -Path $path -SkipAclHardening -Now ([datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local))
        (Get-Content -LiteralPath $path -Raw) | Should -Match '<div class="n">not available</div><div class="l">MFA beyond SMS/voice</div>'
    }
}
