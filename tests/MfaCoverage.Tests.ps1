#Requires -Version 7.4
#Requires -Modules Pester

# Cover for the two MFA coverage files: <stem>_MfaSatisfied.csv (a surviving MFA method is
# registered) and <stem>_MfaNeedsSetup.csv (none is). Both come from Get-MfaCoverage, which
# also supplies UsersWithSurvivingMfa and UsersWithoutSurvivingMfa, so a count quoted from
# the console is the row count of its file. A user with no registration-report row is in
# neither file: unknown is not "needs setup", and is counted apart.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @(
            'Get-PropertyValue'
            'Test-RowFlag'
            'Get-MfaCoverage'
        ))
    $script:NoReportRowMarker = '(no row in registration report)'
    $script:AssessmentText = Get-Content -LiteralPath (Get-AssessmentScriptPath) -Raw
    $script:SatisfiedColumns = Get-ScriptArrayVariable -Path (Get-AssessmentScriptPath) -Name 'MfaSatisfiedColumns'
    $script:NeedsSetupColumns = Get-ScriptArrayVariable -Path (Get-AssessmentScriptPath) -Name 'MfaNeedsSetupColumns'

    function New-CoverageRow {
        param(
            [string]$Name,
            [string]$All,
            [string]$Surviving = '',
            [string]$Phone = '',
            [bool]$External = $false,
            [bool]$Admin = $false,
            [string]$PrivilegeSource = '',
            [string]$RetirementDate = '2027-02-01'
        )
        [PSCustomObject]@{
            Risk                   = 'High'
            BlockedAtRetirement    = [bool]($Phone -and -not $Surviving)
            RetirementDate         = $RetirementDate
            ExternalUser           = $External
            DisplayName            = $Name
            UserPrincipalName      = "$($Name.ToLower())@fabrikam-example.com"
            UserType               = if ($External) { 'Guest' } else { 'Member' }
            IsAdmin                = $Admin
            PhoneMethodsRegistered = $Phone
            AllMethodsRegistered   = $All
            SurvivingMfaMethods    = $Surviving
            PasskeyMethods         = ''
            PrivilegeSource        = $PrivilegeSource
            DaysSinceLastSignIn    = 3
            UserId                 = "id-$Name"
        }
    }

    $script:Fixture = @(
        New-CoverageRow -Name 'Auth' -All 'mobilePhone; microsoftAuthenticatorPush' -Surviving 'microsoftAuthenticatorPush' -Phone 'mobilePhone'
        New-CoverageRow -Name 'PhoneOnly' -All 'mobilePhone' -Phone 'mobilePhone'
        New-CoverageRow -Name 'Nothing' -All ''
        New-CoverageRow -Name 'EmailOnly' -All 'email; temporaryAccessPass'
        New-CoverageRow -Name 'Ghost' -All '(no row in registration report)'
    )
    $script:Result = Get-MfaCoverage -Rows $script:Fixture
}

Describe 'Get-MfaCoverage' {

    It 'puts each known user in exactly one file and counts the unknown apart' {
        @($script:Result.Satisfied).UserId | Should -Be @('id-Auth')
        @($script:Result.NeedsSetup).UserId | Should -Be @('id-PhoneOnly', 'id-Nothing', 'id-EmailOnly')
        $script:Result.Unknown | Should -Be 1
        (@($script:Result.Satisfied).Count + @($script:Result.NeedsSetup).Count + $script:Result.Unknown) | Should -Be $script:Fixture.Count
    }

    It 'never puts a user with no registration row in either file' {
        @($script:Result.Satisfied + $script:Result.NeedsSetup).UserId | Should -Not -Contain 'id-Ghost'
    }

    It 'says why each user cannot satisfy MFA' {
        $gap = @{}; foreach ($r in $script:Result.NeedsSetup) { $gap[$r.UserId] = $r.Gap }
        $gap['id-PhoneOnly'] | Should -BeExactly 'SMS or voice is their only MFA method; it is retired for them on 2027-02-01'
        $gap['id-Nothing'] | Should -BeExactly 'No MFA method registered'
        $gap['id-EmailOnly'] | Should -BeExactly 'No method that satisfies MFA on its own'
    }

    It 'gives the row its own retirement date' {
        $row = New-CoverageRow -Name 'Ga' -All 'mobilePhone' -Phone 'mobilePhone' -Admin $true -RetirementDate '2027-07-01'
        (Get-MfaCoverage -Rows @($row)).NeedsSetup[0].Gap | Should -Match 'retired for them on 2027-07-01$'
    }

    It 'tells <Case> what to register' -ForEach @(
        @{ Case = 'an ordinary user'; External = $false; Admin = $false; Source = ''; Expect = '^A passkey or Microsoft Authenticator$' }
        @{ Case = 'an admin per the report'; External = $false; Admin = $true; Source = ''; Expect = '^A FIDO2 security key or platform passkey, set up with the user directly$' }
        @{ Case = 'a role holder'; External = $false; Admin = $false; Source = 'Exchange Administrator'; Expect = '^A FIDO2 security key' }
        @{ Case = 'a user whose privilege was not determined'; External = $false; Admin = $false; Source = '(not determined)'; Expect = '^A passkey or Microsoft Authenticator$' }
        @{ Case = 'an external user'; External = $true; Admin = $false; Source = ''; Expect = '^Microsoft Authenticator or another surviving method in this tenant, or trust MFA from their home tenant' }
        @{ Case = 'a privileged external user'; External = $true; Admin = $true; Source = 'Global Administrator'; Expect = '^Microsoft Authenticator or another surviving method in this tenant' }
    ) {
        # External before privileged: a passkey cannot be registered for an external user in
        # this tenant (Learn, passkey known issues), so the privileged advice is one they
        # cannot follow.
        $row = New-CoverageRow -Name 'X' -All 'mobilePhone' -Phone 'mobilePhone' -External $External -Admin $Admin -PrivilegeSource $Source
        $advice = (Get-MfaCoverage -Rows @($row)).NeedsSetup[0].RegisterThis
        $advice | Should -Match $Expect
        if ($External) { $advice | Should -Match 'a passkey could not be registered for external users here' }
    }

    It 'writes the declared columns, in order' {
        $script:Result.Satisfied[0].PSObject.Properties.Name | Should -Be $script:SatisfiedColumns
        $script:Result.NeedsSetup[0].PSObject.Properties.Name | Should -Be $script:NeedsSetupColumns
    }

    It 'returns two empty lists for an empty tenant rather than failing' {
        $empty = Get-MfaCoverage -Rows @()
        @($empty.Satisfied).Count | Should -Be 0
        @($empty.NeedsSetup).Count | Should -Be 0
        $empty.Unknown | Should -Be 0
    }

    It 'reads a row from an older export that has no ExternalUser or PrivilegeSource' {
        $old = [PSCustomObject]@{ DisplayName = 'Old'; UserPrincipalName = 'old@fabrikam-example.com'; UserType = 'Member'
            IsAdmin = 'False'; PhoneMethodsRegistered = 'mobilePhone'; AllMethodsRegistered = 'mobilePhone'
            SurvivingMfaMethods = ''; DaysSinceLastSignIn = 1; UserId = 'id-old' }
        $r = (Get-MfaCoverage -Rows @($old)).NeedsSetup[0]
        $r.RegisterThis | Should -Be 'A passkey or Microsoft Authenticator'
        $r.Gap | Should -BeExactly 'SMS or voice is their only MFA method'
    }
}

Describe 'The assessment writes both files from the same split it counts' {

    It 'takes the summary counts from Get-MfaCoverage' {
        $script:AssessmentText | Should -Match '\$mfaCoverage = Get-MfaCoverage -Rows \$rows'
        $script:AssessmentText | Should -Match 'UsersWithSurvivingMfa\s+= \$mfaCoverage\.Satisfied\.Count'
        $script:AssessmentText | Should -Match 'UsersWithoutSurvivingMfa\s+= \$mfaCoverage\.NeedsSetup\.Count'
    }

    It 'writes <File> through Export-AssessmentCsv with a header when empty' -ForEach @(
        @{ File = 'MfaSatisfied'; Data = 'Satisfied'; Columns = 'MfaSatisfiedColumns' }
        @{ File = 'MfaNeedsSetup'; Data = 'NeedsSetup'; Columns = 'MfaNeedsSetupColumns' }
    ) {
        $script:AssessmentText | Should -Match "_$File\.csv'"
        $script:AssessmentText | Should -Match "Export-AssessmentCsv -Data \`$mfaCoverage\.$Data -Path \`$\w+ -HeaderWhenEmpty \`$script:$Columns -SkipAclHardening:\`$SkipAclHardening"
        $script:AssessmentText | Should -Match "Add-Member -NotePropertyName ${File}Path"
    }

    It 'keeps both filenames out of git' {
        $ignore = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) '.gitignore') -Raw
        $ignore | Should -Match '(?m)^\*_MfaSatisfied\.csv$'
        $ignore | Should -Match '(?m)^\*_MfaNeedsSetup\.csv$'
    }
}
