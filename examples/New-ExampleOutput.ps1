#Requires -Version 7.4

<#
.SYNOPSIS
    Regenerates every file in examples/ from the assessment script's own functions.

.DESCRIPTION
    The published samples are what somebody reads before running anything against a real
    tenant, and what they map their PSA import against. Hand-maintaining four files that
    are meant to be four views of one run is how they drift: a reason string changes in the
    script, the sample keeps the old wording, and the example quietly stops being an
    example of anything the tool produces.

    So the samples are generated rather than written. The fictional directory below is the
    only hand-maintained part; risk bands, next steps, ordering, the action list, the
    tickets, and the report all come from the same functions a real run uses, lifted out of
    the script by AST so this file cannot fall behind an edit to them.

    Run it after any change to the risk model, the remediation text, or the CSV schema.
    tests/Samples.Tests.ps1 checks the results agree with each other and with the script.

.PARAMETER OutputDirectory
    Where to write the samples. Defaults to examples/ itself, which is what regenerating
    them means. tests/Samples.Tests.ps1 points it at a scratch folder and compares the
    result with the committed files, so running the suite never rewrites tracked files.

.EXAMPLE
    ./examples/New-ExampleOutput.ps1
#>

[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string]$OutputDirectory = $PSScriptRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
    throw "OutputDirectory '$OutputDirectory' does not exist."
}
$examplesDir = (Resolve-Path -LiteralPath $OutputDirectory).Path

. (Join-Path $repoRoot 'tests/TestHelpers.ps1')
. (Import-ScriptFunction -Path (Join-Path $repoRoot 'Get-EntraSmsVoiceMigrationImpact.ps1') -Name @(
        'Get-PropertyValue'
        'Get-RiskAssessment'
        'Get-RemediationStep'
        'Test-OnlyPhoneBasedMfa'
        'Get-PasskeyMethodList'
        'Get-SurvivingMfaMethodList'
        'Get-MfaCoverage'
        'Get-NoPasskeyCandidate'
        'Split-NoPasskeyCandidate'
        'ConvertTo-SafeHtml'
        'Get-MfaEnforcementStatement'
        'Get-RetirementWording'
        'Get-UserRetirementDate'
        'Get-ExecutiveSummary'
        'New-HtmlReport'
        'Test-RowFlag'
        'Get-SignInAgeSortKey'
        'New-ActionList'
        'Get-ActionListEntry'
        'Get-FriendlyMethodName'
        'Get-FriendlySignInAge'
        'Get-TicketNextStep'
        'Test-NeedsTicket'
        'New-TicketExport'
        'Protect-CsvInjection'
        'Export-AssessmentCsv'
        'New-ProtectedDirectory', 'Write-ProtectedFile'
    ))
# PreferredRaw is hand-supplied per fictional person below rather than derived through
# Get-PreferredAuthenticationMethod, which expects a real registration-report object this
# generator does not build -- the same shortcut already taken for LegacyMfa and Passwordless.

# Get-ActionListEntry and Get-FriendlyMethodName read these script-scope markers; the
# real script sets them once before any row is built, which this standalone lift never
# runs far enough to reach.
$script:NoReportRowMarker = '(no row in registration report)'
# Get-RemediationStep distinguishes "not read" from "Graph would not answer", because the
# two need different instructions, so the lifted function needs both markers in scope.
$script:PerUserMfaNotChecked = '(not checked)'
$script:PerUserMfaUnreadable = '(unreadable)'
$script:SignInAgeNever = '(none recorded)'
$script:SignInAgeUnavailable = '(not available)'
$script:StaleSignInDays = 90

# Kept in step with the script's own lists. Only used here to derive BlockedAtRetirement.
$phoneMethods = @(
    'mobilePhone', 'alternateMobilePhone', 'officePhone', 'smsSignIn'
    'sms', 'mobileSMS', 'mobileCall', 'alternateMobileCall'
)
$survivingMfaMethods = @(
    'microsoftAuthenticatorPush', 'softwareOneTimePasscode', 'hardwareOneTimePasscode'
    'fido2SecurityKey', 'windowsHelloForBusiness', 'passKeyDeviceBound'
    'passKeyDeviceBoundAuthenticator', 'passKeyDeviceBoundWindowsHello'
    'macOsSecureEnclaveKey', 'x509Certificate', 'x509CertificateSingleFactor', 'x509CertificateMultiFactor'
    'passKeySynced', 'microsoftAuthenticatorPasswordless'
    'fido', 'appNotification', 'appCode'
)
# Lifted from the script by AST rather than transcribed like the two lists above. The two
# above only feed BlockedAtRetirement, which the sample asserts separately; this one decides
# what the published sample says about passkey adoption, and a copy that drifted would
# publish a figure the tool does not produce.
$passkeyMethods = (Get-MethodListsFromScript -Path (Join-Path $repoRoot 'Get-EntraSmsVoiceMigrationImpact.ps1')).PasskeyMethods
# Lifted too, and not the transcribed $survivingMfaMethods above: this one decides what the
# published SurvivingMfaMethods column and its counts say.
$liftedSurvivingMfaMethods = (Get-MethodListsFromScript -Path (Join-Path $repoRoot 'Get-EntraSmsVoiceMigrationImpact.ps1')).SurvivingMfaMethods
# The campaign file's header, lifted rather than retyped for the same reason: a sample whose
# columns differ from the tool's is a mapping somebody builds a PSA import against and then
# finds the wrong data in the wrong field.
$campaignColumns = Get-ScriptArrayVariable -Path (Join-Path $repoRoot 'Get-EntraSmsVoiceMigrationImpact.ps1') -Name 'NoPasskeyCandidateColumns'
# The fictional tenant's privileged accounts, stated as data rather than discovered: this
# generator never reaches Graph. Marguerite holds a directory role directly and Tobias
# through a role-assignable group, so the published samples show both an omitted row and
# the counts that go with it.
$script:PrivilegeNotDetermined = '(not determined)'
$samplePrivilegedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$samplePrivilegeSources = @{}

# The fictional tenant. Every name and domain is invented; example.com-style domains are
# used deliberately so a published sample cannot be mistaken for a real client's evidence.
#
# The set is chosen to put one row in every shape the tool distinguishes, including the
# ones that are easy to get wrong: a Moderate user who is stopped at sign-in while a High
# user is not, a legacy-per-user-MFA account only the legacy read
# can see, and a user whose legacy state could not be read at all.
$directory = @(
    @{ Name = 'Dale Hendricks'; Upn = 'dale.hendricks@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $true; Sms = $true; Voice = $true
        Methods = @('mobilePhone', 'email'); Passwordless = $false; LegacyMfa = 'disabled'; SignInAge = 4
        PreferredRaw = 'sms'
        # An active Global Administrator, so Microsoft's date for him is 2027-07-01: the
        # sample shows the later date on a stopped privileged row.
        Privilege = 'Active role'; GlobalAdmin = $true }

    @{ Name = 'Priya Raghunathan'; Upn = 'priya.raghunathan@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $true; Sms = $true; Voice = $false
        Methods = @('mobilePhone', 'officePhone'); Passwordless = $false; LegacyMfa = 'disabled'; SignInAge = 4
        PreferredRaw = 'sms'
        # Holds a directory role directly, and a phone method, so she is omitted from both
        # actionable exports -- the shape that makes the two omitted counts non-zero.
        Privilege = 'Active role' }

    # In neither modern policy scope. Without the legacy read she is Moderate and the
    # instruction is "go and check a portal"; with it she is High and actually actionable.
    @{ Name = 'Rosalind Achebe'; Upn = 'rosalind.achebe@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $false; Sms = $false; Voice = $false
        Methods = @('officePhone', 'email'); Passwordless = $false; LegacyMfa = 'enforced'; SignInAge = '(none recorded)'
        PreferredRaw = 'voiceOffice' }

    @{ Name = 'Marcus Whitfield'; Upn = 'marcus.whitfield@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $false; Sms = $true; Voice = $true
        Methods = @('mobilePhone'); Passwordless = $false; LegacyMfa = 'disabled'; SignInAge = 4
        PreferredRaw = 'sms' }

    @{ Name = 'Ingrid Solberg'; Upn = 'ingrid.solberg_northwind-example.com#EXT#@fabrikam-example.onmicrosoft.com'
        Type = 'Guest'; IsAdmin = $false; Sms = $true; Voice = $false
        Methods = @('mobilePhone'); Passwordless = $false; LegacyMfa = 'disabled'; SignInAge = 4
        PreferredRaw = 'sms'
        # A B2B guest signing in with her own organization's account: external, so on
        # 2027-07-01 like an active Global Administrator. An internal guest would not be.
        External = $true }

    # In scope, no phone method, and a surviving method that is not passwordless. High, and
    # not stopped at sign-in: the pair of facts the BlockedAtRetirement column exists to keep apart.
    @{ Name = 'Tobias Lindqvist'; Upn = 'tobias.lindqvist@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $false; Sms = $true; Voice = $true
        Methods = @('softwareOneTimePasscode'); Passwordless = $false; LegacyMfa = 'disabled'; SignInAge = 4
        PreferredRaw = 'oath'
        # Privileged through a role-assignable group, and holding no phone method: omitted
        # from the wider no-passkey export and never a candidate for the campaign list, so
        # the two files' omitted counts differ in the published sample.
        Privilege = 'Active role via group' }

    # The other half of the Moderate band: a phone registration with the legacy state read
    # and found disabled, so it is stale rather than a live sign-in path.
    @{ Name = 'Sofia Marchetti'; Upn = 'sofia.marchetti@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $false; Sms = $false; Voice = $false
        Methods = @('mobilePhone'); Passwordless = $false; LegacyMfa = 'disabled'; SignInAge = 4
        PreferredRaw = 'sms'
        # Holds no directory role, but is a standing owner of a group that does. Held out of
        # both actionable exports as a conservative campaign exclusion, not as a role holder.
        Privilege = 'RoleHoldingGroupOwner' }

    @{ Name = 'Service Account - Scanner'; Upn = 'svc-scanner@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $false; Sms = $false; Voice = $false
        Methods = @('alternateMobilePhone'); Passwordless = $false; LegacyMfa = '(unreadable)'; SignInAge = 412
        PreferredRaw = 'voiceAlternateMobile' }

    # Dormant but NOT stopped at sign-in: no phone at all, so BlockedAtRetirement is false
    # and priority falls to "4 - Likely leaver" rather than "1 - Lockout". This is the
    # common real-world shape -- an account nobody has used in years, holding only a
    # surviving-but-not-passwordless method it registered once and never touched again.
    @{ Name = 'Marguerite Delacroix'; Upn = 'marguerite.delacroix@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $false; Sms = $true; Voice = $true
        Methods = @('softwareOneTimePasscode'); Passwordless = $false; LegacyMfa = 'disabled'; SignInAge = 620
        PreferredRaw = 'oath' }

    @{ Name = 'Nadia Ferreira'; Upn = 'nadia.ferreira@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $true; Sms = $true; Voice = $true
        Methods = @('passKeyDeviceBound', 'microsoftAuthenticatorPush'); Passwordless = $true; LegacyMfa = 'disabled'; SignInAge = 4
        PreferredRaw = 'push' }

    # The case a real tenant surfaced: already migrated (Windows Hello, Low risk, not in
    # the action list at all) but system-preferred MFA is off and his own old choice of
    # SMS never updated itself. Not locked out on 2027-02-01 -- but the prompt he is used
    # to seeing vanishes that day with no warning. UsersDefaultingToPhonePrompt exists to
    # catch exactly him, since nothing else on this row would.
    @{ Name = 'Emeka Osondu'; Upn = 'emeka.osondu@fabrikam-example.com'
        Type = 'Member'; IsAdmin = $false; Sms = $false; Voice = $false
        Methods = @('mobilePhone', 'windowsHelloForBusiness'); Passwordless = $true; LegacyMfa = 'disabled'; SignInAge = 4
        PreferredRaw = 'sms' }

    # No phone registered at all, so no phone-shaped value is possible; 'none' is what
    # Graph reports when nothing in the classic second-factor enum applies (a FIDO2-only
    # user, notably -- passkeys predate that enum).
    @{ Name = 'Break Glass 01'; Upn = 'breakglass01@fabrikam-example.onmicrosoft.com'
        Type = 'Member'; IsAdmin = $true; Sms = $true; Voice = $false
        Methods = @('fido2SecurityKey'); Passwordless = $true; LegacyMfa = 'disabled'; SignInAge = 4
        PreferredRaw = 'none' }
)

$index = 0
$rows = foreach ($person in $directory) {
    $index++
    $phone = @($person.Methods | Where-Object { $_ -in $phoneMethods })
    $phoneList = ($phone -join '; ')
    $hasPhone = $phone.Count -gt 0

    $risk = Get-RiskAssessment -InPolicyScope ($person.Sms -or $person.Voice) `
        -HasPhoneMethodRegistered $hasPhone -IsPasswordlessCapable $person.Passwordless `
        -IsAdmin $person.IsAdmin -UserType $person.Type -PerUserMfaState $person.LegacyMfa
    $isExternal = $person.ContainsKey('External') -and $person['External']
    $onlyPhone = Test-OnlyPhoneBasedMfa -MethodsRegistered ([string[]]$person.Methods) `
        -PhoneMethods $phoneMethods -SurvivingMfaMethods $survivingMfaMethods
    # Mirrors the script: an external user whose only MFA is a phone is the separate
    # external group, with its own reason and next step (no pattern exclusions here).
    $externalPhoneOnly = $onlyPhone -and $isExternal

    [PSCustomObject][ordered]@{
        Risk                   = $risk[0]
        Reason                 = if ($externalPhoneOnly) { "$($risk[1]) External user: a passkey cannot be registered for them in this tenant yet." } else { $risk[1] }
        NextStep               = if ($externalPhoneOnly) { (Get-RetirementWording -Now ([datetime]'2026-08-17T09:14:22Z')).ExternalNextStep }
                                 else {
                                     Get-RemediationStep -Risk $risk[0] -HasPhoneMethodRegistered $hasPhone `
                                         -UserType $person.Type -PhoneMethodsRegistered $phoneList -PerUserMfaState $person.LegacyMfa -ExternalUser:$isExternal -Now ([datetime]'2026-08-17T09:14:22Z')
                                 }
        BlockedAtRetirement    = $onlyPhone
        RetirementDate         = Get-UserRetirementDate -IsExternal $isExternal `
            -IsActiveGlobalAdmin ($person.ContainsKey('GlobalAdmin') -and $person['GlobalAdmin']) -GlobalAdminComplete $true
        ExternalUser           = $isExternal
        DisplayName            = $person.Name
        UserPrincipalName      = $person.Upn
        UserType               = $person.Type
        IsAdmin                = $person.IsAdmin
        InSmsPolicyScope       = $person.Sms
        InVoicePolicyScope     = $person.Voice
        PerUserMfaState        = $person.LegacyMfa
        DaysSinceLastSignIn    = $person.SignInAge
        PhoneMethodsRegistered = $phoneList
        AllMethodsRegistered   = ($person.Methods -join '; ')
        SurvivingMfaMethods    = Get-SurvivingMfaMethodList -MethodsRegistered ([string[]]$person.Methods) `
            -SurvivingMfaMethods $liftedSurvivingMfaMethods
        PasskeyMethods         = Get-PasskeyMethodList -MethodsRegistered ([string[]]$person.Methods) `
            -PasskeyMethods $passkeyMethods
        # ContainsKey, not a dot: StrictMode Latest throws on a missing hashtable key, and
        # most of the fixture people deliberately have no Privilege entry.
        # The script also holds back a registration-report admin that role discovery did not
        # find, and names the reason on the row; mirrored here so the samples match a run.
        PrivilegeSource        = if ($person.ContainsKey('Privilege')) { [string]$person['Privilege'] }
                                 elseif ($person.IsAdmin) { 'Admin per registration report' } else { '' }
        PreferredMethod        = Get-FriendlyMethodName ([string]$person.PreferredRaw)
        IsPasswordlessCapable  = $person.Passwordless
        UserId                 = ('11111111-aaaa-4bbb-8ccc-{0:d12}' -f $index)
    }
}

# Same sort the script applies: worst first, admins ahead of standard users inside a band.
$riskOrder = @{ Critical = 0; High = 1; Moderate = 2; Low = 3; Informational = 4; Excluded = 5 }
$rows = @($rows | Sort-Object `
    @{ Expression = { $riskOrder[$_.Risk] }; Ascending = $true }, `
    @{ Expression = 'IsAdmin'; Descending = $true }, `
    @{ Expression = 'DisplayName'; Ascending = $true })

$candidates = @($rows | Where-Object Risk -ne 'Excluded')

# 09:14 on 17 August in whatever zone the samples are generated in. The report prints the run
# time and counts days by the local date, so a fixed UTC instant rendered 09:14 in UTC and
# 21:14 in Auckland, and the published sample changed with the machine that regenerated it.
$sampleAssessmentTimeUtc = [datetime]::new(2026, 8, 17, 9, 14, 22, [System.DateTimeKind]::Local).ToUniversalTime().ToString('o')

$summary = [PSCustomObject][ordered]@{
    TenantId                   = 'c0ffee00-1111-4222-8333-444455556666'
    AssessmentTimeUtc          = $sampleAssessmentTimeUtc
    EnabledUsersAssessed       = $rows.Count
    RegistrationCampaignState  = 'default'
    # Deliberately not migrationComplete: the sample tenant mirrors the common real one,
    # still part-way through converging onto the modern policy, so the report shows the
    # manual-check wording a reader is most likely to encounter.
    PolicyMigrationState       = 'migrationInProgress'
    CaPoliciesRequiringMfa     = 'Require MFA for all users [enabled]'
    # The common real-world registration policy, so the sample shows the nudge warning:
    # a block on the security-info page outside trusted locations. Its condition is named,
    # never evaluated, exactly as a run reports it.
    CaPoliciesOnRegistration   = 'Register security info from trusted networks only [enabled] BlocksRegistrationUnderConditions'
    CaRegistrationBlockingEnabled = 1
    AuthStrengthsPhoneNotPasskey = ''
    CaPhoneNotPasskeyStrengthEnabled = 0
    SmsPolicyState             = 'enabled'
    VoicePolicyState           = 'enabled'
    SmsPolicyInclude           = 'group: All Staff (Sydney)'
    SmsPolicyExclude           = 'group: Break Glass Accounts'
    VoicePolicyInclude         = 'group: All Staff (Sydney)'
    VoicePolicyExclude         = ''
    InSmsPolicyScope           = @($rows | Where-Object InSmsPolicyScope).Count
    InVoicePolicyScope         = @($rows | Where-Object InVoicePolicyScope).Count
    LegacyPerUserMfaChecked    = $true
    LegacyPerUserMfaInForce    = @($rows | Where-Object { $_.PerUserMfaState -in @('enabled', 'enforced') }).Count
    LegacyPerUserMfaUnreadable = @($rows | Where-Object { $_.PerUserMfaState -eq '(unreadable)' }).Count
    MigrationCandidates        = $candidates.Count
    Critical                   = @($candidates | Where-Object Risk -eq 'Critical').Count
    High                       = @($candidates | Where-Object Risk -eq 'High').Count
    Moderate                   = @($candidates | Where-Object Risk -eq 'Moderate').Count
    Low                        = @($candidates | Where-Object Risk -eq 'Low').Count
    PasswordlessCapableInScope = @($candidates | Where-Object { ($_.InSmsPolicyScope -or $_.InVoicePolicyScope) -and $_.IsPasswordlessCapable }).Count
    # Over $rows, not $candidates, matching the script: passkey adoption is a whole-tenant
    # figure. Nobody in this sample is missing from the registration report, so the two
    # sum to EnabledUsersAssessed here; against a real tenant they need not.
    UsersWithPasskey           = @($rows | Where-Object { $_.PasskeyMethods }).Count
    UsersWithoutPasskey        = @($rows | Where-Object {
        -not $_.PasskeyMethods -and $_.AllMethodsRegistered -ne $script:NoReportRowMarker
    }).Count
    # The same function that writes the two coverage samples below, as in the script.
    UsersWithSurvivingMfa      = (Get-MfaCoverage -Rows $rows).Satisfied.Count
    UsersWithoutSurvivingMfa   = (Get-MfaCoverage -Rows $rows).NeedsSetup.Count
    # Backfilled below, once the campaign list has actually been built, so the sample
    # cannot claim a count its own published CSV does not contain.
    CampaignCandidates         = 0
    # External users are counted apart, as ExternalPhoneOnly, exactly as the script does.
    BlockedAtRetirement        = @($candidates | Where-Object { $_.BlockedAtRetirement -and -not $_.ExternalUser }).Count
    BlockedAdminsAtRetirement  = @($candidates | Where-Object { $_.BlockedAtRetirement -and -not $_.ExternalUser -and $_.IsAdmin }).Count
    ExternalPhoneOnly          = @($candidates | Where-Object { $_.BlockedAtRetirement -and $_.ExternalUser }).Count
    BlockedFromFeb1            = @($candidates | Where-Object { $_.BlockedAtRetirement -and -not $_.ExternalUser -and $_.RetirementDate -eq '2027-02-01' }).Count
    BlockedFromJul1            = @($candidates | Where-Object { $_.BlockedAtRetirement -and -not $_.ExternalUser -and $_.RetirementDate -eq '2027-07-01' }).Count
    GlobalAdminDateComplete    = $true
    GlobalAdminDateGaps        = ''
    UsersDefaultingToPhonePrompt = @($rows | Where-Object {
            $_.Risk -ne 'Excluded' -and -not $_.BlockedAtRetirement -and
            $_.PreferredMethod -in @('Phone', 'Alt phone', 'Office phone')
        }).Count
    UnrecognizedMethods        = ''
    UsersExcludedByPattern     = 0
    ExcludeUpnPattern          = ''
    UsersMissingFromReport     = 0
    OldestReportRowUtc         = '2026-08-16T03:12:44Z'
    OutputPath                 = 'D:\ClientEvidence\Fabrikam\EntraSmsVoiceMigrationImpact_2026-08-17.csv'
}

$customer = 'Fabrikam Manufacturing'

# Passed explicitly to every writer below. These samples are invented data that ships in a
# public repository, so the ACL lockdown a real export gets would be theatre here -- and it
# is a no-op off Windows in any case.
#
# This used to be an ambient variable the lifted functions read out of this scope, which no
# static analyzer can see and which CI flagged as dead. The writers take a parameter now.

$assessmentPath = Join-Path $examplesDir 'Example-MigrationImpact.csv'
Export-AssessmentCsv -Data $rows -Path $assessmentPath -SkipAclHardening

$actionListPath = Join-Path $examplesDir 'Example-ActionList.csv'
Export-AssessmentCsv -Data @(New-ActionList -Rows $rows) -Path $actionListPath -SkipAclHardening

# The two actionable no-passkey exports, built through the same function a real run calls
# and with the script's own classification arrays, so the published samples cannot drift
# from the tool. The privilege set is read back off the rows rather than restated, so the
# fixture and the exports cannot disagree about who is privileged.
foreach ($row in $rows) {
    if ($row.PrivilegeSource) {
        [void]$samplePrivilegedIds.Add([string]$row.UserId)
        $samplePrivilegeSources[[string]$row.UserId] = [string]$row.PrivilegeSource
    }
}

$noPasskeyArgs = @{
    Rows                = $rows
    PhoneMethods        = $phoneMethods
    PasskeyMethods      = $passkeyMethods
    SurvivingMfaMethods = $survivingMfaMethods
    PrivilegedUserIds   = $samplePrivilegedIds
    PrivilegeSources    = $samplePrivilegeSources
    TenantId            = '00000000-0000-0000-0000-000000000000'
}
$allNoPasskey = @(Get-NoPasskeyCandidate @noPasskeyArgs)
$allCampaign = @(Get-NoPasskeyCandidate @noPasskeyArgs -RequirePhoneMethod)

# The assessment's own split, so the samples hold back privileged and external users the
# way a run does -- Ingrid, the external guest, is on neither sample list.
$noPasskeySplit = Split-NoPasskeyCandidate -Candidates $allNoPasskey
$campaignSplit = Split-NoPasskeyCandidate -Candidates $allCampaign
$noPasskeyRows = @($noPasskeySplit.Kept)
$campaignRows = @($campaignSplit.Kept)

$noPasskeyPath = Join-Path $examplesDir 'Example-NoPasskeyNonprivileged.csv'
Export-AssessmentCsv -Data @($noPasskeyRows | Select-Object $campaignColumns) -Path $noPasskeyPath `
    -HeaderWhenEmpty $campaignColumns -SkipAclHardening

$campaignPath = Join-Path $examplesDir 'Example-SmsVoiceNoPasskey.csv'
Export-AssessmentCsv -Data @($campaignRows | Select-Object $campaignColumns) -Path $campaignPath `
    -HeaderWhenEmpty $campaignColumns -SkipAclHardening

$summary.CampaignCandidates = $campaignRows.Count
$summary | Add-Member -NotePropertyName NoPasskeyNonprivileged -NotePropertyValue $noPasskeyRows.Count
$summary | Add-Member -NotePropertyName NoPasskeyPrivilegedOmitted -NotePropertyValue @($noPasskeySplit.PrivilegedOmitted).Count
$summary | Add-Member -NotePropertyName CampaignPrivilegedOmitted -NotePropertyValue @($campaignSplit.PrivilegedOmitted).Count
$summary | Add-Member -NotePropertyName NoPasskeyExternalOmitted -NotePropertyValue @($noPasskeySplit.ExternalOmitted).Count
$summary | Add-Member -NotePropertyName CampaignExternalOmitted -NotePropertyValue @($campaignSplit.ExternalOmitted).Count
$summary | Add-Member -NotePropertyName PrivilegeDiscoveryComplete -NotePropertyValue $true
$summary | Add-Member -NotePropertyName PrivilegeDiscoveryGaps -NotePropertyValue ''

# Who can satisfy MFA once SMS and voice are retired, and who needs something set up,
# through the function a real run calls.
$mfaCoverage = Get-MfaCoverage -Rows $rows
$scriptPath = Join-Path $repoRoot 'Get-EntraSmsVoiceMigrationImpact.ps1'
$mfaSatisfiedPath = Join-Path $examplesDir 'Example-MfaSatisfied.csv'
$mfaNeedsSetupPath = Join-Path $examplesDir 'Example-MfaNeedsSetup.csv'
Export-AssessmentCsv -Data $mfaCoverage.Satisfied -Path $mfaSatisfiedPath `
    -HeaderWhenEmpty (Get-ScriptArrayVariable -Path $scriptPath -Name 'MfaSatisfiedColumns') -SkipAclHardening
Export-AssessmentCsv -Data $mfaCoverage.NeedsSetup -Path $mfaNeedsSetupPath `
    -HeaderWhenEmpty (Get-ScriptArrayVariable -Path $scriptPath -Name 'MfaNeedsSetupColumns') -SkipAclHardening

$ticketPath = Join-Path $examplesDir 'Example-Tickets.csv'
# Dated by the sample's own assessment time, so the due dates and wording do not change
# on their own when a deadline passes and break the reproducibility test with no commit.
$null = New-TicketExport -Rows $rows -Path $ticketPath -Customer $customer -MaxIndividual 50 -History @{} -SkipAclHardening `
    -Now ([datetime]$sampleAssessmentTimeUtc)

$reportPath = Join-Path $examplesDir 'Example-Report.html'
$null = New-HtmlReport -Summary $summary -Rows $rows -Path $reportPath -Customer $customer -SkipAclHardening

# The estate roll-up covers a different question from everything above: not one tenant, but
# which of ninety results can be believed. Its sample needs several tenants rather than the
# single fictional one the rest of this file builds, including the three shapes that look
# identical in a spreadsheet and are not -- a failure, a lower bound reporting nothing, and
# a genuinely clean tenant.
. (Import-ScriptFunction -Path (Join-Path $repoRoot 'New-EntraSmsVoiceEstateReport.ps1') -Name @(
        'Get-Column'
        'ConvertTo-Count'
        'Get-EstateRollup'
        'New-EstateReportHtml'
    ))

$estateRows = @(
    [PSCustomObject]@{ Customer = 'Contoso Manufacturing'; Status = 'Success'; AssessmentConfidence = 'Complete'
        PolicyMigrationState = 'migrationComplete'; BlockedAtRetirement = 14; BlockedAdminsAtRetirement = 2
        BlockedFromFeb1 = 12; BlockedFromJul1 = 2; ExternalPhoneOnly = 3
        Critical = 3; High = 41; MigrationCandidates = 96; EnabledUsersAssessed = 420; Error = ''
        AssessmentTimeUtc = '2026-08-18T08:12:00.0000000Z' }
    [PSCustomObject]@{ Customer = 'Fabrikam Legal'; Status = 'Success'; AssessmentConfidence = 'LowerBound'
        PolicyMigrationState = 'preMigration'; BlockedAtRetirement = 0; BlockedAdminsAtRetirement = 0
        Critical = 0; High = 0; MigrationCandidates = 0; EnabledUsersAssessed = 88; Error = ''
        AssessmentTimeUtc = '2026-08-18T08:31:00.0000000Z' }
    [PSCustomObject]@{ Customer = 'Northwind Health'; Status = 'Success'; AssessmentConfidence = 'Complete'
        PolicyMigrationState = 'migrationComplete'; BlockedAtRetirement = 5; BlockedAdminsAtRetirement = 1
        Critical = 1; High = 12; MigrationCandidates = 310; EnabledUsersAssessed = 1210; Error = ''
        # Carried forward by -Resume from a sweep five weeks earlier, which is the whole
        # reason the stale band exists: the row looks as current as every other one.
        AssessmentTimeUtc = '2026-07-14T07:55:00.0000000Z' }
    [PSCustomObject]@{ Customer = 'Tailspin Freight'; Status = 'Failed'; AssessmentConfidence = 'NotAssessed'
        PolicyMigrationState = 'not-assessed'; BlockedAtRetirement = ''; BlockedAdminsAtRetirement = ''
        Critical = ''; High = ''; MigrationCandidates = ''; EnabledUsersAssessed = ''
        Error = 'Consent required: the administrator has not consented to use the application.'
        AssessmentTimeUtc = '' }
    [PSCustomObject]@{ Customer = 'Adventure Works'; Status = 'Success'; AssessmentConfidence = 'LowerBound'
        PolicyMigrationState = 'preMigration'; BlockedAtRetirement = 2; BlockedAdminsAtRetirement = 0
        Critical = 0; High = 9; MigrationCandidates = 22; EnabledUsersAssessed = 64; Error = ''
        AssessmentTimeUtc = '2026-08-18T08:44:00.0000000Z' }
)

# Fixed date for the same reason the per-tenant report uses the assessment time: the
# countdowns have to be reproducible, or regenerating the sample produces a diff every day
# and people learn to skip regenerating it.
$estatePath = Join-Path $examplesDir 'Example-EstateReport.html'
New-EstateReportHtml -Rollup (Get-EstateRollup -Rows $estateRows -GeneratedAt ([datetime]'2026-08-18T09:00:00')) -Heading 'Managed estate' `
    -GeneratedAt ([datetime]'2026-08-18T09:00:00') -SourceName 'SweepSummary_20260818_090000.csv' |
    Out-File -LiteralPath $estatePath -Encoding utf8 -Force

# Every sample written above belongs here: one left out is CRLF on Windows and fails the
# byte-for-byte regeneration test there only, which is how the MFA coverage pair first broke CI.
$generated = @($assessmentPath, $actionListPath, $noPasskeyPath, $campaignPath, $mfaSatisfiedPath, $mfaNeedsSetupPath, $ticketPath, $reportPath, $estatePath)

# Export-Csv ends records with [Environment]::NewLine, so the same inputs give CRLF on
# Windows and LF elsewhere. A real export may keep its platform's endings; the published
# samples are compared byte for byte, so they are pinned to LF wherever they are generated.
foreach ($path in $generated) {
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    if ($text.Contains("`r`n")) {
        $preamble = [System.Text.Encoding]::UTF8.GetPreamble()
        $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq $preamble[0] -and $bytes[1] -eq $preamble[1] -and $bytes[2] -eq $preamble[2]
        $body = [System.Text.Encoding]::UTF8.GetString($bytes, $(if ($hasBom) { 3 } else { 0 }), $bytes.Length - $(if ($hasBom) { 3 } else { 0 }))
        [System.IO.File]::WriteAllText($path, $body.Replace("`r`n", "`n"), [System.Text.UTF8Encoding]::new($hasBom))
    }
}

Write-Host 'Regenerated:' -ForegroundColor Green
foreach ($path in $generated) {
    Write-Host "  $path"
}
$rows | Format-Table Risk, DisplayName, PerUserMfaState, BlockedAtRetirement -AutoSize
