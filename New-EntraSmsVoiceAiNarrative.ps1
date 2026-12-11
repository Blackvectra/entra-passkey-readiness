#Requires -Version 7.4
<#
.SYNOPSIS
    Drafts a client-ready executive summary of one assessment with the Claude API.

.DESCRIPTION
    Takes the summary object Get-EntraSmsVoiceMigrationImpact.ps1 emits and asks Claude to turn
    its figures into a short narrative for a client: a headline, a paragraph, prioritized next
    steps and caveats. Writes one HTML page.

    This is the only script in the project that sends anything to a third party, and it does so
    only when run. What it sends is a fixed allowlist of counts, yes/no flags, policy state words
    and day-precision dates, copied field by field from the summary. Names never leave the
    workstation: not users, groups, policies, strengths, domains, file paths or the tenant ID.
    Run with -ShowPayload to see the exact request without sending it.

    It never contacts Microsoft Graph, and nothing else in the project calls it.

.PARAMETER InputObject
    The assessment summary. Pipe the assessment into this script; with -PassThru the per-user
    rows arrive too and are ignored, because only the summary object is read.

.PARAMETER OutputPath
    Destination HTML file. Required unless -ShowPayload is given.

.PARAMETER ApiKeyName
    The name of a SecretManagement secret holding a Claude API key. Without it the key is read
    from the EP_ANTHROPIC_API_KEY environment variable, then from a secret of that same name in
    the default SecretManagement vault. The generic ANTHROPIC_API_KEY is never read, from
    either place, so a key set for another tool is not used, or billed, by this one.

.PARAMETER ShowPayload
    Print the exact request body that would be sent, and send nothing. No key is needed.

.PARAMETER Now
    The date the narrative is written as of, read as a local calendar date. Defaults to the
    local date now; tests and samples pin it. Days to retirement are counted from the
    assessment's own date, not from this one, so they match the HTML report.

.PARAMETER SkipAclHardening
    Skip restricting output file permissions. Use only where the filesystem rejects it.

.PARAMETER PassThru
    Emit the parsed narrative to the pipeline in addition to writing the file.

.EXAMPLE
    .\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId <guid> |
        .\New-EntraSmsVoiceAiNarrative.ps1 -OutputPath .\reports\Contoso\Narrative.html

.EXAMPLE
    $summary | .\New-EntraSmsVoiceAiNarrative.ps1 -ShowPayload

.NOTES
    The draft is AI-written from counts alone and says so on the page. Read it before it goes to
    a client: it has no way to know anything the counts do not say.
#>

[CmdletBinding(DefaultParameterSetName = 'Write')]
param(
    [Parameter(Mandatory, ValueFromPipeline)]
    [object]$InputObject,

    [Parameter(Mandatory, ParameterSetName = 'Write')]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [Parameter(ParameterSetName = 'Write')]
    [ValidateNotNullOrEmpty()]
    [string]$ApiKeyName,

    [Parameter(Mandatory, ParameterSetName = 'ShowPayload')]
    [switch]$ShowPayload,

    # Local wall-clock time, read for its calendar date: the HTML report counts days from the
    # run's local date, and a UTC default dated an evening run west of UTC tomorrow.
    [Parameter()]
    [datetime]$Now = [datetime]::Now,

    [Parameter(ParameterSetName = 'Write')]
    [switch]$SkipAclHardening,

    [Parameter(ParameterSetName = 'Write')]
    [switch]$PassThru
)

begin {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    # -----------------------------------------------------------------------
    # What may leave the workstation
    # -----------------------------------------------------------------------
    # Four lists, each with its own validation. A field is sent only if it is named here, so a
    # field added to the summary later -- possibly one carrying a name -- stays home until
    # somebody adds it on purpose. Building the payload by removing the risky fields instead
    # would fail open on exactly that change.

    # Whole-number counts. Anything else in one of these is withheld as null.
    $script:NarrativeCountFields = @(
        'DirectoryUsersReturned', 'EnabledUsersAssessed', 'UsersSkippedNotEnabled',
        'InSmsPolicyScope', 'InVoicePolicyScope',
        'CaMfaPoliciesEnabled', 'CaPhoneNotPasskeyStrengthEnabled', 'CaRegistrationBlockingEnabled',
        'LegacyPerUserMfaInForce', 'LegacyPerUserMfaUnreadable',
        'MigrationCandidates', 'Critical', 'High', 'Moderate', 'Low', 'PasswordlessCapableInScope',
        'UsersWithPasskey', 'UsersWithoutPasskey', 'BlockedAtRetirement', 'BlockedAdminsAtRetirement',
        'BlockedFromJul1', 'ExternalPhoneOnly', 'UsersInPasskeyScope', 'UsersInAuthenticatorScope',
        'BlockedOutsidePasskeyScope', 'BlockedOutsideAuthenticatorScope', 'BlockedWithNoDestination',
        'UsersDefaultingToPhonePrompt', 'UsersExcludedByPattern', 'UsersMissingFromReport',
        'StaleAccountsInActionList', 'NeverSignedInInActionList',
        'CampaignCandidates', 'NoPasskeyNonprivileged', 'CampaignPrivilegedOmitted',
        'NoPasskeyPrivilegedOmitted', 'NoPasskeyExternalOmitted', 'CampaignExternalOmitted', 'PrivilegedUsersFound',
        'CampaignGroupImportCount', 'CampaignGroupUnlicensedOmitted', 'CampaignGroupLicenseUnknownOmitted'
    )

    # Booleans. Only a real [bool] is sent.
    $script:NarrativeFlagFields = @('LegacyPerUserMfaChecked', 'PrivilegeDiscoveryComplete')

    # Policy state words from Graph enums (enabled, disabled, migrationInProgress, default) or
    # the script's own '(unreadable)'. Anything with a space, digit or punctuation beyond the
    # parentheses is withheld: a state is one word, and free text is where a name would hide.
    $script:NarrativeStateFields = @(
        'RegistrationCampaignState', 'PolicyMigrationState', 'SmsPolicyState', 'VoicePolicyState',
        'PasskeyPolicyState', 'AuthenticatorPolicyState'
    )

    # Timestamps, sent as yyyy-MM-dd. The time of day is not needed and is withheld.
    $script:NarrativeDateFields = @('AssessmentTimeUtc', 'OldestReportRowUtc')

    # The endpoint is a constant with no override: a parameter that redirected the request
    # would be a parameter that could send a tenant description anywhere.
    $script:AnthropicMessagesUri = 'https://api.anthropic.com/v1/messages'
    $script:AnthropicVersion = '2026-10-21'
    $script:ClaudeModel = 'claude-opus-5-5'

    # -----------------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------------

    function Get-PropertyValue {
        # StrictMode Latest throws on missing properties. Graph omits properties rather than
        # returning nulls, so every read of a Graph payload goes through this accessor.
        param($Object, [Parameter(Mandatory)][string]$Name)

        if ($null -eq $Object) { return $null }
        $property = $Object.PSObject.Properties[$Name]
        if ($property) { return $property.Value }
        return $null
    }

    function ConvertTo-SafeHtml {
        # Everything the model writes is untrusted text. It never reaches the page as markup.
        param([AllowNull()][object]$Value)

        if ($null -eq $Value) { return '' }
        return [System.Net.WebUtility]::HtmlEncode([string]$Value)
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

    function Get-NarrativeDataCheck {
        # Identities that hold by construction in the assessment, checked here in code rather
        # than left to the model's arithmetic. A failure means the counts disagree with each
        # other -- a bug in the assessment, or a summary pieced together from two runs -- and
        # the draft must not repeat them to a client as if they were settled. Each check reads
        # only the allowlisted figures, so its detail text carries numbers and field names and
        # nothing about the tenant. A figure that was not assessed makes its check 'not
        # checked', never 'passed': a missing operand is not a balanced sum.
        param([Parameter(Mandatory)][System.Collections.IDictionary]$Assessment)

        $checks = [System.Collections.Generic.List[object]]::new()
        # Bound here so the scriptblock below reads it by closure (the analyzer cannot see a
        # parameter used only inside a scriptblock).
        $figures = $Assessment
        $add = {
            param([string]$Check, [string[]]$Fields, [scriptblock]$Test, [scriptblock]$Describe, [string[]]$AbsentAsZero = @())
            $values = @{}
            foreach ($field in $Fields) { $values[$field] = $figures[$field] }
            # A field a summary predates, where its absence has a known meaning: the external
            # hold-back counts read 0 from a build that left external users on the lists. Not
            # in $Fields, so a missing one cannot turn the check into 'not checked'.
            foreach ($field in $AbsentAsZero) { $values[$field] = if ($null -eq $figures[$field]) { 0 } else { $figures[$field] } }
            $missing = @($Fields | Where-Object { $null -eq $values[$_] })
            $result = if ($missing.Count -gt 0) { 'not checked' } elseif (& $Test $values) { 'passed' } else { 'failed' }
            $detail = if ($missing.Count -gt 0) { "Not assessed: $($missing -join ', ')." } else { & $Describe $values }
            $checks.Add([PSCustomObject][ordered]@{ Check = $Check; Result = $result; Detail = $detail })
        }

        # Every enabled user is in exactly one of the three: passkey, no passkey, or no report
        # row (unknown). The assessment states this identity where it computes the fields.
        & $add 'PasskeySplit' @('UsersWithPasskey', 'UsersWithoutPasskey', 'UsersMissingFromReport', 'EnabledUsersAssessed') {
            param($v) $v.UsersWithPasskey + $v.UsersWithoutPasskey + $v.UsersMissingFromReport -eq $v.EnabledUsersAssessed
        } {
            param($v) "UsersWithPasskey $($v.UsersWithPasskey) + UsersWithoutPasskey $($v.UsersWithoutPasskey) + UsersMissingFromReport $($v.UsersMissingFromReport) should equal EnabledUsersAssessed $($v.EnabledUsersAssessed)."
        }

        # The no-passkey list (kept + privileged held back + external held back) is every
        # enabled user without a passkey except those excluded by pattern, and only those can
        # explain a gap. A list short by more than that has dropped someone -- the bug a live
        # run had, where a user with nothing registered was skipped as unknown.
        & $add 'NoPasskeyList' @('NoPasskeyNonprivileged', 'NoPasskeyPrivilegedOmitted', 'UsersWithoutPasskey', 'UsersExcludedByPattern') {
            param($v)
            $listed = $v.NoPasskeyNonprivileged + $v.NoPasskeyPrivilegedOmitted + $v.NoPasskeyExternalOmitted
            $listed -le $v.UsersWithoutPasskey -and $listed -ge ($v.UsersWithoutPasskey - $v.UsersExcludedByPattern)
        } {
            param($v) "NoPasskeyNonprivileged $($v.NoPasskeyNonprivileged) + NoPasskeyPrivilegedOmitted $($v.NoPasskeyPrivilegedOmitted) + NoPasskeyExternalOmitted $($v.NoPasskeyExternalOmitted) should be between UsersWithoutPasskey $($v.UsersWithoutPasskey) minus UsersExcludedByPattern $($v.UsersExcludedByPattern), and UsersWithoutPasskey."
        } @('NoPasskeyExternalOmitted')

        & $add 'SmsVoiceSubset' @('CampaignCandidates', 'CampaignPrivilegedOmitted', 'NoPasskeyNonprivileged', 'NoPasskeyPrivilegedOmitted') {
            param($v)
            ($v.CampaignCandidates + $v.CampaignPrivilegedOmitted + $v.CampaignExternalOmitted) -le
                ($v.NoPasskeyNonprivileged + $v.NoPasskeyPrivilegedOmitted + $v.NoPasskeyExternalOmitted)
        } {
            param($v) "CampaignCandidates $($v.CampaignCandidates) + CampaignPrivilegedOmitted $($v.CampaignPrivilegedOmitted) + CampaignExternalOmitted $($v.CampaignExternalOmitted) should not exceed NoPasskeyNonprivileged $($v.NoPasskeyNonprivileged) + NoPasskeyPrivilegedOmitted $($v.NoPasskeyPrivilegedOmitted) + NoPasskeyExternalOmitted $($v.NoPasskeyExternalOmitted)."
        } @('CampaignExternalOmitted', 'NoPasskeyExternalOmitted')

        # The import file is cut from the no-passkey list and every user on it lands in one of
        # three license states, so the parts sum exactly.
        & $add 'GroupImport' @('CampaignGroupImportCount', 'CampaignGroupUnlicensedOmitted', 'CampaignGroupLicenseUnknownOmitted', 'NoPasskeyNonprivileged') {
            param($v) $v.CampaignGroupImportCount + $v.CampaignGroupUnlicensedOmitted + $v.CampaignGroupLicenseUnknownOmitted -eq $v.NoPasskeyNonprivileged
        } {
            param($v) "CampaignGroupImportCount $($v.CampaignGroupImportCount) + CampaignGroupUnlicensedOmitted $($v.CampaignGroupUnlicensedOmitted) + CampaignGroupLicenseUnknownOmitted $($v.CampaignGroupLicenseUnknownOmitted) should equal NoPasskeyNonprivileged $($v.NoPasskeyNonprivileged)."
        }

        # At most, not equal: candidates can also be Informational, a band not sent.
        & $add 'RiskBands' @('Critical', 'High', 'Moderate', 'Low', 'MigrationCandidates') {
            param($v) $v.Critical + $v.High + $v.Moderate + $v.Low -le $v.MigrationCandidates
        } {
            param($v) "Critical $($v.Critical) + High $($v.High) + Moderate $($v.Moderate) + Low $($v.Low) should not exceed MigrationCandidates $($v.MigrationCandidates)."
        }

        & $add 'Blocked' @('BlockedAtRetirement', 'BlockedWithNoDestination', 'BlockedAdminsAtRetirement', 'MigrationCandidates') {
            param($v)
            $v.BlockedAtRetirement -le $v.MigrationCandidates -and
            $v.BlockedWithNoDestination -le $v.BlockedAtRetirement -and
            $v.BlockedAdminsAtRetirement -le $v.BlockedAtRetirement
        } {
            param($v) "BlockedWithNoDestination $($v.BlockedWithNoDestination) and BlockedAdminsAtRetirement $($v.BlockedAdminsAtRetirement) should not exceed BlockedAtRetirement $($v.BlockedAtRetirement), which should not exceed MigrationCandidates $($v.MigrationCandidates)."
        }

        # External users with only a phone are counted apart from BlockedAtRetirement, over the
        # same migration candidates, so the two together still fit inside them. A separate check
        # rather than a fifth field on 'Blocked', so a summary from a build that predates
        # ExternalPhoneOnly keeps its 'Blocked' check instead of turning it to 'not checked'.
        & $add 'BlockedWithExternal' @('BlockedAtRetirement', 'ExternalPhoneOnly', 'MigrationCandidates') {
            param($v) $v.BlockedAtRetirement + $v.ExternalPhoneOnly -le $v.MigrationCandidates
        } {
            param($v) "BlockedAtRetirement $($v.BlockedAtRetirement) + ExternalPhoneOnly $($v.ExternalPhoneOnly) should not exceed MigrationCandidates $($v.MigrationCandidates)."
        }

        # A part of BlockedAtRetirement, so never more than it. Null when the assessment could
        # not tell who is an active Global Administrator, and the check then reads not checked.
        & $add 'BlockedLater' @('BlockedFromJul1', 'BlockedAtRetirement') {
            param($v) $v.BlockedFromJul1 -le $v.BlockedAtRetirement
        } {
            param($v) "BlockedFromJul1 $($v.BlockedFromJul1) should not exceed BlockedAtRetirement $($v.BlockedAtRetirement)."
        }

        # A user in either policy's scope is a migration candidate unless excluded by pattern:
        # the scope counts run over every enabled row, the candidates over the same rows minus
        # the excluded ones. So neither scope can exceed the candidates by more than the
        # exclusions. The scopes overlap, so each is checked alone rather than summed.
        & $add 'PolicyScope' @('InSmsPolicyScope', 'InVoicePolicyScope', 'UsersExcludedByPattern', 'MigrationCandidates') {
            param($v)
            $v.InSmsPolicyScope - $v.UsersExcludedByPattern -le $v.MigrationCandidates -and
            $v.InVoicePolicyScope - $v.UsersExcludedByPattern -le $v.MigrationCandidates
        } {
            param($v) "InSmsPolicyScope $($v.InSmsPolicyScope) and InVoicePolicyScope $($v.InVoicePolicyScope), each minus UsersExcludedByPattern $($v.UsersExcludedByPattern), should not exceed MigrationCandidates $($v.MigrationCandidates)."
        }

        & $add 'Candidates' @('MigrationCandidates', 'EnabledUsersAssessed') {
            param($v) $v.MigrationCandidates -le $v.EnabledUsersAssessed
        } {
            param($v) "MigrationCandidates $($v.MigrationCandidates) should not exceed EnabledUsersAssessed $($v.EnabledUsersAssessed)."
        }

        return $checks.ToArray()
    }

    function New-NarrativePayload {
        # The whole of what is sent about the tenant. Built by copying named fields, each through
        # a validator for its kind, so a value that is not what its field promises -- text in a
        # count, a sentence in a state -- goes as null rather than as whatever it says.
        param(
            [Parameter(Mandatory)][object]$Summary,
            [Parameter(Mandatory)][datetime]$Now
        )

        $assessment = [ordered]@{}
        foreach ($name in $script:NarrativeCountFields) {
            $value = Get-PropertyValue $Summary $name
            $parsed = 0L
            $assessment[$name] = if ($value -is [bool]) { $null }
            elseif ($null -ne $value -and [long]::TryParse([string]$value, [ref]$parsed) -and $parsed -ge 0) { $parsed }
            else { $null }
        }
        foreach ($name in $script:NarrativeFlagFields) {
            $value = Get-PropertyValue $Summary $name
            $assessment[$name] = if ($value -is [bool]) { $value } else { $null }
        }
        foreach ($name in $script:NarrativeStateFields) {
            $value = [string](Get-PropertyValue $Summary $name)
            $assessment[$name] = if ($value -cmatch '^\(?[A-Za-z]{1,40}\)?$') { $value } else { $null }
        }
        foreach ($name in $script:NarrativeDateFields) {
            $value = Get-PropertyValue $Summary $name
            $parsed = [datetimeoffset]::MinValue
            $assessment[$name] = if ($value -is [datetime]) { $value.ToUniversalTime().ToString('yyyy-MM-dd') }
            elseif ($null -ne $value -and [datetimeoffset]::TryParse([string]$value, [cultureinfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) { $parsed.UtcDateTime.ToString('yyyy-MM-dd') }
            else { $null }
        }

        # The same two dates the assessment hardcodes, from Microsoft Learn (README, sources).
        $passkeyAutoEnablement = [datetime]'2026-09-01'
        $smsVoiceRetirement = [datetime]'2027-02-01'
        $today = $Now.Date
        # Days are counted from the assessment's local date, exactly as the HTML report counts
        # them, so a narrative drafted a day or a week after the run states the same figure as
        # the report it is sent beside. The clock stands in only for a summary with no time.
        $countedFrom = $today
        $assessedAt = Get-PropertyValue $Summary 'AssessmentTimeUtc'
        if ($assessedAt) {
            try { $countedFrom = ([datetime]$assessedAt).ToLocalTime().Date } catch { $countedFrom = $today }
        }
        [ordered]@{
            Dates      = [ordered]@{
                Today                 = $today.ToString('yyyy-MM-dd')
                PasskeyAutoEnablement = $passkeyAutoEnablement.ToString('yyyy-MM-dd')
                SmsVoiceRetirement    = $smsVoiceRetirement.ToString('yyyy-MM-dd')
                CountedFrom           = $countedFrom.ToString('yyyy-MM-dd')
                # Clamped at zero, as the report's tile is: a negative count invites the
                # model to write "-14 days until retirement". RetirementPassed says which
                # side of the date the assessment was on, so a zero is never read as "today".
                DaysUntilRetirement   = [math]::Max(0, ($smsVoiceRetirement - $countedFrom).Days)
                RetirementPassed      = $countedFrom -ge $smsVoiceRetirement
            }
            Assessment = $assessment
            DataChecks = @(Get-NarrativeDataCheck -Assessment $assessment)
        }
    }

    function New-NarrativeRequestBody {
        # The Messages API request. The rules are the system prompt; the payload is data in the
        # user turn, so nothing in it is read as an instruction.
        param([Parameter(Mandatory)][System.Collections.IDictionary]$Payload)

        $populations = @($Payload.Assessment.Keys)
        $system = @'
You write the executive summary of a Microsoft Entra assessment for an MSP's client. The client's
users sign in with SMS or voice codes that Microsoft retires on the retirement date in the data.
The reader is a business owner, not an engineer. Write plainly, in US English.

The data is a JSON object of aggregate counts from one tenant. Field meanings:
- BlockedAtRetirement: users whose only MFA method is a phone. From the retirement date they
  meet a passkey registration prompt they cannot skip, and cannot get in until they complete it. The number to drive to zero.
- BlockedFromJul1: the part of BlockedAtRetirement who are active Global Administrators.
  Microsoft gives them until 1 July 2027 instead of 1 February 2027. Null means the assessment
  could not tell; then say every blocked user should be treated as due on 1 February.
- ExternalPhoneOnly: external (guest or B2B) users whose only MFA method here is a phone. They are
  NOT in BlockedAtRetirement; report them as a separate group. Microsoft gives them until 1 July
  2027, and they cannot register a passkey in this tenant yet (Microsoft plans it for early 2027).
  Never tell the client to have them register a passkey. The advice is: have them register
  Microsoft Authenticator or another method that survives, in this tenant, or trust MFA from
  their home organization in cross-tenant access settings if it uses Microsoft Entra. Do not say
  what Microsoft's sign-in prompt does for them; Microsoft does not document it.
- BlockedWithNoDestination: of those, users outside the scope of every method that survives. No
  campaign moves them until a policy changes. Always first if above zero.
- UsersWithPasskey / UsersWithoutPasskey: registered passkeys over every enabled user.
  UsersMissingFromReport have unknown state and are in neither.
- Critical/High/Moderate/Low: risk bands over MigrationCandidates, not over every user.
- NoPasskeyNonprivileged: enabled, nonprivileged users with no passkey registered.
  CampaignCandidates: the part of them who also hold a phone method. Privileged accounts are
  held out of both (NoPasskeyPrivilegedOmitted) and handled one by one. External users are held
  out of both too (NoPasskeyExternalOmitted, CampaignExternalOmitted), because they cannot
  register a passkey in this tenant; a privileged external user is counted as privileged only.
- CampaignGroupImportCount: the licensed users of NoPasskeyNonprivileged, the people the passkey
  campaign actually reaches. CampaignGroupUnlicensedOmitted hold no license and
  CampaignGroupLicenseUnknownOmitted could not be read; both are left out of the campaign. Size
  the campaign action by CampaignGroupImportCount and name the two left-out counts, so a reader
  comparing it with the number of people without a passkey sees where the difference went.
- UsersDefaultingToPhonePrompt: not stopped at sign-in, but still prompted for the phone by default.
- CaRegistrationBlockingEnabled: enabled Conditional Access policies that block the page where
  users register a passkey, under some or all conditions. Microsoft applies them before the
  registration nudge, so above zero means the campaign may not reach everyone.
- CaPhoneNotPasskeyStrengthEnabled: enabled Conditional Access policies that require a sign-in
  strength a phone meets and a passkey does not. Registering a passkey does not satisfy them.
- EnabledUsersAssessed: enabled user accounts. Enabled is not active: some have never signed in.
- MigrationCandidates: users in scope of the SMS or voice policy, holding a phone method, or on
  legacy per-user MFA. In scope is not the same as using a phone, so never say they all "use"
  phone codes or "need to move".
- CaMfaPoliciesEnabled: enabled Conditional Access policies that require MFA.
  LegacyPerUserMfaInForce: users with the older per-user MFA setting on. When
  CaMfaPoliciesEnabled is 0, MFA may not be required for most users at all, which matters more
  than the retirement: lead the headline and the first action with it, and add the caveat
  "Security defaults were not assessed" (they would also require MFA; this data cannot show them).

DataChecks: results of consistency checks the tool ran on these counts. Each is passed, failed
or not checked. A failed check means the figures it names disagree with each other: use none of
them in the headline, summary or actions, add the caveat "Some figures are being rechecked
before this summary is final", and describe the failure in data_checks.

data_checks is for the MSP technician, never the client. List each failed check in plain words,
and anything else in the data that looks inconsistent or implausible, with the figures involved.
Leave it empty when nothing does. Never put these notes in the client text.

Rules, all mandatory:
- Never advise turning off legacy per-user MFA unless CaMfaPoliciesEnabled is above zero. Without
  such a policy it may be the only MFA those users have; the step is to require MFA with a
  Conditional Access policy that covers them first, and only then retire per-user MFA.
- When a flag shows a check did not complete, say it did not complete and what it withheld, and
  never give a cause, a permission or a fix the data does not state.
- Call user accounts enabled, never "active".
- null means "not assessed". Never treat it as zero, and say it was not assessed if it matters.
- Every number you use must appear in the data, and you say in plain words whom it counts.
  Never print a field name in the text; the page shows each action's field and figure itself.
- Registered is not used: nothing here shows anyone signing in with a passkey. Never say they do.
- Never call the tenant ready, compliant, done, safe or secure, and give no percentage of
  readiness. Describe what the numbers show and what to do next.
- Use no date but those in the Dates object. DaysUntilRetirement counts from CountedFrom,
  the day of the assessment, not from Today; say "as of" that date if you use it.
- When RetirementPassed is true, the retirement had already happened when the tenant was
  assessed: write about it in the past tense, give no countdown, and describe users stopped
  at sign-in as stopped now, not as about to be.
- Say users are stopped at sign-in, never locked out: Microsoft states nobody is locked out on
  the retirement date; they must register a passkey before they can continue.
- Each action names, in population, the one field whose people it acts on.
- 2 to 6 actions, most urgent first. Headline one sentence. Summary at most 120 words.
'@

        $schema = [ordered]@{
            type                 = 'object'
            additionalProperties = $false
            required             = @('headline', 'summary', 'actions', 'caveats', 'data_checks')
            properties           = [ordered]@{
                headline = [ordered]@{ type = 'string' }
                summary  = [ordered]@{ type = 'string' }
                actions  = [ordered]@{
                    type  = 'array'
                    items = [ordered]@{
                        type                 = 'object'
                        additionalProperties = $false
                        required             = @('title', 'detail', 'population')
                        properties           = [ordered]@{
                            title      = [ordered]@{ type = 'string' }
                            detail     = [ordered]@{ type = 'string' }
                            population = [ordered]@{ type = 'string'; enum = $populations }
                        }
                    }
                }
                caveats  = [ordered]@{ type = 'array'; items = [ordered]@{ type = 'string' } }
                data_checks = [ordered]@{ type = 'array'; items = [ordered]@{ type = 'string' } }
            }
        }

        [ordered]@{
            model         = $script:ClaudeModel
            max_tokens    = 16000
            system        = $system
            messages      = @([ordered]@{
                    role    = 'user'
                    content = "Assessment data:`n" + ($Payload | ConvertTo-Json -Depth 6)
                })
            output_config = [ordered]@{
                effort = 'high'
                format = [ordered]@{ type = 'json_schema'; schema = $schema }
            }
            # A declined request is retried server-side on a model chosen for the reason it was
            # declined; the beta header below turns this on.
            fallbacks     = 'default'
        }
    }

    function Get-NarrativeApiKey {
        # Never echoed, never written, never put in an error. Deliberately not the generic
        # ANTHROPIC_API_KEY: a key exported for another tool must not be used, or billed, here.
        param([string]$ApiKeyName)

        if ($ApiKeyName) {
            if (-not (Get-Command -Name Get-Secret -ErrorAction SilentlyContinue)) {
                throw "-ApiKeyName needs Microsoft.PowerShell.SecretManagement (Install-Module Microsoft.PowerShell.SecretManagement)."
            }
            $key = Get-Secret -Name $ApiKeyName -AsPlainText
            if (-not $key) { throw "The secret '$ApiKeyName' is empty or was not found." }
            return [string]$key
        }
        # A key set for this session wins over the stored one: it is the more deliberate choice.
        if ($env:EP_ANTHROPIC_API_KEY) { return $env:EP_ANTHROPIC_API_KEY }

        # Then the default vault, under the same project-specific name, so the key can be
        # stored once (encrypted) instead of typed or left in a plain-text user variable. A
        # missing secret, a locked vault and an absent module all mean "no stored key" here;
        # none of their errors carries the secret, and none is surfaced in case one ever did.
        if (Get-Command -Name Get-Secret -ErrorAction SilentlyContinue) {
            $key = $null
            try { $key = Get-Secret -Name 'EP_ANTHROPIC_API_KEY' -AsPlainText -ErrorAction Stop } catch { $key = $null }
            if ($key) { return [string]$key }
        }
        throw 'No Claude API key. Store one once with Set-Secret -Name EP_ANTHROPIC_API_KEY (Microsoft.PowerShell.SecretManagement), set the EP_ANTHROPIC_API_KEY environment variable, or pass -ApiKeyName. If the secret is stored, the vault may be locked: run Unlock-SecretStore. Run with -ShowPayload to see what would be sent without one.'
    }

    function Invoke-ClaudeMessage {
        # The one POST in this project that is not Graph's $batch envelope. Its failure is
        # reported by status code only: an error record can carry the request, and the request
        # carries the key.
        param(
            [Parameter(Mandatory)][System.Collections.IDictionary]$Body,
            [Parameter(Mandatory)][string]$ApiKey
        )

        $headers = @{
            'x-api-key'         = $ApiKey
            'anthropic-version' = $script:AnthropicVersion
            'anthropic-beta'    = 'server-side-fallback-2026-07-01'
        }
        try {
            return Invoke-RestMethod -Method POST -Uri $script:AnthropicMessagesUri -Headers $headers `
                -ContentType 'application/json' -Body ($Body | ConvertTo-Json -Depth 12 -Compress) -TimeoutSec 600
        } catch {
            $status = $null
            $response = Get-PropertyValue $_.Exception 'Response'
            if ($response) { $status = [int](Get-PropertyValue $response 'StatusCode') }
            $detail = if ($status) { "HTTP $status" } else { $_.Exception.GetType().Name }
            throw "The Claude API request failed ($detail). Check the key, the account's credit, and that api.anthropic.com is reachable."
        }
    }

    function ConvertFrom-NarrativeResponse {
        # A reply is used only if it finished normally and matches the schema in full. A
        # refusal, a truncated reply or a missing field fails the run rather than rendering a
        # partial page a technician might send.
        param([Parameter(Mandatory)][object]$Response)

        $stop = [string](Get-PropertyValue $Response 'stop_reason')
        if ($stop -ne 'end_turn') {
            throw "The Claude API did not finish the draft (stop_reason: $stop). Nothing was written."
        }

        $text = (@(Get-PropertyValue $Response 'content') |
                Where-Object { (Get-PropertyValue $_ 'type') -eq 'text' } |
                ForEach-Object { Get-PropertyValue $_ 'text' }) -join ''
        try { $narrative = $text | ConvertFrom-Json -Depth 8 } catch { throw 'The Claude API reply was not valid JSON. Nothing was written.' }

        foreach ($field in 'headline', 'summary') {
            if (-not ((Get-PropertyValue $narrative $field) -is [string])) { throw "The draft is missing '$field'. Nothing was written." }
        }
        $actions = Get-PropertyValue $narrative 'actions'
        if ($null -eq $actions -or @($actions).Count -eq 0) { throw "The draft is missing 'actions'. Nothing was written." }
        $allowed = @($script:NarrativeCountFields + $script:NarrativeFlagFields + $script:NarrativeStateFields + $script:NarrativeDateFields)
        foreach ($action in @($actions)) {
            foreach ($field in 'title', 'detail', 'population') {
                if (-not ((Get-PropertyValue $action $field) -is [string])) { throw "An action in the draft is missing '$field'. Nothing was written." }
            }
            if ($action.population -cnotin $allowed) {
                throw "An action cites '$($action.population)', which is not a figure that was sent. Nothing was written."
            }
        }
        # Presence, not value: an empty JSON array unrolls to $null on its way out of a
        # function, and an empty list is a valid answer for both of these.
        if (-not $narrative.PSObject.Properties['caveats']) { throw "The draft is missing 'caveats'. Nothing was written." }
        $caveats = $narrative.caveats
        foreach ($caveat in @($caveats)) {
            if (-not ($caveat -is [string])) { throw 'A caveat in the draft is not text. Nothing was written.' }
        }
        if (-not $narrative.PSObject.Properties['data_checks']) { throw "The draft is missing 'data_checks'. Nothing was written." }
        $dataChecks = $narrative.data_checks
        foreach ($note in @($dataChecks)) {
            if (-not ($note -is [string])) { throw 'A data check note in the draft is not text. Nothing was written.' }
        }
        return $narrative
    }

    function New-NarrativeHtml {
        # Every model string is encoded. Each action's figure is printed from the payload, not
        # from the model's prose, so the number beside it is the tool's own.
        param(
            [Parameter(Mandatory)][object]$Narrative,
            [Parameter(Mandatory)][System.Collections.IDictionary]$Payload
        )

        $actionItems = foreach ($action in @($Narrative.actions)) {
            $figure = $Payload.Assessment[$action.population]
            $shown = if ($null -eq $figure) { 'not assessed' } else { [string]$figure }
            "<li><strong>$(ConvertTo-SafeHtml $action.title)</strong><br>$(ConvertTo-SafeHtml $action.detail)" +
            "<div class=""fig"">$(ConvertTo-SafeHtml $action.population): $(ConvertTo-SafeHtml $shown)</div></li>"
        }
        $caveatItems = foreach ($caveat in @($Narrative.caveats)) { "<li>$(ConvertTo-SafeHtml $caveat)</li>" }
        # The technician's section. The tool's own checks are printed from the payload whatever
        # the model wrote, so a failed identity shows even when the model missed it.
        $checkRows = foreach ($check in @($Payload.DataChecks)) {
            "<tr><td>$(ConvertTo-SafeHtml $check.Check)</td><td class=""r-$(($check.Result -replace ' ', '-'))"">$(ConvertTo-SafeHtml $check.Result)</td><td>$(ConvertTo-SafeHtml $check.Detail)</td></tr>"
        }
        $modelNotes = @(Get-PropertyValue $Narrative 'data_checks')
        $modelNoteItems = if ($modelNotes.Count -gt 0) {
            ($modelNotes | ForEach-Object { "<li>$(ConvertTo-SafeHtml $_)</li>" }) -join "`n"
        }
        else { '<li>Nothing flagged.</li>' }
        $failedCount = @($Payload.DataChecks | Where-Object Result -eq 'failed').Count
        $techOpen = if ($failedCount -gt 0 -or ($modelNotes.Count -gt 0)) { ' open' } else { '' }
        $sentRows = foreach ($key in $Payload.Assessment.Keys) {
            $value = $Payload.Assessment[$key]
            $shown = if ($null -eq $value) { 'not assessed' } else { [string]$value }
            "<tr><td>$(ConvertTo-SafeHtml $key)</td><td>$(ConvertTo-SafeHtml $shown)</td></tr>"
        }

        @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SMS and voice MFA retirement: summary</title>
<style>
body { font-family: Segoe UI, system-ui, sans-serif; max-width: 52rem; margin: 2rem auto; padding: 0 1rem; color: #1b1b1b; background: #fff; line-height: 1.5; }
.tech { border: 2px dashed #a4262c; padding: .5rem .9rem; margin-top: 1rem; }
.r-failed { color: #a4262c; font-weight: 600; }
.banner { background: #fff4ce; border: 1px solid #c19c00; padding: .6rem .9rem; border-radius: 4px; font-weight: 600; }
h1 { font-size: 1.5rem; margin-top: 1.5rem; }
ol li { margin-bottom: .8rem; }
.fig { font-size: .85rem; color: #555; font-family: Consolas, monospace; }
details { margin-top: 2rem; }
table { border-collapse: collapse; font-size: .85rem; }
td { border: 1px solid #ddd; padding: .2rem .5rem; }
footer { margin-top: 2rem; font-size: .8rem; color: #555; }
</style>
</head>
<body>
<div class="banner">AI-drafted from aggregate counts. Review before sending.</div>
<details class="tech"$techOpen>
<summary>For the technician, not for the client: data checks ($failedCount failed). Delete this section before sending.</summary>
<table>
$($checkRows -join "`n")
</table>
<p>What the draft flagged:</p>
<ul>
$modelNoteItems
</ul>
</details>
<h1>$(ConvertTo-SafeHtml $Narrative.headline)</h1>
<p>$(ConvertTo-SafeHtml $Narrative.summary)</p>
<h2>Next steps</h2>
<ol>
$($actionItems -join "`n")
</ol>
<h2>Caveats</h2>
<ul>
$($caveatItems -join "`n")
</ul>
<details>
<summary>The figures that were sent (nothing else about the tenant was)</summary>
<table>
$($sentRows -join "`n")
</table>
</details>
<footer>Written as of $(ConvertTo-SafeHtml $Payload.Dates.Today). Microsoft-provided SMS and voice MFA $(if ($Payload.Dates.RetirementPassed) { 'was retired' } else { 'retires' }) on $(ConvertTo-SafeHtml $Payload.Dates.SmsVoiceRetirement).</footer>
</body>
</html>
"@
    }

    $summary = $null
}

process {
    # The summary is the one object carrying the headline count; per-user rows from -PassThru
    # do not. The last such object wins, matching the summary contract.
    if ($null -ne $InputObject -and $InputObject.PSObject.Properties['BlockedAtRetirement']) {
        $summary = $InputObject
    }
}

end {
    if ($null -eq $summary) {
        throw 'No assessment summary arrived. Pipe the output of Get-EntraSmsVoiceMigrationImpact.ps1 into this script.'
    }

    $payload = New-NarrativePayload -Summary $summary -Now $Now
    foreach ($check in @($payload.DataChecks | Where-Object Result -eq 'failed')) {
        Write-Warning "Data check $($check.Check) failed: $($check.Detail) The draft is told to keep these figures out of the client text."
    }
    $body = New-NarrativeRequestBody -Payload $payload

    if ($ShowPayload) {
        # Emitted rather than written to the host, so it can be saved and handed to a client.
        return ($body | ConvertTo-Json -Depth 12)
    }

    $apiKey = Get-NarrativeApiKey -ApiKeyName $ApiKeyName

    Write-Host 'Sending aggregate counts to the Claude API (no names, no per-user data)...'
    $response = Invoke-ClaudeMessage -Body $body -ApiKey $apiKey
    $apiKey = $null
    $narrative = ConvertFrom-NarrativeResponse -Response $response
    $html = New-NarrativeHtml -Narrative $narrative -Payload $payload

    Write-ProtectedFile -TargetPath $OutputPath -SkipAclHardening:$SkipAclHardening -Writer {
        param($Destination)
        $html | Out-File -LiteralPath $Destination -Encoding utf8
    }
    Write-Host "Draft written: $OutputPath"
    Write-Host 'It is AI-written from counts alone. Read it before it goes to a client.' -ForegroundColor Yellow

    if ($PassThru) { $narrative }
}
