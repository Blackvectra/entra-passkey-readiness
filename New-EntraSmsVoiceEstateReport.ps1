#Requires -Version 7.4
<#
.SYNOPSIS
    Builds one HTML page ranking every tenant in a sweep by how many people it strands.

.DESCRIPTION
    Reads a SweepSummary_*.csv written by Invoke-EntraSmsVoiceSweep.ps1 and produces a
    single self-contained HTML page covering the whole estate.

    The per-tenant reports answer "what do I do in this tenant". This answers the question
    an account manager and a service delivery lead actually ask, which the per-tenant files
    cannot: across ninety customers, which ones do I work this week, and which ones have I
    not really measured yet.

    Reads files only. No Graph calls, no permissions, no network. It is safe to run against
    an evidence folder on a machine that has never been connected to any tenant.

.PARAMETER SummaryPath
    A SweepSummary_*.csv. Alternative to -ReportRoot.

.PARAMETER ReportRoot
    The -ReportRoot a sweep wrote to. The newest SweepSummary_*.csv under it is used.

.PARAMETER OutputPath
    Destination HTML file. Defaults to EstateReadiness_<timestamp>.html beside the summary.

.PARAMETER Title
    Heading for the report. Your own name, not a customer's -- this file names every
    customer in the estate and is not a client deliverable.

.PARAMETER SkipAclHardening
    Skip restricting output file permissions. Use only where the filesystem rejects it.

.PARAMETER PassThru
    Emit the rollup object to the pipeline in addition to writing the file.

.EXAMPLE
    .\New-EntraSmsVoiceEstateReport.ps1 -ReportRoot D:\ClientEvidence\EntraMigration

.EXAMPLE
    .\New-EntraSmsVoiceEstateReport.ps1 -SummaryPath .\SweepSummary_20260821_143000.csv `
        -Title 'Contoso MSP' -OutputPath D:\Reports\estate.html

.NOTES
    This report names every customer in the estate alongside how many of their privileged
    accounts are about to lose MFA. It is the single highest-value file this project
    produces and the one least suitable for sending anywhere. See SECURITY.md.
#>

[CmdletBinding(DefaultParameterSetName = 'ReportRoot')]
param(
    [Parameter(Mandatory, ParameterSetName = 'SummaryPath')]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$SummaryPath,

    [Parameter(Mandatory, ParameterSetName = 'ReportRoot')]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$ReportRoot,

    [Parameter()]
    [string]$OutputPath,

    [Parameter()]
    [string]$Title,

    [Parameter()]
    [switch]$SkipAclHardening,

    [Parameter()]
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Get-Column {
    # Sweep summaries written by different builds carry different columns. Asking a row
    # for one it does not have throws under StrictMode, and this report exists to be run
    # against evidence folders that have accumulated over months.
    param($Row, [string]$Name)

    if ($null -eq $Row) { return '' }
    $property = $Row.PSObject.Properties[$Name]
    if ($property -and $null -ne $property.Value) { return $property.Value }
    return ''
}

function ConvertTo-SafeHtml {
    # Customer labels come from an operator-supplied tenant list, and the Error column
    # carries whatever Graph or a child process said. Both reach this page; neither is
    # trusted markup.
    param([AllowNull()][object]$Value)

    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function ConvertTo-Count {
    # A summary column that is absent, empty, or non-numeric is not zero findings -- but
    # for arithmetic it has to become something. Zero is the honest choice here because
    # the confidence column reports the uncertainty separately; inventing a negative
    # sentinel would corrupt an estate total the way it once did in the sweep console.
    param($Value)

    $parsed = 0
    if ([int]::TryParse([string]$Value, [ref]$parsed)) { return $parsed }
    return 0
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

function Get-EstateRollup {
    # Every number the report prints, computed in one place from the summary rows.
    #
    # Separated from the rendering so the arithmetic is testable without parsing HTML,
    # and so a future second output format cannot recompute any of it differently.
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,
        # Compared against each row's AssessmentTimeUtc. Defaults to now so a caller that
        # only wants the arithmetic does not have to supply one.
        [datetime]$GeneratedAt = (Get-Date),
        # A tenant assessed longer ago than this is reported as stale rather than current.
        # Fourteen days is a fortnight of joiners, leavers and registration drift.
        [ValidateRange(1, 3650)][int]$StaleAfterDays = 14
    )

    $assessed = @($Rows | Where-Object { (Get-Column $_ 'Status') -eq 'Success' })
    $failed = @($Rows | Where-Object { (Get-Column $_ 'Status') -ne 'Success' })

    # A tenant is a lower bound when its authentication methods policy is not fully
    # migrated, so the legacy per-user MFA and SSPR pages still govern it and this
    # assessment cannot see them. Zero findings there means "not measured", not "clean".
    $lowerBound = @($assessed | Where-Object { (Get-Column $_ 'AssessmentConfidence') -eq 'LowerBound' })

    # The distinction that decides the reading order. A lower-bound tenant with findings
    # is already on the work queue; a lower-bound tenant showing nothing is the one that
    # gets skipped, because it looks identical to a tenant that is genuinely clean.
    $lowerBoundSilent = @($lowerBound | Where-Object {
            (ConvertTo-Count (Get-Column $_ 'Critical')) +
            (ConvertTo-Count (Get-Column $_ 'High')) +
            (ConvertTo-Count (Get-Column $_ 'BlockedAtRetirement')) -le 0
        })

    # Rows carried forward by the sweep's -Resume are copied verbatim into a summary
    # stamped with the day the sweep ran, so the file's own date says nothing about when
    # any individual tenant was measured. Ranking an estate on a six-week-old zero is the
    # same failure as ranking it on a lower-bound zero: the row looks settled, so it gets
    # skipped. A row with no AssessmentTimeUtc at all was written by a build from before
    # that column existed, and is treated as undated rather than assumed fresh.
    $staleCutoff = $GeneratedAt.ToUniversalTime().AddDays(-$StaleAfterDays)
    $stale = @($assessed | Where-Object {
            $stamp = [string](Get-Column $_ 'AssessmentTimeUtc')
            if ([string]::IsNullOrWhiteSpace($stamp)) { return $true }
            $parsed = [datetime]::MinValue
            if (-not [datetime]::TryParse($stamp, [ref]$parsed)) { return $true }
            return ($parsed.ToUniversalTime() -lt $staleCutoff)
        })

    $sum = {
        param([string]$Column)
        $total = 0
        foreach ($row in $assessed) { $total += ConvertTo-Count (Get-Column $row $Column) }
        return $total
    }

    # Ranked the way the estate should be worked: failures first, because a tenant that
    # did not report is not a tenant with no findings; then the silent lower-bound
    # tenants, which is the whole reason confidence is measured; then by the number of
    # people actually stranded, then by band.
    $ranked = $Rows | Sort-Object `
        @{ Expression = { if ((Get-Column $_ 'Status') -eq 'Success') { 1 } else { 0 } }; Ascending = $true }, `
        @{ Expression = {
                $confidence = [string](Get-Column $_ 'AssessmentConfidence')
                $findings = (ConvertTo-Count (Get-Column $_ 'Critical')) + (ConvertTo-Count (Get-Column $_ 'High'))
                if ($confidence -eq 'LowerBound' -and $findings -le 0) { 0 } else { 1 }
            }; Ascending = $true }, `
        @{ Expression = { ConvertTo-Count (Get-Column $_ 'BlockedAtRetirement') }; Descending = $true }, `
        @{ Expression = { ConvertTo-Count (Get-Column $_ 'BlockedFromFeb1') }; Descending = $true }, `
        @{ Expression = { ConvertTo-Count (Get-Column $_ 'Critical') }; Descending = $true }, `
        @{ Expression = { ConvertTo-Count (Get-Column $_ 'High') }; Descending = $true }

    return [PSCustomObject][ordered]@{
        TenantsTotal            = @($Rows).Count
        TenantsAssessed         = $assessed.Count
        TenantsFailed           = $failed.Count
        TenantsLowerBound       = $lowerBound.Count
        TenantsLowerBoundSilent = $lowerBoundSilent.Count
        # Tenants with at least one person who stops being able to sign in. A different
        # number from the total blocked users, and the one that answers "how many customer
        # conversations is this".
        TenantsWithBlocked      = @($assessed | Where-Object { (ConvertTo-Count (Get-Column $_ 'BlockedAtRetirement')) -gt 0 }).Count
        UsersBlocked            = & $sum 'BlockedAtRetirement'
        AdminsBlocked           = & $sum 'BlockedAdminsAtRetirement'
        MigrationCandidates     = & $sum 'MigrationCandidates'
        Critical                = & $sum 'Critical'
        High                    = & $sum 'High'
        UsersAssessed           = & $sum 'EnabledUsersAssessed'
        TenantsStale            = $stale.Count
        StaleAfterDays          = $StaleAfterDays
        Failed                  = $failed
        LowerBoundSilent        = $lowerBoundSilent
        Stale                   = $stale
        Ranked                  = @($ranked)
    }
}

function New-EstateReportHtml {
    # One self-contained page: no external stylesheet, no font, no script, no image. It is
    # opened from a file share years from now and has to render identically then.
    param(
        [Parameter(Mandatory)]$Rollup,
        [Parameter(Mandatory)][string]$Heading,
        [Parameter(Mandatory)][datetime]$GeneratedAt,
        [Parameter(Mandatory)][string]$SourceName
    )

    $autoEnableDate = [datetime]'2026-09-01'
    $retirementDate = [datetime]'2027-02-01'
    # Whole calendar days, as the per-tenant report counts them: casting the fractional
    # TotalDays to [int] rounded it, so an afternoon page read a day fewer than the tenant
    # reports it ranks.
    $daysToAutoEnable = [math]::Max(0, ($autoEnableDate - $GeneratedAt.Date).Days)
    $daysToRetirement = [math]::Max(0, ($retirementDate - $GeneratedAt.Date).Days)
    $dayWord = { param([int]$Count) if ($Count -eq 1) { '1 day' } else { "$Count days" } }

    # Same reason as the per-tenant report: a clamped countdown sits at '0 days' forever
    # once the date has passed, beside a sentence still in the future tense.
    $autoEnablePassed = $GeneratedAt -ge $autoEnableDate
    $retirementPassed = $GeneratedAt -ge $retirementDate
    $autoEnableCount = if ($autoEnablePassed) { 'In effect' } else { & $dayWord $daysToAutoEnable }
    $retirementCount = if ($retirementPassed) { 'Passed' } else { & $dayWord $daysToRetirement }
    $autoEnableText = if ($autoEnablePassed) {
        'users in SMS or voice scope have been auto-enabled for passkeys and are nudged to register at MFA sign-in.'
    } else {
        'users in SMS or voice scope are auto-enabled for passkeys and nudged to register at their next MFA sign-in.'
    }

    $blocked = $Rollup.UsersBlocked
    $headlineClass = if ($blocked -gt 0) { 'headline' } else { 'headline good' }
    $headlineText = if ($blocked -gt 0) {
        $adminNote = if ($Rollup.AdminsBlocked -gt 0) { " $($Rollup.AdminsBlocked) of them privileged." } else { '' }
        "user$(if ($blocked -ne 1) { 's' }) across $($Rollup.TenantsWithBlocked) customer$(if ($Rollup.TenantsWithBlocked -ne 1) { 's' }) hold a phone number as their only method that satisfies MFA.$adminNote At their next sign-in after 1 February 2027 they meet a registration prompt they cannot skip, and cannot work until they complete it."
    } else {
        'users across the estate hold a phone number as their only method that satisfies MFA. Nobody is stranded by the retirement on the evidence gathered here.'
    }

    # Two warning bands, printed before the table rather than after it. Both describe
    # tenants whose row in the table looks unremarkable, which is exactly why a reader
    # scanning for large numbers misses them.
    $warnings = [System.Collections.Generic.List[string]]::new()

    if ($Rollup.TenantsFailed -gt 0) {
        $names = ($Rollup.Failed | ForEach-Object {
                $reason = [string](Get-Column $_ 'Error')
                if ($reason.Length -gt 160) { $reason = $reason.Substring(0, 157) + '...' }
                "<li><strong>$(ConvertTo-SafeHtml (Get-Column $_ 'Customer'))</strong> &mdash; $(ConvertTo-SafeHtml $reason)</li>"
            }) -join "`n"
        $warnings.Add(@"
<div class="warn">
<h3>$($Rollup.TenantsFailed) tenant$(if ($Rollup.TenantsFailed -ne 1) { 's' }) did not report</h3>
<p>These are not tenants with no findings. They are tenants with no data, and they carry whatever exposure they had before the sweep ran.</p>
<ul>
$names
</ul>
</div>
"@)
    }

    if ($Rollup.TenantsLowerBoundSilent -gt 0) {
        $names = ($Rollup.LowerBoundSilent | ForEach-Object {
                "<li><strong>$(ConvertTo-SafeHtml (Get-Column $_ 'Customer'))</strong> &mdash; migration state <code>$(ConvertTo-SafeHtml (Get-Column $_ 'PolicyMigrationState'))</code></li>"
            }) -join "`n"
        $warnings.Add(@"
<div class="warn">
<h3>$($Rollup.TenantsLowerBoundSilent) tenant$(if ($Rollup.TenantsLowerBoundSilent -ne 1) { 's' }) reported nothing, and that result cannot be trusted</h3>
<p>Their authentication methods policy is not fully migrated, so the legacy per-user MFA service settings page and the legacy SSPR authentication methods page still govern them. Both can hand out SMS and voice through settings no API exposes. A zero here means <em>not measured</em>, not <em>not exposed</em>.</p>
<ul>
$names
</ul>
<p class="fix">Check each one by hand: <strong>Entra admin center &rsaquo; Protection &rsaquo; Multifactor authentication &rsaquo; Additional cloud-based MFA settings</strong>, and <strong>Password reset &rsaquo; Authentication methods</strong>.</p>
</div>
"@)
    }

    if ($Rollup.TenantsStale -gt 0) {
        $names = ($Rollup.Stale | ForEach-Object {
                $stamp = [string](Get-Column $_ 'AssessmentTimeUtc')
                $when = if ([string]::IsNullOrWhiteSpace($stamp)) { 'no assessment date recorded' }
                        else {
                            $parsed = [datetime]::MinValue
                            if ([datetime]::TryParse($stamp, [ref]$parsed)) {
                                "assessed $($parsed.ToUniversalTime().ToString('yyyy-MM-dd'))"
                            } else { 'no assessment date recorded' }
                        }
                "<li><strong>$(ConvertTo-SafeHtml (Get-Column $_ 'Customer'))</strong> &mdash; $(ConvertTo-SafeHtml $when)</li>"
            }) -join "`n"
        $warnings.Add(@"
<div class="warn">
<h3>$($Rollup.TenantsStale) $(if ($Rollup.TenantsStale -eq 1) { 'tenant carries' } else { 'tenants carry' }) figures older than $($Rollup.StaleAfterDays) days</h3>
<p>The sweep's <code>-Resume</code> copies a tenant that already succeeded straight into the next summary without reassessing it, so a row can be months old in a file written today. Their numbers below describe the tenant as it was on the date shown, not as it is now.</p>
<ul>
$names
</ul>
<p class="fix">Re-run the sweep for these customers without <code>-Resume</code> before treating their figures as current.</p>
</div>
"@)
    }

    $warningHtml = if ($warnings.Count -gt 0) { ($warnings -join "`n") } else { '' }

    $rowsHtml = ($Rollup.Ranked | ForEach-Object {
            $status = [string](Get-Column $_ 'Status')
            $confidence = [string](Get-Column $_ 'AssessmentConfidence')
            $rowBlocked = ConvertTo-Count (Get-Column $_ 'BlockedAtRetirement')
            $rowAdmins = ConvertTo-Count (Get-Column $_ 'BlockedAdminsAtRetirement')
            # How many of the stranded have until 2027-07-01 (active Global
            # Administrators). Read as text, because blank -- an incomplete Global
            # Administrator read, or a sweep from a build that predates the split -- is
            # unknown and is left out of the cell rather than shown as a zero.
            $rowLater = [string](Get-Column $_ 'BlockedFromJul1')
            $laterNote = if ($rowLater -match '^\d+$' -and [int]$rowLater -gt 0) { " <span class='sub'>($rowLater on 1 July)</span>" } else { '' }
            # External users with only a phone are not in the stranded number: they cannot
            # register a passkey in the tenant yet, so they need a different fix. Shown
            # beside it, and blank for a sweep from a build that predates the column.
            $rowExternal = [string](Get-Column $_ 'ExternalPhoneOnly')
            $externalNote = if ($rowExternal -match '^\d+$' -and [int]$rowExternal -gt 0) { " <span class='sub'>(+$rowExternal external)</span>" } else { '' }

            $rowClass = if ($status -ne 'Success') { ' class="failed"' }
                        elseif ($rowBlocked -gt 0) { ' class="urgent"' }
                        else { '' }

            # Stated in words rather than left as an enum. 'LowerBound' means nothing to
            # somebody opening this once a quarter.
            $confidenceCell = switch ($confidence) {
                'Complete' { '<span class="pill ok">Measured</span>' }
                'LowerBound' { '<span class="pill warn-pill">Lower bound</span>' }
                'NotAssessed' { '<span class="pill bad">Not assessed</span>' }
                default { '<span class="pill">' + (ConvertTo-SafeHtml $confidence) + '</span>' }
            }

            $blockedCell = if ($status -ne 'Success') { '&mdash;' }
                           elseif ($rowBlocked -gt 0 -and $rowAdmins -gt 0) { "<strong>$rowBlocked</strong> <span class='sub'>($rowAdmins admin)</span>$laterNote$externalNote" }
                           elseif ($rowBlocked -gt 0) { "<strong>$rowBlocked</strong>$laterNote$externalNote" }
                           else { "0$externalNote" }

            @"
<tr$rowClass>
<td class="cust">$(ConvertTo-SafeHtml (Get-Column $_ 'Customer'))</td>
<td>$confidenceCell</td>
<td class="num">$blockedCell</td>
<td class="num">$(if ($status -ne 'Success') { '&mdash;' } else { ConvertTo-Count (Get-Column $_ 'Critical') })</td>
<td class="num">$(if ($status -ne 'Success') { '&mdash;' } else { ConvertTo-Count (Get-Column $_ 'High') })</td>
<td class="num">$(if ($status -ne 'Success') { '&mdash;' } else { ConvertTo-Count (Get-Column $_ 'MigrationCandidates') })</td>
<td class="num">$(if ($status -ne 'Success') { '&mdash;' } else { ConvertTo-Count (Get-Column $_ 'EnabledUsersAssessed') })</td>
<td><code>$(ConvertTo-SafeHtml (Get-Column $_ 'PolicyMigrationState'))</code></td>
</tr>
"@
        }) -join "`n"

    return @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(ConvertTo-SafeHtml $Heading) - Entra SMS/Voice Estate Readiness</title>
<style>
/* Same visual language as the per-tenant client report, so an estate roll-up and the
   report it links to read as one family of documents. Light ground: this gets printed
   to PDF and attached to a delivery review. */
:root {
  --navy: #0E1B2C; --accent: #0F9D6E;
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
.wrap { max-width: 1240px; margin: 0 auto; padding: 0 28px; }
.eyebrow { font-size: 11px; letter-spacing: 2.2px; text-transform: uppercase;
  color: var(--accent); font-weight: 700; margin-bottom: 8px; }
h1 { font-size: 30px; margin: 0 0 6px; letter-spacing: -0.4px; font-weight: 650; }
.masthead .sub { color: #A9BDD2; font-size: 13.5px; }

main { padding: 8px 0 60px; }
h2 { font-size: 12.5px; text-transform: uppercase; letter-spacing: 1.6px;
  color: var(--ink-3); margin: 42px 0 14px; font-weight: 700;
  padding-bottom: 8px; border-bottom: 1px solid var(--rule); }

.clock { display: flex; gap: 14px; flex-wrap: wrap; margin: 22px 0 4px; }
.clock > div { background: var(--panel); border: 1px solid var(--rule);
  border-left: 3px solid var(--accent); border-radius: 4px; padding: 13px 17px; flex: 1 1 260px; }
.clock .d { font-size: 21px; font-weight: 700; letter-spacing: -0.3px; }
.clock .t { font-size: 12px; color: var(--ink-2); margin-top: 3px; line-height: 1.45; }

.headline { display: flex; align-items: center; gap: 22px; border: 1px solid var(--rule);
  border-left: 4px solid var(--crit); border-radius: 6px; padding: 20px 24px;
  background: var(--panel); margin-top: 18px; }
.headline.good { border-left-color: var(--low); }
.headline .hn { font-size: 46px; font-weight: 700; line-height: 1; letter-spacing: -1.5px;
  color: var(--crit); font-variant-numeric: tabular-nums; }
.headline.good .hn { color: var(--low); }
.headline .ht { font-size: 13.5px; line-height: 1.55; color: var(--ink); max-width: 78ch; }

.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px; margin-top: 16px; }
.card { background: var(--panel); border: 1px solid var(--rule); border-radius: 5px;
  padding: 15px 17px; }
.card .n { font-size: 27px; font-weight: 700; line-height: 1.1; letter-spacing: -0.5px;
  font-variant-numeric: tabular-nums; }
.card .l { font-size: 10.5px; text-transform: uppercase; letter-spacing: 1.1px;
  color: var(--ink-3); margin-top: 6px; font-weight: 600; }
.card.crit .n { color: var(--crit); } .card.high .n { color: var(--high); }
.card.warnc .n { color: var(--mod); } .card.ok .n { color: var(--low); }

.warn { border: 1px solid var(--rule); border-left: 4px solid var(--mod);
  background: var(--panel); border-radius: 6px; padding: 16px 22px; margin: 16px 0; }
.warn h3 { margin: 0 0 8px; font-size: 15px; font-weight: 650; }
.warn p { margin: 0 0 10px; font-size: 13.5px; color: var(--ink-2); max-width: 82ch; }
.warn ul { margin: 0; padding-left: 20px; font-size: 13.5px; }
.warn li { margin-bottom: 4px; }
.warn .fix { margin-top: 10px; color: var(--ink); }

/* Wide table, narrow phone. Scrolls inside its own box so the page never does. */
.tablewrap { overflow-x: auto; border: 1px solid var(--rule); border-radius: 6px; margin-top: 14px; }
table { border-collapse: collapse; width: 100%; font-size: 13.5px; min-width: 900px; }
th { background: var(--panel); text-align: left; padding: 10px 14px; font-size: 10.5px;
  text-transform: uppercase; letter-spacing: 1.1px; color: var(--ink-3); font-weight: 700;
  border-bottom: 1px solid var(--rule); white-space: nowrap; }
td { padding: 10px 14px; border-bottom: 1px solid var(--rule); vertical-align: middle; }
tr:last-child td { border-bottom: none; }
td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
td.cust { font-weight: 600; }
td .sub { color: var(--ink-3); font-size: 12px; font-weight: 400; }
tr.urgent td.cust { box-shadow: inset 3px 0 0 var(--crit); }
tr.failed { background: #FDF6F6; }
tr.failed td.cust { box-shadow: inset 3px 0 0 var(--crit); color: var(--crit); }
code { font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  background: var(--panel); padding: 1px 5px; border-radius: 3px; color: var(--ink-2); }

.pill { display: inline-block; font-size: 10.5px; font-weight: 700; letter-spacing: 0.6px;
  text-transform: uppercase; padding: 3px 8px; border-radius: 3px;
  border: 1px solid var(--rule); color: var(--ink-2); white-space: nowrap; }
.pill.ok { border-color: var(--low); color: var(--low); }
.pill.warn-pill { border-color: var(--mod); color: var(--mod); }
.pill.bad { border-color: var(--crit); color: var(--crit); }

footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid var(--rule);
  font-size: 12px; color: var(--ink-3); line-height: 1.6; }
@media print { .tablewrap { overflow: visible; } table { min-width: 0; } }
</style>
</head>
<body>
<header class="masthead">
<div class="wrap">
<div class="eyebrow">Estate readiness</div>
<h1>$(ConvertTo-SafeHtml $Heading)</h1>
<div class="sub">Microsoft-provided SMS and voice retirement &middot; $($Rollup.TenantsTotal) tenant$(if ($Rollup.TenantsTotal -ne 1) { 's' }) &middot; $($GeneratedAt.ToString('d MMMM yyyy'))</div>
</div>
</header>

<main class="wrap">

<div class="clock">
<div><div class="d">$autoEnableCount</div><div class="t"><strong>1 September 2026</strong> &mdash; $autoEnableText</div></div>
<div><div class="d">$retirementCount</div><div class="t"><strong>1 February 2027</strong> &mdash; Microsoft-provided SMS and voice delivery is retired. No opt-out.</div></div>
</div>

<div class="$headlineClass">
<div class="hn">$blocked</div>
<div class="ht">$headlineText</div>
</div>

<h2>Estate at a glance</h2>
<div class="grid">
<div class="card ok"><div class="n">$($Rollup.TenantsAssessed)</div><div class="l">Tenants assessed</div></div>
<div class="card crit"><div class="n">$($Rollup.TenantsFailed)</div><div class="l">Tenants failed</div></div>
<div class="card warnc"><div class="n">$($Rollup.TenantsLowerBound)</div><div class="l">Lower-bound results</div></div>
<div class="card crit"><div class="n">$($Rollup.AdminsBlocked)</div><div class="l">Admins stranded</div></div>
<div class="card high"><div class="n">$($Rollup.Critical)</div><div class="l">Critical findings</div></div>
<div class="card high"><div class="n">$($Rollup.High)</div><div class="l">High findings</div></div>
<div class="card"><div class="n">$($Rollup.MigrationCandidates)</div><div class="l">Migration candidates</div></div>
<div class="card"><div class="n">$($Rollup.UsersAssessed)</div><div class="l">Users assessed</div></div>
</div>

$warningHtml

<h2>Customers, worst first</h2>
<div class="tablewrap">
<table>
<thead>
<tr>
<th>Customer</th><th>Result</th><th class="num">Stranded</th><th class="num">Critical</th>
<th class="num">High</th><th class="num">Candidates</th><th class="num">Users</th><th>Migration state</th>
</tr>
</thead>
<tbody>
$rowsHtml
</tbody>
</table>
</div>

<footer>
Generated $($GeneratedAt.ToString('d MMMM yyyy HH:mm')) from <code>$(ConvertTo-SafeHtml $SourceName)</code>.
Ranked failures first, then tenants whose result is a lower bound and shows nothing, then by the number of users stranded at the retirement.
&ldquo;Stranded&rdquo; counts users holding a phone number as their only method that satisfies MFA &mdash; a narrower population than the risk bands, and the one to drive to zero.
Read-only assessment: no tenant setting was changed by the sweep that produced this data.
<br><br>
<strong>This file names every customer in the estate alongside how many of their privileged accounts are about to lose MFA.</strong> Treat it like a penetration test report.
</footer>

</main>
</body>
</html>
"@
}

# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

if ($PSCmdlet.ParameterSetName -eq 'ReportRoot') {
    $newest = Get-ChildItem -LiteralPath $ReportRoot -Filter 'SweepSummary_*.csv' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $newest) {
        throw "No SweepSummary_*.csv found under $ReportRoot. Run Invoke-EntraSmsVoiceSweep.ps1 first, or pass -SummaryPath."
    }
    $SummaryPath = $newest.FullName
}

$summaryRows = @(Import-Csv -LiteralPath $SummaryPath)
if ($summaryRows.Count -eq 0) { throw "$SummaryPath contains no rows." }

# Customer is the one column every build of the sweep has written, and without it the
# report cannot name anything. Checked rather than assumed, because this reads files that
# may not be sweep summaries at all.
if (-not $summaryRows[0].PSObject.Properties['Customer']) {
    throw "$SummaryPath does not look like a sweep summary: no Customer column."
}

# One clock for the whole report: the rollup decides which rows are stale against it, and
# the page prints it as the generation time. Two Get-Date calls would be a race nobody
# would ever notice and nobody could ever reproduce.
$generatedAt = Get-Date
$rollup = Get-EstateRollup -Rows $summaryRows -GeneratedAt $generatedAt

if (-not $OutputPath) {
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $OutputPath = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $SummaryPath).Path) "EstateReadiness_$stamp.html"
}


$heading = if ($Title) { $Title } else { 'Managed estate' }
$html = New-EstateReportHtml -Rollup $rollup -Heading $heading -GeneratedAt $generatedAt `
    -SourceName (Split-Path -Leaf $SummaryPath)

# Written through Write-ProtectedFile, which creates any missing folder private and
# restricts the file before a byte of the roll-up lands in it. Writing first and locking
# after left the customer ranking readable by other local users in between.
Write-ProtectedFile -TargetPath $OutputPath -SkipAclHardening:$SkipAclHardening -Writer {
    param($Destination)
    $html | Out-File -LiteralPath $Destination -Encoding utf8
}

Write-Host "Estate report written to: $OutputPath" -ForegroundColor Green
Write-Host "$($rollup.TenantsAssessed) of $($rollup.TenantsTotal) tenant(s) assessed. $($rollup.UsersBlocked) user(s) stranded at the retirement across $($rollup.TenantsWithBlocked) customer(s)." -ForegroundColor $(if ($rollup.UsersBlocked -gt 0) { 'Red' } else { 'Green' })

if ($rollup.TenantsFailed -gt 0) {
    Write-Host "$($rollup.TenantsFailed) tenant(s) did not report. Those are tenants with no data, not tenants with no findings." -ForegroundColor Red
}
if ($rollup.TenantsLowerBoundSilent -gt 0) {
    Write-Host "$($rollup.TenantsLowerBoundSilent) tenant(s) reported nothing on a policy this assessment cannot fully see. Check those by hand before calling them clean." -ForegroundColor Yellow
}

if ($PassThru) { $rollup }
