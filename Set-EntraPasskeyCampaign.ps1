#Requires -Version 7.4
<#
.SYNOPSIS
    Puts a campaign audience into a security group and points the Microsoft Entra passkey
    registration campaign at it. Previews by default; changes the tenant only with -Apply.

.DESCRIPTION
    The one script in this repository that writes to a tenant (docs/adr/0003-passkey-campaign-writes.md).
    Without -Apply it signs in with read-only scopes, so a preview cannot write even if a
    line below were wrong. It reads the current state, prints exactly what it would change,
    and saves that plan as JSON for a change record.

    With -Apply, and after a confirmation prompt per change (-Confirm:$false skips it),
    it does three things, in this order:

      1. Creates the security group, or reuses the one named by -GroupName / -GroupId.
      2. Adds the audience members the group does not already have. It never removes a
         member: a removal is a decision about a person, not a sync.
      3. Sets the registration campaign to Enabled, targeting passkeys (fido2), with the
         group added to the include targets and every break-glass account excluded.

    Step 3 is skipped, with the reason, when the passkey (FIDO2) policy would make the nudge
    a no-op: the method disabled, self-service setup off, the group excluded, or the group
    not covered by the policy's targets. Fix the policy (that choice includes synced versus
    device-bound passkey profiles, which this script reports but does not make) and run it
    again: every step is idempotent.

    The registration campaign is one tenant-wide setting that targets one method. Existing
    include targets are kept and moved to fido2 unless -ReplaceIncludeTargets is given, and
    the preview names every target that changes. Existing exclude targets are always kept.

    What this does NOT do, and why SMS can still be used afterwards: the campaign only
    nudges. A user who registers a passkey can still sign in with SMS until a Conditional
    Access policy requires a phishing-resistant authentication strength, and SMS and voice
    stay enabled until the methods policy turns them off. Both are separate changes,
    deliberately out of this script. See docs/Passkey-Campaign.md.

.PARAMETER AudiencePath
    The audience CSV from Get-EntraPasskeyCampaignAudience.ps1. Only the UserId column is used.

.PARAMETER TenantId
    Tenant GUID. Required and GUID-only for a script that writes: the signed-in session
    must be this tenant or nothing happens.

.PARAMETER GroupName
    Display name of the campaign group. Reused when exactly one group has this name;
    created when none does. Default: 'Passkey Registration Campaign'.

.PARAMETER GroupId
    Object ID of an existing group to use instead of a name.

.PARAMETER BreakGlassUpn
    Emergency-access accounts, excluded from the campaign by user target and refused as
    group members. Required unless -NoBreakGlassAccount.

.PARAMETER NoBreakGlassAccount
    States that the tenant has no emergency-access account. That is itself a gap worth a
    ticket; this switch exists so the statement is explicit rather than an omission.

.PARAMETER SnoozeDays
    Days between nudges after "Skip for now", 0 to 14. Default 1.

.PARAMETER LimitSnoozes
    Allow three snoozes, after which registration is required. Off by default, which
    matches Microsoft managed passkey campaigns (unlimited snoozes).

.PARAMETER ReplaceIncludeTargets
    Make the campaign group the only include target. By default existing targets are kept.

.PARAMETER Apply
    Make the changes. Without it nothing is written to the tenant.

.EXAMPLE
    # Preview: read-only sign-in, prints and saves the plan.
    ./Set-EntraPasskeyCampaign.ps1 -TenantId 00000000-0000-0000-0000-000000000000 `
        -AudiencePath ./reports/contoso-example.com/contoso-example.com_2026-12-10_CampaignAudience.csv `
        -BreakGlassUpn bg01@contoso-example.com

.EXAMPLE
    # Apply the same plan, confirming each change.
    ./Set-EntraPasskeyCampaign.ps1 -TenantId 00000000-0000-0000-0000-000000000000 `
        -AudiencePath ./reports/contoso-example.com/contoso-example.com_2026-12-10_CampaignAudience.csv `
        -BreakGlassUpn bg01@contoso-example.com -Apply

.NOTES
    Preview scopes: Policy.Read.All, User.Read.All, GroupMember.Read.All.
    -Apply adds: Group.ReadWrite.All, Policy.ReadWrite.AuthenticationMethod.
    Roles for -Apply: Groups Administrator (or User Administrator) and Authentication
    Policy Administrator. Delegated sign-in only.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'ByName')]
param(
    [Parameter(Mandatory)]
    [string]$AudiencePath,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string]$TenantId,

    [Parameter(ParameterSetName = 'ByName')]
    [ValidateLength(1, 256)]
    [string]$GroupName = 'Passkey Registration Campaign',

    [Parameter(Mandatory, ParameterSetName = 'ById')]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string]$GroupId,

    [Parameter()]
    [string[]]$BreakGlassUpn = @(),

    [Parameter()]
    [switch]$NoBreakGlassAccount,

    [Parameter()]
    [ValidateRange(0, 14)]
    [int]$SnoozeDays = 1,

    [Parameter()]
    [switch]$LimitSnoozes,

    [Parameter()]
    [switch]$ReplaceIncludeTargets,

    [Parameter()]
    [switch]$Apply,

    [Parameter()]
    [string]$CustomerName,

    # Folder for the plan and change-record JSON. Defaults to the audience file's folder.
    [Parameter()]
    [string]$OutputDirectory,

    [Parameter()]
    [switch]$SkipAclHardening
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:GraphBase = 'https://graph.microsoft.com/v1.0'
$script:GuidPattern = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'

# Graph's ceiling for members@odata.bind in one PATCH.
$script:MemberBatchSize = 20

function Get-CampaignMemberPlan {
    <#
    .SYNOPSIS
        Which audience users to add, which are already members, and which members are
        not in the audience. Refuses a break-glass account in the audience.
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$AudienceIds,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$CurrentMemberIds,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$BreakGlassIds
    )

    $current = [System.Collections.Generic.HashSet[string]]::new([string[]]@($CurrentMemberIds), [System.StringComparer]::OrdinalIgnoreCase)
    $audience = [System.Collections.Generic.HashSet[string]]::new([string[]]@($AudienceIds), [System.StringComparer]::OrdinalIgnoreCase)

    $breakGlassInAudience = @($BreakGlassIds | Where-Object { $audience.Contains($_) })
    if ($breakGlassInAudience.Count -gt 0) {
        throw "The audience contains break-glass account(s) $($breakGlassInAudience -join ', '). Regenerate it with -BreakGlassUpn; nothing was changed."
    }
    $breakGlassInGroup = @($BreakGlassIds | Where-Object { $current.Contains($_) })

    [PSCustomObject]@{
        ToAdd             = @($audience | Where-Object { -not $current.Contains($_) } | Sort-Object)
        AlreadyMembers    = @($audience | Where-Object { $current.Contains($_) } | Sort-Object)
        # Reported, never removed. Somebody added them, and taking them out is a decision.
        NotInAudience     = @($current | Where-Object { -not $audience.Contains($_) } | Sort-Object)
        # Already in an existing group: the campaign excludes them by user target anyway, but
        # it is the kind of thing a technician should hear about.
        BreakGlassInGroup = $breakGlassInGroup
    }
}

function Split-IntoBatch {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Item,
        [ValidateRange(1, 1000)][int]$Size = 20
    )
    for ($i = 0; $i -lt $Item.Count; $i += $Size) {
        # The leading comma keeps each batch an array on the pipeline instead of unrolling it.
        , @($Item[$i..([math]::Min($i + $Size, $Item.Count) - 1)])
    }
}

function ConvertTo-GroupMailNickname {
    # mailNickname is required even for a security group. ASCII letters and digits only,
    # within Graph's 64-character limit, and never empty.
    param([Parameter(Mandatory)][string]$Name)
    $nickname = ($Name -replace '[^A-Za-z0-9]', '')
    if ($nickname.Length -gt 64) { $nickname = $nickname.Substring(0, 64) }
    if (-not $nickname) { $nickname = 'passkeycampaign' }
    return $nickname
}

function Test-CampaignGroupUsable {
    # An existing group is reused only if adding members to it is ordinary: a cloud security
    # group with assigned membership. Anything else is refused rather than worked around.
    param([Parameter(Mandatory)][object]$Group)

    $problems = [System.Collections.Generic.List[string]]::new()
    if ((Get-PropertyValue $Group 'securityEnabled') -ne $true) { $problems.Add('it is not a security group') }
    if ((Get-PropertyValue $Group 'mailEnabled') -eq $true) { $problems.Add('it is mail-enabled') }
    if ([string](Get-PropertyValue $Group 'membershipRule')) { $problems.Add('it has dynamic membership') }
    if ((Get-PropertyValue $Group 'onPremisesSyncEnabled') -eq $true) { $problems.Add('it is synced from on-premises AD, so membership is managed there') }
    if ((Get-PropertyValue $Group 'isAssignableToRole') -eq $true) { $problems.Add('it is role-assignable, so its membership grants a directory role') }
    return @($problems)
}

function Get-PasskeyPolicyReadiness {
    <#
    .SYNOPSIS
        Whether the passkey (FIDO2) policy lets the campaign group register a passkey at all.
    .DESCRIPTION
        The campaign prerequisite, from Microsoft Learn (how-to-mfa-registration-campaign):
        passkey (FIDO2) enabled, "Allow self-service setup" on, and the targeted users in
        scope for the method. A blocker here means the nudge would never appear.

        Profiles are reported, not judged. Synced versus device-bound is the operator's
        decision, and the nudge follows whatever profiles a user is scoped into.
    #>
    param(
        [AllowNull()][object]$Fido2,
        [AllowEmptyString()][string]$GroupId
    )

    $blockers = [System.Collections.Generic.List[string]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $profiles = [System.Collections.Generic.List[object]]::new()

    if ($null -eq $Fido2) {
        $blockers.Add('The passkey (FIDO2) policy could not be read, so whether users can register a passkey is unknown.')
        return [PSCustomObject]@{ Blockers = @($blockers); Warnings = @($warnings); Profiles = @(); Coverage = 'Unknown' }
    }

    if ([string](Get-PropertyValue $Fido2 'state') -ne 'enabled') { $blockers.Add('Passkey (FIDO2) is not enabled in the authentication methods policy.') }
    if ((Get-PropertyValue $Fido2 'isSelfServiceRegistrationAllowed') -ne $true) { $blockers.Add('Passkey (FIDO2) "Allow self-service setup" is off, so users cannot register one when nudged.') }

    $includeTargets = @(Get-PropertyValue $Fido2 'includeTargets' | Where-Object { $null -ne $_ })
    $excludeTargets = @(Get-PropertyValue $Fido2 'excludeTargets' | Where-Object { $null -ne $_ })

    $matching = @($includeTargets | Where-Object {
            $id = [string](Get-PropertyValue $_ 'id')
            $id -eq 'all_users' -or ($GroupId -and $id -eq $GroupId)
        })
    $coverage = if (@($matching | Where-Object { [string](Get-PropertyValue $_ 'id') -eq 'all_users' }).Count) { 'AllUsers' }
    elseif ($matching.Count) { 'Group' }
    else { 'NotTargeted' }

    if ($coverage -eq 'NotTargeted') {
        $blockers.Add('The passkey (FIDO2) policy targets neither All users nor the campaign group. Add the group to the policy, choosing its passkey profile, then run this again. (Members could be covered through another targeted group; this script does not expand group nesting, so it does not assume so.)')
    }
    if ($GroupId -and @($excludeTargets | Where-Object { [string](Get-PropertyValue $_ 'id') -eq $GroupId }).Count) {
        $blockers.Add('The campaign group is excluded from the passkey (FIDO2) policy.')
    }
    if ($excludeTargets.Count -gt 0) {
        $warnings.Add("The passkey (FIDO2) policy excludes $($excludeTargets.Count) group(s). Members of those groups will not be nudged even though they are in the campaign group.")
    }

    # Passkey profiles (GA in v1.0). The profiles that apply are the ones the matching
    # include targets allow; with no profiles returned, the tenant is on the legacy single
    # FIDO2 configuration and that is reported instead.
    $allProfiles = @(Get-PropertyValue $Fido2 'passkeyProfiles' | Where-Object { $null -ne $_ })
    $applicableIds = @($matching | ForEach-Object { @(Get-PropertyValue $_ 'allowedPasskeyProfiles') } | Where-Object { $_ } | ForEach-Object { [string]$_ })
    foreach ($passkeyProfile in $allProfiles) {
        $restrictions = Get-PropertyValue $passkeyProfile 'keyRestrictions'
        $profiles.Add([PSCustomObject][ordered]@{
                Name                   = [string](Get-PropertyValue $passkeyProfile 'name')
                Id                     = [string](Get-PropertyValue $passkeyProfile 'id')
                AppliesToCampaignGroup = ([string](Get-PropertyValue $passkeyProfile 'id') -in $applicableIds)
                PasskeyTypes           = [string](Get-PropertyValue $passkeyProfile 'passkeyTypes')
                AttestationEnforcement = [string](Get-PropertyValue $passkeyProfile 'attestationEnforcement')
                KeyRestrictions        = $(if ((Get-PropertyValue $restrictions 'isEnforced') -eq $true) {
                        "$([string](Get-PropertyValue $restrictions 'enforcementType')) $(@(Get-PropertyValue $restrictions 'aaGuids').Count) AAGUID(s)"
                    } else { 'none' })
            })
    }
    if ($allProfiles.Count -eq 0) {
        $restrictions = Get-PropertyValue $Fido2 'keyRestrictions'
        $profiles.Add([PSCustomObject][ordered]@{
                Name                   = '(legacy FIDO2 settings, no passkey profiles returned)'
                Id                     = ''
                AppliesToCampaignGroup = ($coverage -ne 'NotTargeted')
                PasskeyTypes           = '(not returned)'
                AttestationEnforcement = [string](Get-PropertyValue $Fido2 'isAttestationEnforced')
                KeyRestrictions        = $(if ((Get-PropertyValue $restrictions 'isEnforced') -eq $true) {
                        "$([string](Get-PropertyValue $restrictions 'enforcementType')) $(@(Get-PropertyValue $restrictions 'aaGuids').Count) AAGUID(s)"
                    } else { 'none' })
            })
    }
    elseif ($coverage -ne 'NotTargeted' -and -not @($profiles | Where-Object AppliesToCampaignGroup).Count) {
        $warnings.Add('No passkey profile could be matched to the target covering the campaign group. Check the profile assignment in the portal before applying.')
    }

    [PSCustomObject]@{ Blockers = @($blockers); Warnings = @($warnings); Profiles = @($profiles); Coverage = $coverage }
}

function New-CampaignRegistrationEnforcement {
    <#
    .SYNOPSIS
        Builds the registrationEnforcement body for PATCH /policies/authenticationMethodsPolicy.
    .DESCRIPTION
        The body is the whole campaign object, not a diff, so the include and exclude lists
        sent are the lists the tenant ends up with. Existing excludes are always carried
        over; existing includes are carried over (and moved to fido2, since the campaign
        targets one method tenant-wide) unless -ReplaceIncludeTargets.

        Property names and values from Microsoft Learn, "Run a registration campaign":
        targetedAuthenticationMethod 'fido2' nudges to register a passkey;
        enforceRegistrationAfterAllowedSnoozes is documented for the v1.0 PATCH there,
        although the v1.0 resource page does not list it.
    #>
    param(
        [AllowNull()][object]$CurrentCampaign,
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$BreakGlassIds,
        [ValidateRange(0, 14)][int]$SnoozeDays = 1,
        [switch]$LimitSnoozes,
        [switch]$ReplaceIncludeTargets
    )

    $notes = [System.Collections.Generic.List[string]]::new()
    $blockers = [System.Collections.Generic.List[string]]::new()
    $include = [System.Collections.Generic.List[object]]::new()
    $exclude = [System.Collections.Generic.List[object]]::new()

    $existingInclude = @(Get-PropertyValue $CurrentCampaign 'includeTargets' | Where-Object { $null -ne $_ })
    $existingExclude = @(Get-PropertyValue $CurrentCampaign 'excludeTargets' | Where-Object { $null -ne $_ })

    if (-not $ReplaceIncludeTargets) {
        foreach ($target in $existingInclude) {
            $id = [string](Get-PropertyValue $target 'id')
            if (-not $id -or $id -eq $GroupId) { continue }
            $method = [string](Get-PropertyValue $target 'targetedAuthenticationMethod')
            if ($method -ne 'fido2') {
                $notes.Add("Existing include target $id moves from '$method' to 'fido2': the campaign targets one method for the whole tenant.")
            }
            if ($id -eq 'all_users') {
                $notes.Add('The campaign already includes All users, so the campaign group adds nobody new to it; it still records who this campaign is for.')
            }
            $include.Add([ordered]@{ id = $id; targetType = [string](Get-PropertyValue $target 'targetType'); targetedAuthenticationMethod = 'fido2' })
        }
    }
    elseif ($existingInclude.Count -gt 0) {
        foreach ($target in $existingInclude) {
            $id = [string](Get-PropertyValue $target 'id')
            if ($id -and $id -ne $GroupId) { $notes.Add("Existing include target $id is removed (-ReplaceIncludeTargets).") }
        }
    }
    $include.Add([ordered]@{ id = $GroupId; targetType = 'group'; targetedAuthenticationMethod = 'fido2' })

    $excludedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($target in $existingExclude) {
        $id = [string](Get-PropertyValue $target 'id')
        if (-not $id -or -not $excludedIds.Add($id)) { continue }
        $exclude.Add([ordered]@{ id = $id; targetType = [string](Get-PropertyValue $target 'targetType') })
        # Exclusions override inclusions in the campaign, so an excluded campaign group would
        # be included and nudged nobody. Existing excludes are never dropped silently (someone
        # put it there), so this is a blocker for a person to resolve, not a fix to apply.
        if ($id -eq $GroupId) {
            $blockers.Add("The campaign group $GroupId is in the registration campaign's exclude targets, and exclusions override inclusions, so none of its members would be nudged. Remove that exclusion in Entra ID > Authentication methods > Registration campaign if it is no longer wanted, then rerun.")
        }
    }
    foreach ($id in $BreakGlassIds) {
        if ($excludedIds.Add($id)) { $exclude.Add([ordered]@{ id = $id; targetType = 'user' }) }
    }

    $state = [string](Get-PropertyValue $CurrentCampaign 'state')
    if ($state -and $state -ne 'enabled') {
        $notes.Add("Campaign state changes from '$state' to 'enabled'. Enabled is the state where the method, snooze and targets are this script's choice rather than Microsoft's.")
    }

    [PSCustomObject]@{
        Body  = [ordered]@{
            registrationEnforcement = [ordered]@{
                authenticationMethodsRegistrationCampaign = [ordered]@{
                    snoozeDurationInDays                   = $SnoozeDays
                    enforceRegistrationAfterAllowedSnoozes = [bool]$LimitSnoozes
                    state                                  = 'enabled'
                    excludeTargets                         = @($exclude)
                    includeTargets                         = @($include)
                }
            }
        }
        Notes    = @($notes)
        Blockers = @($blockers)
    }
}

function Get-GroupMemberIdSet {
    # Direct members' IDs, lower-cased to match the audience. Read before planning and again
    # to settle an ambiguous add, so the record says what the group holds, not what was sent.
    param([Parameter(Mandatory)][string]$GroupId)
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($member in @(Get-GraphCollection -Uri "$script:GraphBase/groups/$([uri]::EscapeDataString($GroupId))/members?`$select=id&`$top=999")) {
        $id = [string](Get-PropertyValue $member 'id')
        if ($id) { $null = $set.Add($id.ToLowerInvariant()) }
    }
    return , $set
}

function Test-CampaignApplied {
    # Re-read after the PATCH: the change is reported as done only when the tenant says so.
    param(
        [AllowNull()][object]$Campaign,
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$BreakGlassIds
    )
    if ([string](Get-PropertyValue $Campaign 'state') -ne 'enabled') { return $false }
    $hasGroup = @(Get-PropertyValue $Campaign 'includeTargets' | Where-Object {
            $_ -and [string](Get-PropertyValue $_ 'id') -eq $GroupId -and [string](Get-PropertyValue $_ 'targetedAuthenticationMethod') -eq 'fido2'
        }).Count -gt 0
    $excludedIds = @(Get-PropertyValue $Campaign 'excludeTargets' | Where-Object { $_ } | ForEach-Object { [string](Get-PropertyValue $_ 'id') })
    # An included group that is also excluded is nudged nobody: exclusions win.
    if ($GroupId -in $excludedIds) { return $false }
    $breakGlassExcluded = @($BreakGlassIds | Where-Object { $_ -notin $excludedIds }).Count -eq 0
    return ($hasGroup -and $breakGlassExcluded)
}

function Connect-CampaignGraph {
    # Preview signs in with read scopes only. -Apply adds the two write scopes, and only then.
    # A session for another tenant, or without the scopes, is never reused.
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [switch]$Write
    )

    $requiredScopes = @('Policy.Read.All', 'User.Read.All', 'GroupMember.Read.All')
    if ($Write) { $requiredScopes += @('Group.ReadWrite.All', 'Policy.ReadWrite.AuthenticationMethod') }

    $context = Get-MgContext -ErrorAction SilentlyContinue
    $currentScopes = if ($context) { @(Get-PropertyValue $context 'Scopes') } else { @() }
    $hasScopes = $context -and (@($requiredScopes | Where-Object { $_ -notin $currentScopes }).Count -eq 0)
    $correctTenant = $context -and ($context.TenantId -eq $TenantId)
    if (-not ($hasScopes -and $correctTenant)) {
        Connect-MgGraph -TenantId $TenantId -Scopes $requiredScopes -NoWelcome | Out-Null
    }

    $final = Get-MgContext
    if (-not $final -or $final.TenantId -ne $TenantId) {
        throw "Connected tenant $(if ($final) { $final.TenantId } else { '(none)' }) is not $TenantId. Nothing was read or changed."
    }
    Write-Host "Connected tenant: $($final.TenantId) as $(ConvertTo-ConsoleSafeText ([string](Get-PropertyValue $final 'Account')))" -ForegroundColor Cyan
    return $final
}

function Get-GraphErrorStatus {
    param([Parameter(Mandatory)][object]$ErrorRecord)
    $responseProperty = $ErrorRecord.Exception.PSObject.Properties['Response']
    if ($responseProperty -and $responseProperty.Value) { return [int]$responseProperty.Value.StatusCode }
    return $null
}

function Invoke-GraphPost {
    # A write. Called only from the Execution section, inside an -Apply and ShouldProcess
    # guard (tests/PasskeyCampaign.Tests.ps1 holds every call to that). Retries only a 429,
    # which Graph documents as not processed: anything else may have half-happened, and a
    # retried create makes a second group.
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][object]$Body,
        [ValidateRange(1, 10)][int]$MaxAttempts = 5
    )
    $json = $Body | ConvertTo-Json -Depth 10 -Compress
    $attempt = 0
    while ($true) {
        $attempt++
        try {
            return Invoke-MgGraphRequest -Method POST -Uri $Uri -Body $json -ContentType 'application/json' -OutputType PSObject -ErrorAction Stop
        }
        catch {
            if ($attempt -ge $MaxAttempts -or (Get-GraphErrorStatus $_) -ne 429) { throw }
            Start-Sleep -Seconds ([math]::Min(60, [math]::Pow(2, $attempt)))
        }
    }
}

function Invoke-GraphPatch {
    # A write, guarded like Invoke-GraphPost. Transient server errors are retried. The policy
    # body is a full replacement, so a repeat is harmless; a member add is not idempotent
    # (Graph answers 400 for an existing member), so the caller re-reads membership after a
    # failure rather than trusting the error. -RetryNotFound covers Graph's documented replication
    # delay right after a group is created ("The source resource object ... don't exist").
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][object]$Body,
        [ValidateRange(1, 10)][int]$MaxAttempts = 5,
        [switch]$RetryNotFound
    )
    $json = $Body | ConvertTo-Json -Depth 10 -Compress
    $attempt = 0
    while ($true) {
        $attempt++
        try {
            return Invoke-MgGraphRequest -Method PATCH -Uri $Uri -Body $json -ContentType 'application/json' -OutputType PSObject -ErrorAction Stop
        }
        catch {
            $status = Get-GraphErrorStatus $_
            $replication = $RetryNotFound -and $status -in @(400, 404) -and "$($_.Exception.Message) $($_.ErrorDetails)" -match 'does not exist|don''t exist|not exist'
            if ($attempt -ge $MaxAttempts -or -not ($status -in @(429, 503, 504) -or $replication)) { throw }
            Start-Sleep -Seconds ([math]::Min(60, [math]::Pow(2, $attempt)))
        }
    }
}

# ---------------------------------------------------------------------------
# Shared helpers, copied verbatim from Get-EntraSmsVoiceMigrationImpact.ps1.
# tests/OutputHardening.Tests.ps1 and tests/PasskeyCampaign.Tests.ps1 keep them identical.
# ---------------------------------------------------------------------------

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

function Get-PropertyValue {
    # StrictMode Latest throws on missing properties. Graph omits properties rather than
    # returning nulls, so every read of a Graph payload goes through this accessor.
    param($Object, [Parameter(Mandatory)][string]$Name)

    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Get-SafeFileLabel {
    # Anything operator-supplied or tenant-derived is untrusted before it reaches a path:
    # strip path characters and traversal, collapse whitespace, refuse to return a
    # component that could climb out of the folder it names.
    param([string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $safe = ($Value -replace '[\\/:*?"<>|]', '_') -replace '\s+', '-'
    return [System.IO.Path]::GetFileName($safe.Trim().Trim('.'))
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

# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    throw 'Microsoft.Graph.Authentication is required. Install it with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

if ($BreakGlassUpn.Count -eq 0 -and -not $NoBreakGlassAccount) {
    throw 'Name the emergency-access accounts with -BreakGlassUpn so the campaign excludes them, or pass -NoBreakGlassAccount to state that the tenant has none.'
}

# The audience is read and checked before anything is contacted.
if (-not (Test-Path -LiteralPath $AudiencePath -PathType Leaf)) { throw "Audience file not found: $AudiencePath" }
$audienceFile = Get-Item -LiteralPath $AudiencePath
$audienceRows = @(Import-Csv -LiteralPath $AudiencePath)
if ($audienceRows.Count -eq 0) { throw "The audience file $AudiencePath has no rows. Nothing to do." }
if ($audienceRows[0].PSObject.Properties.Name -notcontains 'UserId') { throw "The audience file has no UserId column. Use the file Get-EntraPasskeyCampaignAudience.ps1 writes." }
$badIds = @($audienceRows | Where-Object { [string]$_.UserId -notmatch $script:GuidPattern })
if ($badIds.Count -gt 0) { throw "$($badIds.Count) audience row(s) have a UserId that is not an object ID. Nothing was changed." }
$audienceIds = @($audienceRows | ForEach-Object { ([string]$_.UserId).ToLowerInvariant() } | Sort-Object -Unique)
$audienceAgeDays = [int]((Get-Date) - $audienceFile.LastWriteTime).TotalDays
if ($audienceAgeDays -gt 7) {
    Write-Warning "The audience file is $audienceAgeDays days old. People have joined and left since; consider regenerating it first."
}

$context = Connect-CampaignGraph -TenantId $TenantId -Write:$Apply

if (-not $OutputDirectory) { $OutputDirectory = Split-Path -Parent $audienceFile.FullName }
$stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHHmmssZ', [System.Globalization.CultureInfo]::InvariantCulture)
$label = Get-SafeFileLabel $CustomerName
if (-not $label) { $label = Get-SafeFileLabel ([string]$context.TenantId) }
# Suffixes kept as literals: tests/RepoHygiene.Tests.ps1 reads them to prove .gitignore covers them.
$planPath = Join-Path $OutputDirectory ("$($label)_$($stamp)" + '_CampaignPlan.json')
$changePath = Join-Path $OutputDirectory ("$($label)_$($stamp)" + '_CampaignChange.json')

# --- Break-glass accounts --------------------------------------------------
$breakGlassIds = [System.Collections.Generic.List[string]]::new()
foreach ($upn in $BreakGlassUpn) {
    try {
        $account = Invoke-GraphGet -Uri "$script:GraphBase/users/$([uri]::EscapeDataString($upn))?`$select=id,userPrincipalName"
    }
    catch {
        throw "Break-glass account '$upn' could not be read ($($_.Exception.Message)). Nothing was changed."
    }
    $breakGlassIds.Add(([string](Get-PropertyValue $account 'id')).ToLowerInvariant())
}

# --- Group ----------------------------------------------------------------
$group = $null
$groupSelect = 'id,displayName,securityEnabled,mailEnabled,membershipRule,onPremisesSyncEnabled,isAssignableToRole'
if ($PSCmdlet.ParameterSetName -eq 'ById') {
    $group = Invoke-GraphGet -Uri "$script:GraphBase/groups/$([uri]::EscapeDataString($GroupId))?`$select=$groupSelect"
}
else {
    # OData string literal: a single quote is doubled, then the whole filter is escaped.
    $filter = [uri]::EscapeDataString("displayName eq '$($GroupName -replace "'", "''")'")
    $found = @(Get-GraphCollection -Uri "$script:GraphBase/groups?`$filter=$filter&`$select=$groupSelect")
    if ($found.Count -gt 1) { throw "$($found.Count) groups are named '$GroupName'. Pass -GroupId to say which. Nothing was changed." }
    if ($found.Count -eq 1) { $group = $found[0] }
}

$currentMemberIds = @()
if ($group) {
    $problems = @(Test-CampaignGroupUsable -Group $group)
    if ($problems.Count -gt 0) { throw "Group '$(ConvertTo-ConsoleSafeText ([string](Get-PropertyValue $group 'displayName')))' cannot be used: $($problems -join '; '). Nothing was changed." }
    $currentMemberSet = Get-GroupMemberIdSet -GroupId ([string]$group.id)
    $currentMemberIds = @($currentMemberSet)
}
$memberPlan = Get-CampaignMemberPlan -AudienceIds $audienceIds -CurrentMemberIds $currentMemberIds -BreakGlassIds @($breakGlassIds)

# --- Passkey policy and campaign -------------------------------------------
$fido2 = $null
try {
    $fido2 = Invoke-GraphGet -Uri "$script:GraphBase/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/fido2?`$expand=passkeyProfiles"
}
catch {
    # A tenant not yet on passkey profiles may refuse the expand; the plain read still
    # answers the prerequisites.
    try { $fido2 = Invoke-GraphGet -Uri "$script:GraphBase/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/fido2" }
    catch { Write-Warning "The passkey (FIDO2) policy could not be read: $($_.Exception.Message)" }
}
$readiness = Get-PasskeyPolicyReadiness -Fido2 $fido2 -GroupId $(if ($group) { [string]$group.id } else { '' })

$policy = Invoke-GraphGet -Uri "$script:GraphBase/policies/authenticationMethodsPolicy"
$currentCampaign = Get-PropertyValue (Get-PropertyValue $policy 'registrationEnforcement') 'authenticationMethodsRegistrationCampaign'
$plannedGroupId = if ($group) { [string]$group.id } else { '<new group id>' }
$campaignPlan = New-CampaignRegistrationEnforcement -CurrentCampaign $currentCampaign -GroupId $plannedGroupId `
    -BreakGlassIds @($breakGlassIds) -SnoozeDays $SnoozeDays -LimitSnoozes:$LimitSnoozes -ReplaceIncludeTargets:$ReplaceIncludeTargets

# --- The plan ---------------------------------------------------------------
$groupLabel = if ($group) { "reuse '$(ConvertTo-ConsoleSafeText ([string](Get-PropertyValue $group 'displayName')))' ($($group.id))" } else { "create security group '$(ConvertTo-ConsoleSafeText $GroupName)'" }
Write-Host ''
Write-Host "PLAN $(if ($Apply) { '(will apply, with confirmation)' } else { '(preview only; nothing is changed)' })" -ForegroundColor Cyan
Write-Host "  1. Group:   $groupLabel"
Write-Host "  2. Members: add $($memberPlan.ToAdd.Count); $($memberPlan.AlreadyMembers.Count) already in; $($memberPlan.NotInAudience.Count) current member(s) not in the audience are left as they are"
Write-Host "  3. Campaign: state enabled, method passkey (fido2), snooze $SnoozeDays day(s), $(if ($LimitSnoozes) { 'registration required after 3 snoozes' } else { 'unlimited snoozes' })"
Write-Host "     include: $(@($campaignPlan.Body.registrationEnforcement.authenticationMethodsRegistrationCampaign.includeTargets | ForEach-Object { $_.id }) -join ', ')"
Write-Host "     exclude: $(@($campaignPlan.Body.registrationEnforcement.authenticationMethodsRegistrationCampaign.excludeTargets | ForEach-Object { "$($_.id) ($($_.targetType))" }) -join ', ')"
Write-Host "     current: state '$([string](Get-PropertyValue $currentCampaign 'state'))', $(@(Get-PropertyValue $currentCampaign 'includeTargets' | Where-Object { $_ }).Count) include / $(@(Get-PropertyValue $currentCampaign 'excludeTargets' | Where-Object { $_ }).Count) exclude target(s)"
foreach ($note in $campaignPlan.Notes) { Write-Host "     note: $note" -ForegroundColor Yellow }
if ($memberPlan.BreakGlassInGroup.Count -gt 0) {
    Write-Warning "Break-glass account(s) $($memberPlan.BreakGlassInGroup -join ', ') are already members of this group. The campaign excludes them by user target; remove them from the group by hand."
}

Write-Host ''
Write-Host "Passkey (FIDO2) policy: coverage of the group = $($readiness.Coverage)" -ForegroundColor Cyan
foreach ($passkeyProfile in $readiness.Profiles) {
    Write-Host ("  profile '{0}': types {1}; attestation {2}; key restrictions {3}{4}" -f (ConvertTo-ConsoleSafeText $passkeyProfile.Name),
        $passkeyProfile.PasskeyTypes, $passkeyProfile.AttestationEnforcement, $passkeyProfile.KeyRestrictions,
        $(if ($passkeyProfile.AppliesToCampaignGroup) { '  <- applies to the campaign group' } else { '' }))
}
foreach ($warning in $readiness.Warnings) { Write-Warning $warning }
$campaignBlockers = @(@($readiness.Blockers) + @($campaignPlan.Blockers) | Where-Object { $_ })
foreach ($blocker in $campaignBlockers) { Write-Host "  BLOCKER: $blocker" -ForegroundColor Red }
# A new group cannot be named in the FIDO2 policy before it exists; with an All users
# policy that does not matter, otherwise step 3 waits for the rerun.
$campaignBlocked = $campaignBlockers.Count -gt 0
if ($campaignBlocked) {
    Write-Host '  Step 3 will be skipped until the blockers are fixed. Steps 1 and 2 still run, and a rerun picks up where this stops.' -ForegroundColor Yellow
}
Write-Host ''
Write-Host 'Not changed by this script, and needed before SMS stops being a way in:' -ForegroundColor Cyan
Write-Host '  - a Conditional Access policy requiring a phishing-resistant authentication strength, piloted on a group first;'
Write-Host '  - turning off SMS and voice in the methods policy once the campaign group has registered.'

$plan = [ordered]@{
    TenantId               = $TenantId
    GeneratedUtc           = (Get-Date).ToUniversalTime().ToString('o')
    Mode                   = $(if ($Apply) { 'Apply' } else { 'Preview' })
    AudiencePath           = $audienceFile.FullName
    AudienceCount          = $audienceIds.Count
    Group                  = [ordered]@{ Action = $(if ($group) { 'Reuse' } else { 'Create' }); Id = $plannedGroupId; DisplayName = $(if ($group) { [string]$group.displayName } else { $GroupName }) }
    MembersToAdd           = $memberPlan.ToAdd
    MembersNotInAudience   = $memberPlan.NotInAudience
    BreakGlassIds          = @($breakGlassIds)
    PasskeyPolicy          = $readiness
    CampaignBefore         = $currentCampaign
    CampaignAfter          = $campaignPlan.Body.registrationEnforcement.authenticationMethodsRegistrationCampaign
    CampaignNotes          = $campaignPlan.Notes
    CampaignStepBlocked    = $campaignBlocked
}
$planJson = $plan | ConvertTo-Json -Depth 12
Write-ProtectedFile -TargetPath $planPath -SkipAclHardening:$SkipAclHardening -Writer {
    param([string]$Destination) Set-Content -LiteralPath $Destination -Value $planJson -Encoding utf8
}
Write-Host "Plan saved: $planPath"

if (-not $Apply) {
    Write-Host 'Preview only. Rerun with -Apply to make these changes.' -ForegroundColor Cyan
    return [PSCustomObject]@{ Mode = 'Preview'; PlanPath = $planPath; MembersToAdd = $memberPlan.ToAdd.Count; CampaignStepBlocked = $campaignBlocked; Blockers = $campaignBlockers }
}

# ---------------------------------------------------------------------------
# Apply. Every write below is inside a ShouldProcess guard; the change record is written
# whatever happens, so a run stopped part-way still says what it did.
# ---------------------------------------------------------------------------
$record = [ordered]@{
    TenantId        = $TenantId
    StartedUtc      = (Get-Date).ToUniversalTime().ToString('o')
    PlanPath        = $planPath
    GroupCreated    = $false
    GroupId         = $(if ($group) { [string]$group.id } else { $null })
    MembersAdded    = [System.Collections.Generic.List[string]]::new()
    MembersFailed   = [System.Collections.Generic.List[object]]::new()
    CampaignBefore  = $currentCampaign
    CampaignPatched = $false
    CampaignAfter   = $null
    CampaignVerified = $false
    Skipped         = [System.Collections.Generic.List[string]]::new()
    Error           = $null
}

try {
    $groupWasCreated = $false
    if (-not $group) {
        if ($PSCmdlet.ShouldProcess("tenant $TenantId", "Create security group '$GroupName'")) {
            $body = [ordered]@{
                displayName     = $GroupName
                description     = 'Passkey registration campaign audience. Members are nudged to register a passkey after MFA. Managed by Set-EntraPasskeyCampaign.ps1.'
                mailEnabled     = $false
                mailNickname    = (ConvertTo-GroupMailNickname -Name $GroupName)
                securityEnabled = $true
            }
            $group = Invoke-GraphPost -Uri "$script:GraphBase/groups" -Body $body
            $groupWasCreated = $true
            $record.GroupCreated = $true
            $record.GroupId = [string]$group.id
            Write-Host "Created group $($group.id)." -ForegroundColor Green
        }
        else {
            $record.Skipped.Add('Group creation declined; members and campaign skipped.')
            throw [System.OperationCanceledException]::new('Group creation was declined, so there is no group to add members to.')
        }
    }

    if ($memberPlan.ToAdd.Count -gt 0 -and
        $PSCmdlet.ShouldProcess("group $($group.id)", "Add $($memberPlan.ToAdd.Count) member(s)")) {
        foreach ($batch in Split-IntoBatch -Item $memberPlan.ToAdd -Size $script:MemberBatchSize) {
            $bind = @{ 'members@odata.bind' = @($batch | ForEach-Object { "$script:GraphBase/directoryObjects/$_" }) }
            try {
                $null = Invoke-GraphPatch -Uri "$script:GraphBase/groups/$([uri]::EscapeDataString([string]$group.id))" -Body $bind -RetryNotFound:$groupWasCreated
                foreach ($id in $batch) { $record.MembersAdded.Add($id) }
            }
            catch {
                # One bad ID fails the whole batch (Graph adds none of them), so the batch
                # is retried one member at a time to add everyone who can be added. A failure
                # can also be ambiguous: a timeout after Graph applied the add, then a retry
                # refused with 400 because the members now exist. So membership is re-read
                # first and again after the singles, and a user found in the group is
                # recorded as added, never as failed.
                $present = Get-GroupMemberIdSet -GroupId ([string]$group.id)
                $singleFailures = [System.Collections.Generic.List[object]]::new()
                foreach ($id in $batch) {
                    if ($present.Contains($id)) { $record.MembersAdded.Add($id); continue }
                    try {
                        $null = Invoke-GraphPatch -Uri "$script:GraphBase/groups/$([uri]::EscapeDataString([string]$group.id))" -Body @{ 'members@odata.bind' = @("$script:GraphBase/directoryObjects/$id") } -RetryNotFound:$groupWasCreated
                        $record.MembersAdded.Add($id)
                    }
                    catch { $singleFailures.Add([ordered]@{ UserId = $id; Error = $_.Exception.Message }) }
                }
                if ($singleFailures.Count -gt 0) {
                    $present = Get-GroupMemberIdSet -GroupId ([string]$group.id)
                    foreach ($failure in $singleFailures) {
                        if ($present.Contains($failure.UserId)) { $record.MembersAdded.Add($failure.UserId) }
                        else { $record.MembersFailed.Add($failure) }
                    }
                }
            }
        }
        Write-Host "Added $($record.MembersAdded.Count) member(s); $($record.MembersFailed.Count) failed." -ForegroundColor $(if ($record.MembersFailed.Count) { 'Yellow' } else { 'Green' })
    }

    if ($campaignBlocked) {
        $record.Skipped.Add('Campaign not changed: ' + ($campaignBlockers -join ' '))
        Write-Host 'Campaign not changed: the blockers above still apply.' -ForegroundColor Yellow
    }
    else {
        # Rebuilt with the real group ID now that it exists.
        $final = New-CampaignRegistrationEnforcement -CurrentCampaign $currentCampaign -GroupId ([string]$group.id) `
            -BreakGlassIds @($breakGlassIds) -SnoozeDays $SnoozeDays -LimitSnoozes:$LimitSnoozes -ReplaceIncludeTargets:$ReplaceIncludeTargets
        if ($PSCmdlet.ShouldProcess("tenant $TenantId", 'Set the registration campaign to passkeys for the campaign group')) {
            $null = Invoke-GraphPatch -Uri "$script:GraphBase/policies/authenticationMethodsPolicy" -Body $final.Body
            $record.CampaignPatched = $true
            $after = Get-PropertyValue (Get-PropertyValue (Invoke-GraphGet -Uri "$script:GraphBase/policies/authenticationMethodsPolicy") 'registrationEnforcement') 'authenticationMethodsRegistrationCampaign'
            $record.CampaignAfter = $after
            $record.CampaignVerified = Test-CampaignApplied -Campaign $after -GroupId ([string]$group.id) -BreakGlassIds @($breakGlassIds)
            if ($record.CampaignVerified) { Write-Host 'Campaign set and verified by re-reading the policy.' -ForegroundColor Green }
            else { Write-Warning 'The campaign PATCH returned success but the re-read does not show the expected targets. Check Entra ID > Authentication methods > Registration campaign.' }
        }
        else { $record.Skipped.Add('Campaign change declined.') }
    }
}
catch {
    $record.Error = $_.Exception.Message
    throw
}
finally {
    $record.FinishedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $recordJson = $record | ConvertTo-Json -Depth 12
    Write-ProtectedFile -TargetPath $changePath -SkipAclHardening:$SkipAclHardening -Writer {
        param([string]$Destination) Set-Content -LiteralPath $Destination -Value $recordJson -Encoding utf8
    }
    Write-Host "Change record: $changePath  (CampaignBefore holds the previous campaign settings, for rollback)"
}

[PSCustomObject]@{
    Mode             = 'Apply'
    GroupId          = $record.GroupId
    GroupCreated     = $record.GroupCreated
    MembersAdded     = $record.MembersAdded.Count
    MembersFailed    = $record.MembersFailed.Count
    CampaignPatched  = $record.CampaignPatched
    CampaignVerified = $record.CampaignVerified
    PlanPath         = $planPath
    ChangePath       = $changePath
}
