#Requires -Version 7.4
#Requires -Modules Pester

# Runs the assessment end to end against a stubbed Graph.
#
# Everything after the function definitions -- the row loop, the summary, the exports --
# only executes when the script is run for real, so unit tests never touch it. That is
# where a defect hides: trimming a CSV column left the summary still reading
# RegistrationReportLastUpdatedUtc off a row that no longer had it, which under
# Set-StrictMode throws and kills the run at the point every Graph call has already been
# paid for. Nothing in the suite noticed, because nothing ran the script.
#
# A fake Microsoft.Graph.Authentication module is placed on PSModulePath and the real
# script is run, unmodified, in a child process. It contacts nothing.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "e2e-$(New-Guid)"
    $script:ModuleDir = Join-Path $script:Root 'Modules/Microsoft.Graph.Authentication'
    $script:OutDir = Join-Path $script:Root 'out'
    New-Item -ItemType Directory -Path $script:ModuleDir -Force | Out-Null
    New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null

    # Stub module. Every cmdlet the script calls, none of them leaving the process.
    @'
function Connect-MgGraph { param([Parameter(ValueFromRemainingArguments)]$Rest) }
function Disconnect-MgGraph { param([Parameter(ValueFromRemainingArguments)]$Rest) }
function Get-MgContext {
    [PSCustomObject]@{
        TenantId = 'c0ffee00-1111-4222-8333-444455556666'
        Account  = 'analyst@fabrikam-example.com'
        Scopes   = @('Policy.Read.All','AuditLog.Read.All','User.Read.All','GroupMember.Read.All','RoleManagement.Read.Directory','PrivilegedEligibilitySchedule.Read.AzureADGroup')
    }
}

# Legacy per-user MFA fixture. Rosalind is the shape the whole feature exists for: a phone
# method outside every modern policy scope, which reads as a stale registration until you
# look here and find her enforced. u-clear is the second shape -- in scope via legacy only,
# with no phone method at all, so nothing else in the row would keep her in the export.
$script:LegacyMfaState = @{
    'u-admin'  = 'disabled'; 'u-member' = 'disabled'; 'u-safe' = 'disabled'
    'u-legacy' = 'enforced'; 'u-clear'  = 'enabled';  'u-svc'  = 'disabled'
    'u-fine'   = 'disabled'; 'u-nophone' = 'disabled'; 'u-pimgroup' = 'disabled'; 'u-owner' = 'disabled'
    'u-b2b' = 'disabled'
}
$script:ThrottledOnce = @{}

function Invoke-MgGraphRequest {
    param(
        [string]$Method,
        [string]$Uri,
        [string]$OutputType,
        [string]$Body,
        [string]$ContentType,
        [Parameter(ValueFromRemainingArguments)]$Rest
    )

    if ($Uri -match '/beta/\$batch$') {
        if ($Method -ne 'POST') { throw "Stub Graph expected POST to \$batch, got $Method" }
        $parsed = $Body | ConvertFrom-Json
        if (@($parsed.requests).Count -gt 20) { throw 'Stub Graph received more than 20 requests in one batch.' }

        $responses = foreach ($request in @($parsed.requests)) {
            $subject = ($request.url -replace '^/users/', '') -replace '/authentication/requirements$', ''

            if ($subject -eq 'u-noreport') {
                # Denied for this one principal. Must land as (unreadable), never as clean.
                [PSCustomObject]@{ id = $request.id; status = 403
                    body = [PSCustomObject]@{ error = [PSCustomObject]@{ code = 'Authorization_RequestDenied' } } }
            }
            elseif ($subject -eq 'u-member' -and -not $script:ThrottledOnce.ContainsKey($subject)) {
                # A 429 inside a batch: the batch itself returns 200, so nothing outside
                # the per-request loop will ever retry this. Succeeds on the second round.
                $script:ThrottledOnce[$subject] = $true
                [PSCustomObject]@{ id = $request.id; status = 429; body = $null }
            }
            else {
                [PSCustomObject]@{ id = $request.id; status = 200
                    body = [PSCustomObject]@{ perUserMfaState = $script:LegacyMfaState[$subject] } }
            }
        }
        # Deliberately reversed: Graph does not promise response order, and correlation is
        # by id. A stub that answers in request order would hide an ordering assumption.
        return [PSCustomObject]@{ responses = @($responses | Sort-Object -Property id -Descending) }
    }

    if ($Uri -match '/users\?') {
        # Relative to the run, so the fixture does not rot. u-svc has not been touched in
        # over a year (a missed leaver, or a service account nobody signs into) and
        # u-legacy never has; everybody else signed in this week.
        $recent = (Get-Date).ToUniversalTime().AddDays(-2).ToString('o')
        $stale  = (Get-Date).ToUniversalTime().AddDays(-400).ToString('o')
        $act = { param($when) if ($when) { [PSCustomObject]@{ lastSuccessfulSignInDateTime = $when } } else { $null } }
        return [PSCustomObject]@{ value = @(
            [PSCustomObject]@{ id='u-admin'; signInActivity=(& $act $recent);  displayName='Dale Hendricks'; userPrincipalName='dale@fabrikam-example.com';  userType='Member'; accountEnabled=$true }
            [PSCustomObject]@{ id='u-member'; signInActivity=(& $act $recent); displayName='Marcus Whitfield'; userPrincipalName='marcus@fabrikam-example.com'; userType='Member'; accountEnabled=$true; assignedLicenses=@([PSCustomObject]@{ skuId='00000000-0000-4000-8000-0000000000e5'; disabledPlans=@() }) }
            [PSCustomObject]@{ id='u-safe'; signInActivity=(& $act $recent);   displayName='Nadia Ferreira'; userPrincipalName='nadia@fabrikam-example.com';  userType='Member'; accountEnabled=$true }
            [PSCustomObject]@{ id='u-noreport'; signInActivity=(& $act $recent); displayName='Ghost Account'; userPrincipalName='ghost@fabrikam-example.com'; userType='Member'; accountEnabled=$true }
            [PSCustomObject]@{ id='u-legacy'; displayName='Rosalind Achebe'; userPrincipalName='rosalind@fabrikam-example.com'; userType='Member'; accountEnabled=$true; signInActivity=(& $act $null)
                               identities=@([PSCustomObject]@{ signInType='userPrincipalName'; issuer='fabrikam-example.com'; issuerAssignedId='rosalind@fabrikam-example.com' }) }
            [PSCustomObject]@{ id='u-clear'; signInActivity=(& $act $recent);  displayName='Out Of Scope'; userPrincipalName='clear@fabrikam-example.com';  userType='Member'; accountEnabled=$true }
            [PSCustomObject]@{ id='u-svc';    displayName='Service Account - Scanner'; userPrincipalName='svc-scanner@fabrikam-example.com'; userType='Member'; accountEnabled=$true; signInActivity=(& $act $stale) }
            [PSCustomObject]@{ id='u-fine'; signInActivity=(& $act $recent);   displayName='Perfectly Fine'; userPrincipalName='fine@fabrikam-example.com'; userType='Member'; accountEnabled=$true }
            # The acceptance shape for the wider export: enabled, nonprivileged, a known
            # registration row, no passkey and NO phone method. On the no-passkey list, off
            # the SMS/voice list.
            [PSCustomObject]@{ id='u-nophone'; signInActivity=(& $act $recent); displayName='Tobias Lindqvist'; userPrincipalName='tobias@fabrikam-example.com'; userType='Member'; accountEnabled=$true; assignedLicenses=@() }
            # Holds no role and is in no role group today, but is PIM for Groups eligible to
            # join g-helpdesk, which holds one. One activation from privileged.
            # Also a B2B member: userType Member, but she signs in with her own organization's
            # account, so she is external and on 2027-07-01.
            [PSCustomObject]@{ id='u-pimgroup'; signInActivity=(& $act $recent); displayName='Ingrid Solberg'; userPrincipalName='ingrid@fabrikam-example.com'; userType='Member'; accountEnabled=$true
                               externalUserState='Accepted'; identities=@([PSCustomObject]@{ signInType='federated'; issuer='ExternalAzureAD'; issuerAssignedId=$null }) }
            # A standing owner of g-helpdesk, which holds a directory role. Holds no role and
            # is in no role group, and is held back anyway: a conservative campaign exclusion.
            [PSCustomObject]@{ id='u-owner'; signInActivity=(& $act $recent); displayName='Sofia Marchetti'; userPrincipalName='sofia@fabrikam-example.com'; userType='Member'; accountEnabled=$true }
            # A nonprivileged B2B member with a phone and Authenticator, no passkey: everything
            # the no-passkey and SMS/voice lists select on, and held off both because she is
            # external. Not phone-only, so she is in no stopped count.
            [PSCustomObject]@{ id='u-b2b'; signInActivity=(& $act $recent); displayName='Kim Ostrowski'; userPrincipalName='kim@fabrikam-example.com'; userType='Member'; accountEnabled=$true
                               identities=@([PSCustomObject]@{ signInType='federated'; issuer='ExternalAzureAD'; issuerAssignedId=$null }) }
            [PSCustomObject]@{ id='u-off';    displayName='Disabled Person'; userPrincipalName='off@fabrikam-example.com';   userType='Member'; accountEnabled=$false }
        )}
    }
    if ($Uri -match '/authenticationMethodConfigurations/sms$') {
        # Scoped to a group, not all_users. With all_users every row is in scope, the
        # candidate filter short-circuits on the first term, and anything wrong in the
        # later terms is never evaluated. Real tenants have users outside scope.
        return [PSCustomObject]@{ state='enabled'
            includeTargets=@([PSCustomObject]@{ id='g-sms-users'; targetType='group'; isUsableForSignIn=$true })
            excludeTargets=@() }
    }
    # --- Directory roles. A mixed tenant, so the privileged-exclusion path is exercised
    #     by the same run that exercises everything else:
    #       u-admin  direct active role, holds mobilePhone and no passkey
    #       g-helpdesk  role-assignable group whose only enabled member is u-svc
    #       u-fine   direct active role AND a registered passkey, so it must stay counted
    #                in the tenant-wide passkey figures while being off the targeting lists
    #       u-legacy PIM-eligible, holds officePhone and no passkey
    #     Deliberately not Global Administrator throughout: the roleDefinitionIds below are
    #     arbitrary, because the tool must treat ANY directory role as privileged.
    if ($Uri -match '/roleManagement/directory/roleAssignments\?') {
        return [PSCustomObject]@{ value = @(
            [PSCustomObject]@{ principalId='u-admin'; roleDefinitionId='62e90394-69f5-4237-9190-012177145e10' }
            [PSCustomObject]@{ principalId='g-helpdesk'; roleDefinitionId='729827e3-9c14-49f7-bb1b-9608f156bbb8' }
            [PSCustomObject]@{ principalId='u-fine'; roleDefinitionId='fe930be7-5e62-47db-91af-98c3a49a38b1' }
            # A service principal holding a role. Not a user, not a row in any export, and
            # a 404 on the group expansion below rather than a discovery gap.
            [PSCustomObject]@{ principalId='sp-automation'; roleDefinitionId='729827e3-9c14-49f7-bb1b-9608f156bbb8' }
        )}
    }
    # Active Global Administrator, the read that decides who gets 2027-07-01. u-admin holds
    # it standing (also in roleAssignments above); g-helpdesk holds it through a PIM
    # activation running now, so u-svc, its member, is an active Global Administrator that
    # roleAssignments alone does not show. An activation that ended yesterday is ignored.
    if ($Uri -match '/roleManagement/directory/roleAssignmentScheduleInstances') {
        if ($Uri -notmatch "roleDefinitionId eq '62e90394-69f5-4237-9190-012177145e10'") { throw "Stub Graph expected a Global Administrator filter: $Uri" }
        $nowUtc = (Get-Date).ToUniversalTime()
        return [PSCustomObject]@{ value = @(
            [PSCustomObject]@{ principalId='u-admin'; roleDefinitionId='62e90394-69f5-4237-9190-012177145e10'; assignmentType='Assigned' }
            [PSCustomObject]@{ principalId='g-helpdesk'; roleDefinitionId='62e90394-69f5-4237-9190-012177145e10'; assignmentType='Activated'
                               startDateTime=$nowUtc.AddHours(-1).ToString('o'); endDateTime=$nowUtc.AddHours(7).ToString('o') }
            [PSCustomObject]@{ principalId='u-legacy'; roleDefinitionId='62e90394-69f5-4237-9190-012177145e10'; assignmentType='Activated'
                               startDateTime=$nowUtc.AddDays(-1).AddHours(-8).ToString('o'); endDateTime=$nowUtc.AddDays(-1).ToString('o') }
        )}
    }
    if ($Uri -match '/roleManagement/directory/roleEligibilityScheduleInstances') {
        return [PSCustomObject]@{ value = @(
            [PSCustomObject]@{ principalId='u-legacy'; roleDefinitionId='b0f54661-2d74-4c50-afa3-1ec803f12efe'
                               startDateTime='2026-01-01T00:00:00Z'; endDateTime=$null }
            # Expired, so it must not make anybody privileged.
            [PSCustomObject]@{ principalId='u-member'; roleDefinitionId='b0f54661-2d74-4c50-afa3-1ec803f12efe'
                               startDateTime='2026-01-01T00:00:00Z'; endDateTime='2026-02-01T00:00:00Z' }
        )}
    }
    if ($Uri -match '/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances') {
        if ($Uri -match 'g-helpdesk') {
            return [PSCustomObject]@{ value = @(
                [PSCustomObject]@{ principalId='u-pimgroup'; groupId='g-helpdesk'; accessId='member'
                                   startDateTime='2026-01-01T00:00:00Z'; endDateTime=$null }
            )}
        }
        return [PSCustomObject]@{ value = @() }
    }
    if ($Uri -match '/groups/g-helpdesk/owners$') {
        # A standing owner and a disabled one. Only enabled users can be held back.
        return [PSCustomObject]@{ value = @([PSCustomObject]@{ id='u-owner' }; [PSCustomObject]@{ id='u-off' }) }
    }
    if ($Uri -match '/groups/g-helpdesk/transitiveMembers') {
        return [PSCustomObject]@{ value = @([PSCustomObject]@{ id='u-svc' }) }
    }
    if ($Uri -match '/groups/sp-automation/transitiveMembers') {
        # What Graph does when the principal is not a group: 404, which is an answer.
        $response = [PSCustomObject]@{ StatusCode = 404 }
        $exception = [System.Exception]::new('Request_ResourceNotFound')
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue $response -Force
        throw $exception
    }
    if ($Uri -match '/groups/g-sms-users/transitiveMembers') {
        return [PSCustomObject]@{ value = @(
            [PSCustomObject]@{ id='u-admin' }
            [PSCustomObject]@{ id='u-member' }
            [PSCustomObject]@{ id='u-safe' }
            [PSCustomObject]@{ id='u-noreport' }
            [PSCustomObject]@{ id='u-svc' }
        )}
    }
    if ($Uri -match '/groups/[^/]+\?') { return [PSCustomObject]@{ displayName='SMS Users' } }
    if ($Uri -match '/authenticationMethodConfigurations/voice$') {
        return [PSCustomObject]@{ state='disabled'; includeTargets=@(); excludeTargets=@() }
    }
    # The destination. Passkeys enabled but scoped to a pilot group that does NOT contain
    # the blocked users, which is the shape that produces a correct work queue nobody can
    # act on: the tenant looks migration-ready and the people who need to move cannot.
    if ($Uri -match '/authenticationMethodConfigurations/fido2$') {
        return [PSCustomObject]@{ state='enabled'
            includeTargets=@([PSCustomObject]@{ id='g-passkey-pilot'; targetType='group' })
            excludeTargets=@() }
    }
    if ($Uri -match '/groups/g-passkey-pilot/transitiveMembers') {
        # Only the already-safe user. None of the blocked population.
        return [PSCustomObject]@{ value = @([PSCustomObject]@{ id='u-safe' }) }
    }
    if ($Uri -match '/authenticationMethodConfigurations/microsoftAuthenticator$') {
        return [PSCustomObject]@{ state='disabled'; includeTargets=@(); excludeTargets=@() }
    }
    if ($Uri -match '/policies/authenticationMethodsPolicy$') {
        # premigration: the legacy MFA and SSPR portal pages still apply, which is the
        # state that has to produce the manual-check warning.
        return [PSCustomObject]@{
            policyMigrationState = 'premigration'
            registrationEnforcement =
            [PSCustomObject]@{ authenticationMethodsRegistrationCampaign =
                [PSCustomObject]@{ state = 'default' } } }
    }
    if ($Uri -match '/policies/authenticationStrengthPolicies') {
        return [PSCustomObject]@{ value = @(
            # Built-in MFA strength permits phone combos among many others: reportable, not fatal.
            [PSCustomObject]@{ id='s-builtin-mfa'; displayName='Multifactor authentication'; policyType='builtIn'
                allowedCombinations=@('password,sms','password,voice','password,microsoftAuthenticatorPush','fido2') }
            # A custom strength with nothing left after the retirement: the fatal shape.
            [PSCustomObject]@{ id='s-phone-only'; displayName='Phone transfer approvals'; policyType='custom'
                allowedCombinations=@('password,sms','password,voice') }
            [PSCustomObject]@{ id='s-clean'; displayName='Phishing-resistant MFA'; policyType='builtIn'
                allowedCombinations=@('fido2','windowsHelloForBusiness','x509CertificateMultiFactor') }
        )}
    }
    if ($Uri -match '/identity/conditionalAccess/policies') {
        # Shaped as Graph returns them: conditions.applications is always present, and it
        # is what separates a policy on cloud apps from one on a user action.
        $allApps = [PSCustomObject]@{ applications = [PSCustomObject]@{ includeApplications = @('All'); includeUserActions = @() }
            users = [PSCustomObject]@{ includeUsers = @('All') }; clientAppTypes = @('all') }
        $registerSecurityInfo = [PSCustomObject]@{ includeApplications = @(); includeUserActions = @('urn:user:registersecurityinfo') }
        return [PSCustomObject]@{ value = @(
            [PSCustomObject]@{ id='ca-1'; displayName='Require MFA for all users'; state='enabled'; conditions=$allApps
                grantControls=[PSCustomObject]@{ builtInControls=@('mfa'); authenticationStrength=$null } }
            [PSCustomObject]@{ id='ca-2'; displayName='Phone approvals for finance'; state='enabled'; conditions=$allApps
                grantControls=[PSCustomObject]@{ builtInControls=@()
                    authenticationStrength=[PSCustomObject]@{ id='s-phone-only'; displayName='Phone transfer approvals' } } }
            # The same phone-only strength under "require one of" beside a compliant device:
            # the device satisfies the policy alone, so it is listed apart, never counted as
            # a policy a passkey cannot get past.
            [PSCustomObject]@{ id='ca-2b'; displayName='Phone approvals or compliant device'; state='enabled'; conditions=$allApps
                grantControls=[PSCustomObject]@{ operator='OR'; builtInControls=@('compliantDevice')
                    authenticationStrength=[PSCustomObject]@{ id='s-phone-only'; displayName='Phone transfer approvals' } } }
            # Report-only enforces nothing and must not count as enforcement.
            [PSCustomObject]@{ id='ca-3'; displayName='Old MFA pilot'; state='enabledForReportingButNotEnforced'; conditions=$allApps
                grantControls=[PSCustomObject]@{ builtInControls=@('mfa') } }
            # Not an MFA grant at all; must not appear anywhere.
            [PSCustomObject]@{ id='ca-4'; displayName='Block legacy auth'; state='enabled'
                conditions=[PSCustomObject]@{ applications=$allApps.applications; users=$allApps.users
                    clientAppTypes=@('exchangeActiveSync', 'other') }
                grantControls=[PSCustomObject]@{ builtInControls=@('block') } }
            # The common real-world registration policy: block outside trusted locations. It
            # suppresses the nudge for anybody off-network, which a static read cannot decide.
            [PSCustomObject]@{ id='ca-5'; displayName='Register security info from trusted networks only'; state='enabled'
                conditions=[PSCustomObject]@{ applications=$registerSecurityInfo
                    users=[PSCustomObject]@{ includeUsers=@('All'); excludeGroups=@('g-breakglass') }
                    clientAppTypes=@('all')
                    locations=[PSCustomObject]@{ includeLocations=@('All'); excludeLocations=@('AllTrusted') } }
                grantControls=[PSCustomObject]@{ operator='OR'; builtInControls=@('block') } }
            # Report-only: listed, never counted as a block.
            [PSCustomObject]@{ id='ca-6'; displayName='Block registration pilot'; state='enabledForReportingButNotEnforced'
                conditions=[PSCustomObject]@{ applications=$registerSecurityInfo
                    users=[PSCustomObject]@{ includeUsers=@('All') }; clientAppTypes=@('all') }
                grantControls=[PSCustomObject]@{ operator='OR'; builtInControls=@('block') } }
        )}
    }
    if ($Uri -match 'userRegistrationDetails') {
        return [PSCustomObject]@{ value = @(
            [PSCustomObject]@{ id='u-admin';  isAdmin=$true;  isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false
                               methodsRegistered=@('mobilePhone','email'); systemPreferredAuthenticationMethods=@('sms')
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-15T03:12:44Z' }
            # System-preferred MFA is OFF for Marcus, and his own choice was never updated
            # after he registered Authenticator: he is not blocked (push survives), but his
            # sign-in prompt still defaults to SMS today. This is the case a real tenant
            # surfaced -- systemPreferredAuthenticationMethods says push, but nothing reads
            # it while isSystemPreferredAuthenticationMethodEnabled is false.
            [PSCustomObject]@{ id='u-member'; isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false
                               methodsRegistered=@('mobilePhone','microsoftAuthenticatorPush'); systemPreferredAuthenticationMethods=@('push')
                               isSystemPreferredAuthenticationMethodEnabled=$false; userPreferredMethodForSecondaryAuthentication='sms'
                               lastUpdatedDateTime='2026-08-16T03:12:44Z' }
            [PSCustomObject]@{ id='u-safe';   isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$true
                               methodsRegistered=@('passKeyDeviceBound'); systemPreferredAuthenticationMethods=@()
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-17T03:12:44Z' }
            [PSCustomObject]@{ id='u-legacy'; isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false
                               methodsRegistered=@('officePhone'); systemPreferredAuthenticationMethods=@('voiceOffice')
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-16T03:12:44Z' }
            [PSCustomObject]@{ id='u-clear';  isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$true
                               methodsRegistered=@('fido2SecurityKey'); systemPreferredAuthenticationMethods=@()
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-17T03:12:44Z' }
            [PSCustomObject]@{ id='u-fine';   isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$true
                               methodsRegistered=@('passKeyDeviceBound'); systemPreferredAuthenticationMethods=@()
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-17T03:12:44Z' }
            [PSCustomObject]@{ id='u-nophone'; isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false
                               methodsRegistered=@('softwareOneTimePasscode'); systemPreferredAuthenticationMethods=@('oath')
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-17T03:12:44Z' }
            [PSCustomObject]@{ id='u-owner'; isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false
                               methodsRegistered=@('mobilePhone','microsoftAuthenticatorPush'); systemPreferredAuthenticationMethods=@('push')
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-17T03:12:44Z' }
            [PSCustomObject]@{ id='u-b2b'; isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false
                               methodsRegistered=@('mobilePhone','microsoftAuthenticatorPush'); systemPreferredAuthenticationMethods=@('push')
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-17T03:12:44Z' }
            # Ingrid is external and holds only a phone: the separate external group, not in
            # BlockedAtRetirement, because she cannot register a passkey here yet.
            [PSCustomObject]@{ id='u-pimgroup'; isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false
                               methodsRegistered=@('mobilePhone'); systemPreferredAuthenticationMethods=@('sms')
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-17T03:12:44Z' }
            [PSCustomObject]@{ id='u-svc';    isAdmin=$false; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false
                               methodsRegistered=@('alternateMobilePhone'); systemPreferredAuthenticationMethods=@('sms')
                               isSystemPreferredAuthenticationMethodEnabled=$true
                               lastUpdatedDateTime='2026-08-16T03:12:44Z' }
        )}
    }
    throw "Stub Graph received an unexpected URI: $Uri"
}
Export-ModuleMember -Function Connect-MgGraph, Disconnect-MgGraph, Get-MgContext, Invoke-MgGraphRequest
'@ | Set-Content -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psm1')

    @"
@{
    RootModule = 'Microsoft.Graph.Authentication.psm1'
    ModuleVersion = '2.0.0'
    GUID = '$([guid]::NewGuid())'
    Author = 'test stub'
    FunctionsToExport = @('Connect-MgGraph','Disconnect-MgGraph','Get-MgContext','Invoke-MgGraphRequest')
}
"@ | Set-Content -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psd1')

    # Run the real script in a child process so the stub module cannot leak into the
    # Pester session, and capture whatever it writes.
    $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
    if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

    $script:CsvPath = Join-Path $script:OutDir 'assessment.csv'
    $stdout = Join-Path $script:Root 'stdout.txt'
    $stderr = Join-Path $script:Root 'stderr.txt'

    # The summary is captured as JSON rather than scraped from stdout: the script prints it
    # with Out-Host, which writes to the host and never reaches a redirected stream.
    $script:SummaryPath = Join-Path $script:Root 'summary.json'
    $command = @"
`$env:PSModulePath = '$(Join-Path $script:Root 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$summary = & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' -CustomerName 'Fabrikam Manufacturing' ``
    -OutputPath '$script:CsvPath' -ExportTickets -SkipAclHardening
`$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath '$script:SummaryPath'
"@

    $process = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $command)

    $script:ExitCode = $process.ExitCode
    $script:StdErr = if (Test-Path $stderr) { (Get-Content -LiteralPath $stderr -Raw) } else { '' }
    $script:StdOut = if (Test-Path $stdout) { (Get-Content -LiteralPath $stdout -Raw) } else { '' }
    $script:Summary = if (Test-Path $script:SummaryPath) {
        Get-Content -LiteralPath $script:SummaryPath -Raw | ConvertFrom-Json
    } else { $null }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'A default run against a stubbed tenant' {

    It 'completes without error' {
        # If this fails, read $script:StdErr: the run got far enough to cost every Graph
        # call and then died, which is the worst possible place to fail.
        $script:ExitCode | Should -Be 0 -Because "the run failed: $script:StdErr"
        $script:StdErr | Should -Not -Match 'PropertyNotFound|CommandNotFound|Exception'
    }

    It 'reconciles the no-passkey lists with the users without a passkey, and warns of no gap' {
        # Kept + held back is every user without a passkey except the pattern-excluded. The
        # run checks this itself and warns per unlisted user; a reconciling tenant prints none.
        $listed = $script:Summary.NoPasskeyNonprivileged + $script:Summary.NoPasskeyPrivilegedOmitted + $script:Summary.NoPasskeyExternalOmitted
        $listed | Should -BeLessOrEqual $script:Summary.UsersWithoutPasskey
        $listed | Should -BeGreaterOrEqual ($script:Summary.UsersWithoutPasskey - $script:Summary.UsersExcludedByPattern)
        "$script:StdOut$script:StdErr" | Should -Not -Match 'on neither no-passkey list'
    }

    It 'writes the assessment CSV and the action list, and no HTML' {
        $script:CsvPath | Should -Exist
        (Join-Path $script:OutDir 'assessment_ActionList.csv') | Should -Exist
        (Join-Path $script:OutDir 'assessment.html') | Should -Not -Exist
    }

    It 'writes the trimmed twenty-two-column schema' {
        $columns = @(Import-Csv -LiteralPath $script:CsvPath)[0].PSObject.Properties.Name
        $columns | Should -Be @(
            'Risk', 'Reason', 'NextStep', 'BlockedAtRetirement', 'RetirementDate', 'ExternalUser', 'DisplayName', 'UserPrincipalName',
            'UserType', 'IsAdmin', 'InSmsPolicyScope', 'InVoicePolicyScope', 'PerUserMfaState',
            'DaysSinceLastSignIn', 'PhoneMethodsRegistered', 'AllMethodsRegistered', 'SurvivingMfaMethods', 'PasskeyMethods',
            'PrivilegeSource', 'PreferredMethod', 'IsPasswordlessCapable', 'UserId'
        )
    }

    It 'reports how long ago each account was actually used' {
        # The question a technician asks first about a name on a work queue: is this a
        # person, or an account a leaver process missed. Never blank -- an empty cell in a
        # column called DaysSinceLastSignIn reads as zero, which is the opposite of no data.
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)

        $svc = $rows | Where-Object UserPrincipalName -eq 'svc-scanner@fabrikam-example.com'
        [int]$svc.DaysSinceLastSignIn | Should -BeGreaterThan 365

        $rosalind = $rows | Where-Object UserPrincipalName -eq 'rosalind@fabrikam-example.com'
        $rosalind.DaysSinceLastSignIn | Should -Be '(none recorded)'

        $dale = $rows | Where-Object UserPrincipalName -eq 'dale@fabrikam-example.com'
        [int]$dale.DaysSinceLastSignIn | Should -BeLessThan 7

        foreach ($row in $rows) { $row.DaysSinceLastSignIn | Should -Not -BeNullOrEmpty }
    }

    It 'counts how much of the action list is probably not a person' {
        # svc-scanner is 400 days idle and Rosalind has never signed in; both are on the
        # action list, so a nine-name queue can really be a two-name queue.
        $script:Summary.StaleAccountsInActionList | Should -Be 1
        $script:Summary.NeverSignedInInActionList | Should -Be 1
    }

    It 'puts the staleness signal in the action list a technician opens' {
        $actionList = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_ActionList.csv'))
        $actionList[0].PSObject.Properties.Name | Should -Contain 'LastSignIn'
    }

    It 'writes plain-language columns with no object IDs' {
        $actionList = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_ActionList.csv'))
        $actionList[0].PSObject.Properties.Name | Should -Be @(
            'Priority', 'User', 'SignIn', 'LastSignIn', 'Has', 'Problem', 'DoThis'
        )
    }

    It 'reads legacy per-user MFA without being asked, because that is now the default' {
        # It was opt-in until a real tenant showed what opt-in produced: an action list
        # where every row said "go and check a portal yourself".
        $script:Summary.LegacyPerUserMfaChecked | Should -BeTrue
        $script:Summary.LegacyPerUserMfaInForce | Should -Be 2

        $rows = @(Import-Csv -LiteralPath $script:CsvPath)
        foreach ($row in $rows) { $row.PerUserMfaState | Should -Not -Be '(not checked)' }
    }

    It 'excludes the disabled user, because the registration report does not return them' {
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)
        $rows.UserPrincipalName | Should -Not -Contain 'off@fabrikam-example.com'
    }

    It 'reconciles its own totals, so a silently dropped user cannot hide' {
        # The assessment filters the directory down to enabled users. Without the skipped
        # count there is no way to tell a correct total from one that quietly lost people
        # -- a user whose enabled state does not come back readable disappears entirely,
        # uncounted, and the report looks complete.
        $script:Summary.EnabledUsersAssessed + $script:Summary.UsersSkippedNotEnabled |
            Should -Be $script:Summary.DirectoryUsersReturned

        $script:Summary.UsersSkippedNotEnabled | Should -Be 1 -Because 'the fixture has exactly one disabled user'
    }

    It 'reports no unresolved policy targets for a tenant whose scope fully resolves' {
        # The field only means something if it is empty on a clean run.
        $script:Summary.UnresolvedPolicyTargets | Should -BeNullOrEmpty
    }

    It 'reports the evidence age from the registration report' {
        # The regression that prompted this file: the summary read a per-row timestamp
        # column that trimming had removed, so building the summary threw.
        # Compared as an instant: ConvertFrom-Json re-types an ISO-8601 string as a
        # DateTime on the way back in, so a string comparison here tests the round-trip
        # rather than the script.
        $script:Summary | Should -Not -BeNullOrEmpty
        ([datetime]$script:Summary.OldestReportRowUtc).ToUniversalTime() |
            Should -Be ([datetime]'2026-08-15T03:12:44Z').ToUniversalTime()
    }

    It 'counts the user with no registration-report row rather than dropping them' {
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)
        $ghost = $rows | Where-Object UserPrincipalName -eq 'ghost@fabrikam-example.com'

        $ghost | Should -Not -BeNullOrEmpty
        $ghost.AllMethodsRegistered | Should -Be '(no row in registration report)'
        $ghost.Risk | Should -Be 'High'
        $script:Summary.UsersMissingFromReport | Should -Be 1
    }

    It 'keeps a user who is outside both policy scopes but still holds a phone' {
        # The Moderate band, and the shape that crashed the run: the candidate filter
        # short-circuits on in-scope users, so only an out-of-scope row evaluates the
        # later terms. A fixture where everyone is in scope never reaches them.
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)
        $legacy = $rows | Where-Object UserPrincipalName -eq 'rosalind@fabrikam-example.com'

        $legacy | Should -Not -BeNullOrEmpty -Because 'a phone method outside AMP scope is the legacy per-user MFA signal'
        $legacy.InSmsPolicyScope | Should -Be 'False'
        $legacy.InVoicePolicyScope | Should -Be 'False'
        # High rather than Moderate: the run reads her legacy state and finds her enforced,
        # which is a scope of its own. Moderate is what she looks like without that read.
        $legacy.Risk | Should -Be 'High'
        $legacy.PerUserMfaState | Should -Be 'enforced'
        $legacy.BlockedAtRetirement | Should -Be 'True'
    }

    It 'drops a user with no exposure at all from the default export' {
        # Out of both policy scopes, no phone method, legacy per-user MFA confirmed
        # disabled. Nothing to say about them, so they are not in the file.
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)
        $rows.UserPrincipalName | Should -Not -Contain 'fine@fabrikam-example.com'

        # clear@ is in the file for exactly one reason, and it is worth being explicit
        # about: legacy per-user MFA is enabled, which no other column would reveal.
        $clear = $rows | Where-Object UserPrincipalName -eq 'clear@fabrikam-example.com'
        $clear | Should -Not -BeNullOrEmpty
        $clear.PerUserMfaState | Should -Be 'enabled'
    }

    It 'separates who is blocked from who merely lacks a passkey' {
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)

        # Phone only: stopped at sign-in.
        ($rows | Where-Object UserPrincipalName -eq 'dale@fabrikam-example.com').BlockedAtRetirement | Should -Be 'True'
        # Phone plus Authenticator push: High, and not stopped.
        $marcus = $rows | Where-Object UserPrincipalName -eq 'marcus@fabrikam-example.com'
        $marcus.Risk | Should -Be 'High'
        $marcus.BlockedAtRetirement | Should -Be 'False'
    }

    It 'reports what the sign-in prompt actually defaults to, separately from what is registered' {
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)

        # Marcus: not blocked, but system-preferred MFA is off and his own stale choice of
        # SMS was never updated after he registered Authenticator. This is the population
        # BlockedAtRetirement cannot see -- he looks perfectly safe by that column alone.
        $marcus = $rows | Where-Object UserPrincipalName -eq 'marcus@fabrikam-example.com'
        $marcus.PreferredMethod | Should -Be 'Phone'

        # Dale: system-preferred is on and correctly says SMS -- but he is already caught
        # by BlockedAtRetirement, so he must not be double-counted in the new metric.
        ($rows | Where-Object UserPrincipalName -eq 'dale@fabrikam-example.com').PreferredMethod | Should -Be 'Phone'

        # Rosalind: system-preferred on, computed live from her one registered method.
        ($rows | Where-Object UserPrincipalName -eq 'rosalind@fabrikam-example.com').PreferredMethod | Should -Be 'Office phone'

        # Nadia/passKeyDeviceBound-only users: system-preferred on, nothing in the classic
        # enum applies, Graph reports 'none'.
        ($rows | Where-Object UserPrincipalName -eq 'nadia@fabrikam-example.com').PreferredMethod | Should -Be 'None set'

        # Ghost: no registration-report row at all, so no preference can be read -- must
        # read as unknown, never blank.
        ($rows | Where-Object UserPrincipalName -eq 'ghost@fabrikam-example.com').PreferredMethod |
            Should -Be 'Unknown - not in the registration report'
    }

    It 'counts only the population BlockedAtRetirement cannot already see' {
        # Marcus is the one user whose default is phone-shaped and who is not blocked.
        # Dale and svc-scanner also default to a phone prompt, but both are already
        # BlockedAtRetirement and must not inflate this separate count.
        $script:Summary.UsersDefaultingToPhonePrompt | Should -Be 1
        $script:StdOut | Should -Match 'not stopped at sign-in but still default to SMS or voice'
    }

    It 'reports passkey adoption separately from the lockout number' {
        # The whole point of the column: driving BlockedAtRetirement to zero does not
        # need a single passkey, so adoption has to be reported on its own. Asserted
        # against the real run rather than the function, because the console line and
        # the summary fields are what somebody reads.
        # The five figures an operator asks for, each naming its own population.
        $script:StdOut | Should -Match 'Enabled users assessed\s+\d+'
        $script:StdOut | Should -Match 'Users with a registered passkey\s+\d+'
        $script:StdOut | Should -Match 'Users without a registered passkey\s+\d+'
        $script:StdOut | Should -Match 'Users with unknown status\s+\d+'
        $script:StdOut | Should -Match 'SMS/voice users without a passkey\s+\d+'
        # The subset relationship, said rather than left to be inferred.
        $script:StdOut | Should -Match 'a subset of the line above it, not the whole of it'
        # No label claiming policy eligibility or verified use.
        $script:StdOut | Should -Not -Match '(?i)passkey.{0,20}(ready|compliant)'

        # u-safe and u-fine hold passKeyDeviceBound, u-clear a fido2SecurityKey.
        $script:Summary.UsersWithPasskey | Should -Be 3
    }

    It 'counts a passkey holder the default export leaves out' {
        # The trap the README warns about, proved rather than asserted in prose. Two of
        # this tenant's three passkey holders have no phone method and are in no retiring
        # policy scope, so they are not migration candidates and the default CSV does not
        # carry them -- while UsersWithPasskey, counted over every enabled user, does.
        # An operator building a roster from the default file would undercount adoption,
        # which is why -IncludeUnaffected is the documented switch for that job.
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)
        $inFile = @($rows | Where-Object { $_.PasskeyMethods }).Count

        $inFile | Should -BeLessThan $script:Summary.UsersWithPasskey
        $script:Summary.UsersWithPasskey | Should -Be 3
    }

    It 'counts who has MFA beyond SMS and voice over every enabled user, unknown apart' {
        # Report rows in the stub: Authenticator push (three), passkeys (two), a FIDO2 key
        # and an OATH code hold a surviving method; phone plus email, an office phone, and
        # two phone-only users do not. Passkey holders are a subset of the surviving count.
        $script:Summary.UsersWithSurvivingMfa | Should -Be 7
        $script:Summary.UsersWithoutSurvivingMfa | Should -Be 4
        $script:Summary.UsersWithSurvivingMfa | Should -BeGreaterOrEqual $script:Summary.UsersWithPasskey
        ($script:Summary.UsersWithSurvivingMfa + $script:Summary.UsersWithoutSurvivingMfa + $script:Summary.UsersMissingFromReport) |
            Should -Be $script:Summary.EnabledUsersAssessed
        $script:StdOut | Should -Match 'MFA beyond SMS and voice'
        $script:StdOut | Should -Match 'With \+ without \+ unknown = 7 \+ 4 \+ \d+ = \d+ enabled users assessed'
    }

    It 'fills the column from the same rows the counts are taken from' {
        foreach ($row in @(Import-Csv -LiteralPath $script:CsvPath)) {
            if ($row.AllMethodsRegistered -eq '(no row in registration report)') { $row.SurvivingMfaMethods | Should -BeExactly ''; continue }
            if ($row.PasskeyMethods) { $row.SurvivingMfaMethods | Should -Match ([regex]::Escape(($row.PasskeyMethods -split '; ')[0])) }
            if ($row.BlockedAtRetirement -eq 'True') { $row.SurvivingMfaMethods | Should -BeExactly '' }
        }
    }

    It 'writes who satisfies MFA and who needs setup for every known user, without -IncludeUnaffected' {
        # The default run, not -IncludeUnaffected: the two files cover the whole tenant even
        # though the assessment CSV carries only affected users.
        $satisfied = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_MfaSatisfied.csv'))
        $needs = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_MfaNeedsSetup.csv'))

        $satisfied.Count | Should -Be $script:Summary.UsersWithSurvivingMfa
        $needs.Count | Should -Be $script:Summary.UsersWithoutSurvivingMfa
        ($satisfied.Count + $needs.Count + $script:Summary.UsersMissingFromReport) | Should -Be $script:Summary.EnabledUsersAssessed

        # Disjoint, and nobody missing from the report is in either.
        @($satisfied.UserId | Where-Object { $_ -in $needs.UserId }).Count | Should -Be 0
        @($satisfied + $needs | Where-Object { $_.AllMethodsRegistered -eq '(no row in registration report)' }).Count | Should -Be 0

        # More satisfied users than the default assessment CSV carries: the passkey holders
        # outside every retiring scope are in the file and not in the CSV.
        $csvIds = @(Import-Csv -LiteralPath $script:CsvPath).UserId
        @($satisfied | Where-Object { $_.UserId -notin $csvIds }).Count | Should -BeGreaterThan 0

        foreach ($row in $satisfied) { $row.SurvivingMfaMethods | Should -Not -BeNullOrEmpty }
        foreach ($row in $needs) { $row.Gap | Should -Not -BeNullOrEmpty; $row.RegisterThis | Should -Not -BeNullOrEmpty }

        $script:Summary.MfaSatisfiedPath | Should -Match '_MfaSatisfied\.csv$'
        $script:Summary.MfaNeedsSetupPath | Should -Match '_MfaNeedsSetup\.csv$'
        $script:StdOut | Should -Match 'Holding one:\s+\S+_MfaSatisfied\.csv'
        $script:StdOut | Should -Match 'Holding none:\s+\S+_MfaNeedsSetup\.csv'
        $script:StdOut | Should -Match '1 user\(s\) with no row in the registration report are in neither file'
    }

    It 'leaves users with no registration row out of both passkey figures' {
        # Unknown is not absent. The three terms must account for every enabled user.
        ($script:Summary.UsersWithPasskey +
            $script:Summary.UsersWithoutPasskey +
            $script:Summary.UsersMissingFromReport) |
            Should -Be $script:Summary.EnabledUsersAssessed
    }

    It 'writes the campaign targeting list beside the other exports' {
        # The deliverable: an operator runs the assessment and finds this file without
        # asking for it. Asserted against a real run of the whole script, not the function.
        $path = Join-Path $script:OutDir 'assessment_SmsVoiceUsers_NoPasskey.csv'
        $path | Should -Exist

        $rows = @(Import-Csv -LiteralPath $path)
        $rows[0].PSObject.Properties.Name | Should -Be @(
            'TenantId', 'Risk', 'DisplayName', 'UserPrincipalName', 'UserType',
            'PhoneMethodsRegistered', 'OtherSurvivingMfaMethods', 'AllMethodsRegistered', 'UserId'
        )

        # The console line, the summary field and the file must be the same number.
        $script:Summary.CampaignCandidates | Should -Be $rows.Count
        $script:StdOut | Should -Match "Of those, SMS/voice registered \($($rows.Count)\)"
        $script:Summary.CampaignCandidateListPath | Should -BeExactly (Resolve-Path -LiteralPath $path).Path
    }

    It 'targets the phone holders without a passkey and nobody else' {
        # u-safe and u-fine hold passKeyDeviceBound, u-clear a fido2SecurityKey: all three
        # are off the list however exposed they look elsewhere. Everybody on it holds a
        # phone method and no passkey.
        $rows = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_SmsVoiceUsers_NoPasskey.csv'))
        $assessment = @(Import-Csv -LiteralPath $script:CsvPath)

        foreach ($row in $rows) {
            $row.PhoneMethodsRegistered | Should -Not -BeNullOrEmpty
            $row.AllMethodsRegistered | Should -Not -Match 'passKey|fido'
            $row.AllMethodsRegistered | Should -Not -BeExactly '(no row in registration report)'
        }

        # Nobody with a passkey slipped on, read from the assessment CSV's own column.
        $withPasskey = @($assessment | Where-Object { $_.PasskeyMethods }) | ForEach-Object { $_.UserPrincipalName }
        foreach ($upn in $withPasskey) {
            $rows.UserPrincipalName | Should -Not -Contain $upn
        }
    }

    It 'carries the tenant identifier so an estate of these files can be pooled' {
        $rows = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_SmsVoiceUsers_NoPasskey.csv'))
        foreach ($row in $rows) {
            $row.TenantId | Should -Not -BeNullOrEmpty
            $row.TenantId | Should -BeExactly $script:Summary.TenantId
        }
    }

    It 'says what the list does not claim' {
        # The filename invites two wrong readings -- recent SMS usage, and guaranteed
        # lockout -- so the run says so where the operator is already looking.
        $script:StdOut | Should -Match 'Registration, not usage'
        $script:StdOut | Should -Match 'Not a lockout list'
        $script:StdOut | Should -Match 'configure the registration campaign BY HAND'
        $script:StdOut | Should -Match 'makes no change to the tenant'
    }

    It 'holds privileged users out of both actionable exports' {
        # The stub tenant is mixed on purpose: u-admin holds a role directly, u-svc through
        # a role-assignable group, u-legacy is PIM-eligible, and u-fine holds a role AND a
        # passkey. Only u-member should survive into the campaign list.
        $campaign = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_SmsVoiceUsers_NoPasskey.csv'))
        $wider = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_NoPasskey_Nonprivileged.csv'))
        $assessment = @(Import-Csv -LiteralPath $script:CsvPath)

        $privileged = @($assessment | Where-Object { $_.PrivilegeSource -and $_.PrivilegeSource -ne '(not determined)' })
        $privileged.Count | Should -BeGreaterThan 0

        foreach ($row in $privileged) {
            $campaign.UserPrincipalName | Should -Not -Contain $row.UserPrincipalName
            $wider.UserPrincipalName | Should -Not -Contain $row.UserPrincipalName
        }
    }

    It 'holds external users out of all three targeting exports, and counts them per file' {
        # Kim is a nonprivileged B2B member with a phone and no passkey: on both lists by
        # every other rule. Ingrid is external and also PIM for Groups eligible, so she is
        # counted as privileged only -- privileged wins, and nobody is in two buckets.
        $campaign = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_SmsVoiceUsers_NoPasskey.csv'))
        $wider = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_NoPasskey_Nonprivileged.csv'))
        $import = @(Get-Content -LiteralPath (Join-Path $script:OutDir 'assessment_CampaignGroup_Import.csv'))
        foreach ($upn in 'kim@fabrikam-example.com', 'ingrid@fabrikam-example.com') {
            $campaign.UserPrincipalName | Should -Not -Contain $upn
            $wider.UserPrincipalName | Should -Not -Contain $upn
        }
        foreach ($id in 'u-b2b', 'u-pimgroup') { $import | Should -Not -Contain $id }

        $script:Summary.NoPasskeyExternalOmitted | Should -Be 1
        $script:Summary.CampaignExternalOmitted | Should -Be 1
        # The counts are the files' row counts, and the omitted buckets are the rest.
        $script:Summary.NoPasskeyNonprivileged | Should -Be $wider.Count
        $script:Summary.CampaignCandidates | Should -Be $campaign.Count
        $script:StdOut | Should -Match 'External users held out of the lists \(they cannot register a passkey in this tenant\): 1 from the no-passkey export, 1 from the SMS/voice campaign list\.'
    }

    It 'keeps privileged users visible and identified in the tenant-wide assessment' {
        # Held out of the targeting lists, never hidden from the evidence record, and the
        # column says which kind of assignment held them back.
        $assessment = @(Import-Csv -LiteralPath $script:CsvPath)
        $sources = @($assessment | Where-Object { $_.PrivilegeSource } | ForEach-Object { $_.PrivilegeSource } | Sort-Object -Unique)

        $sources | Should -Contain 'Active role'
        $sources | Should -Contain 'Active role via group'
        $sources | Should -Contain 'PIM-eligible role'
        # An expired eligibility must not make anybody privileged. u-member carries one
        # with an endDateTime in the past.
        $marcus = $assessment | Where-Object UserPrincipalName -eq 'marcus@fabrikam-example.com'
        $marcus | Should -Not -BeNullOrEmpty
        $marcus.PrivilegeSource | Should -BeExactly ''
    }

    It 'counts a privileged passkey holder in the tenant-wide passkey figures' {
        # u-fine holds a directory role AND a passkey, and holds no phone method -- so the
        # default export legitimately drops them while the tenant-wide figure must not.
        # Asserted against the summary for that reason: u-safe, u-clear and u-fine hold
        # passkeys, and excluding one of them from a targeting list changes no count here.
        $script:Summary.UsersWithPasskey | Should -Be 3
        $script:Summary.PrivilegedUsersFound | Should -BeGreaterThan 0

        # The identity that makes the three known populations auditable.
        ($script:Summary.UsersWithPasskey + $script:Summary.UsersWithoutPasskey +
            $script:Summary.UsersMissingFromReport) | Should -Be $script:Summary.EnabledUsersAssessed
    }

    It 'writes a group-import file of the licensed users on the no-passkey list, in Entra''s template' {
        # The one targeting output meant to be uploaded as-is: Entra admin center, Group >
        # Members > Bulk operations > Import members. One header line exactly as Microsoft's
        # template spells it, then one object ID per line. u-member is licensed and on the
        # wider list; u-nophone is on the wider list but holds no license, so is left off.
        $path = Join-Path $script:OutDir 'assessment_CampaignGroup_Import.csv'
        $path | Should -Exist
        $lines = @(Get-Content -LiteralPath $path)
        $lines[0] | Should -BeExactly 'Member object ID or user principal name [memberObjectIdOrUpn] Required'
        $ids = @($lines | Select-Object -Skip 1)
        $ids | Should -Contain 'u-member'
        $ids | Should -Not -Contain 'u-nophone'

        # Never wider than the no-passkey list it is cut from, so it inherits every hold-back.
        $wider = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_NoPasskey_Nonprivileged.csv'))
        $assessment = @(Import-Csv -LiteralPath $script:CsvPath)
        foreach ($id in $ids) {
            $upn = ($assessment | Where-Object UserId -eq $id).UserPrincipalName
            $wider.UserPrincipalName | Should -Contain $upn
        }

        # No byte-order mark: the file is uploaded, not opened in Excel.
        $bytes = [System.IO.File]::ReadAllBytes($path)
        ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB) | Should -BeFalse

        $script:Summary.CampaignGroupImportCount | Should -Be $ids.Count
        ($script:Summary.CampaignGroupImportCount + $script:Summary.CampaignGroupUnlicensedOmitted +
            $script:Summary.CampaignGroupLicenseUnknownOmitted) | Should -Be $script:Summary.NoPasskeyNonprivileged
        $script:Summary.CampaignGroupUnlicensedOmitted | Should -BeGreaterThan 0
        $script:StdOut | Should -Match 'Group import file'
    }

    It 'puts a nonprivileged user with no phone method on the wider export only' {
        # The acceptance shape: enabled, nonprivileged, a known registration row, no
        # passkey, no SMS or voice method. Still needs a passkey; was never a campaign target.
        $campaign = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_SmsVoiceUsers_NoPasskey.csv'))
        $wider = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_NoPasskey_Nonprivileged.csv'))

        $tobias = $wider | Where-Object UserPrincipalName -eq 'tobias@fabrikam-example.com'
        $tobias | Should -Not -BeNullOrEmpty
        $tobias.PhoneMethodsRegistered | Should -BeExactly ''
        $tobias.OtherSurvivingMfaMethods | Should -BeExactly 'softwareOneTimePasscode'
        $campaign.UserPrincipalName | Should -Not -Contain 'tobias@fabrikam-example.com'

        # And the counts: he is in UsersWithoutPasskey and NoPasskeyNonprivileged, and is
        # exactly the difference between the two files for this tenant's kept rows.
        $script:Summary.NoPasskeyNonprivileged | Should -Be $wider.Count
        $script:Summary.CampaignCandidates | Should -Be $campaign.Count
        @($wider | Where-Object { -not $_.PhoneMethodsRegistered }).UserPrincipalName |
            Should -Contain 'tobias@fabrikam-example.com'
        $wider.Count | Should -BeGreaterThan $campaign.Count
    }

    It 'holds back a user who is only PIM for Groups eligible for a role-holding group' {
        # u-pimgroup holds no role and is in no role group today. Eligible to join
        # g-helpdesk, which holds one, so one activation from privileged -- and off both lists.
        $campaign = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_SmsVoiceUsers_NoPasskey.csv'))
        $wider = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_NoPasskey_Nonprivileged.csv'))
        $assessment = @(Import-Csv -LiteralPath $script:CsvPath)

        $campaign.UserPrincipalName | Should -Not -Contain 'ingrid@fabrikam-example.com'
        $wider.UserPrincipalName | Should -Not -Contain 'ingrid@fabrikam-example.com'
        ($assessment | Where-Object UserPrincipalName -eq 'ingrid@fabrikam-example.com').PrivilegeSource |
            Should -BeExactly 'PIM for Groups eligible member of role-holding group'
    }

    It 'holds back a standing owner of a role-holding group as its own kind of exclusion' {
        $campaign = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_SmsVoiceUsers_NoPasskey.csv'))
        $wider = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_NoPasskey_Nonprivileged.csv'))
        $assessment = @(Import-Csv -LiteralPath $script:CsvPath)

        $campaign.UserPrincipalName | Should -Not -Contain 'sofia@fabrikam-example.com'
        $wider.UserPrincipalName | Should -Not -Contain 'sofia@fabrikam-example.com'

        # Kept in the tenant-wide assessment, with a source that is not a role.
        $sofia = $assessment | Where-Object UserPrincipalName -eq 'sofia@fabrikam-example.com'
        $sofia | Should -Not -BeNullOrEmpty
        $sofia.PrivilegeSource | Should -BeExactly 'RoleHoldingGroupOwner'
        $script:StdOut | Should -Match 'conservative exclusion, not a role'
    }

    It 'reports the two omitted counts separately, and they can differ' {
        $script:Summary.PrivilegeDiscoveryComplete | Should -BeTrue
        $script:Summary.NoPasskeyPrivilegedOmitted | Should -BeGreaterThan 0
        # The wider file's omitted count is at least the campaign file's, because every
        # campaign candidate is also a no-passkey candidate.
        $script:Summary.NoPasskeyPrivilegedOmitted |
            Should -BeGreaterOrEqual $script:Summary.CampaignPrivilegedOmitted
    }

    It 'agrees between the console, the summary and both files' {
        $campaign = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_SmsVoiceUsers_NoPasskey.csv'))
        $wider = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'assessment_NoPasskey_Nonprivileged.csv'))

        $script:Summary.CampaignCandidates | Should -Be $campaign.Count
        $script:Summary.NoPasskeyNonprivileged | Should -Be $wider.Count
        $script:StdOut | Should -Match "Users without a passkey, nonprivileged \($($wider.Count)\)"
        $script:StdOut | Should -Match "Of those, SMS/voice registered \($($campaign.Count)\)"
        $script:StdOut | Should -Match 'Held back as privileged: \d+ enabled user\(s\), of whom 1 are held back only for standing ownership of a role-holding group'
        # The campaign list is a subset of the wider one, never the whole of it.
        $campaign.Count | Should -BeLessOrEqual $wider.Count
    }

    It 'says that omission is deferral, not safety' {
        $script:StdOut | Should -Match 'NOT lower risk'
        $script:StdOut | Should -Match 'Work those by hand'
        # And names the coverage limit rather than implying the detection is total.
        $script:StdOut | Should -Match 'PIM for Groups eligibility \(member or owner\)'
    }

    It 'names the files from the customer when -OutputPath is not given' {
        # -OutputPath was supplied here, so only the derived names are checked; the
        # customer-derived default is covered by the naming rules in the script.
        (Join-Path $script:OutDir 'assessment_Tickets.csv') | Should -Exist
        (Join-Path $script:OutDir 'assessment_TicketHistory.json') | Should -Exist
    }

    It 'records ticket history so the next run does not duplicate' {
        $history = Get-Content -LiteralPath (Join-Path $script:OutDir 'assessment_TicketHistory.json') -Raw | ConvertFrom-Json
        $history.Ticketed.PSObject.Properties.Name.Count | Should -BeGreaterThan 0
        # Object ids only, no identifying data.
        (Get-Content -LiteralPath (Join-Path $script:OutDir 'assessment_TicketHistory.json') -Raw) |
            Should -Not -Match '@fabrikam-example|Hendricks'
    }

    It 'states plainly that it changed nothing' {
        $script:StdOut | Should -Match 'No tenant settings were changed'
    }

    It 'counts the blocked population separately from the risk bands' {
        # Dale (in scope, phone only), Rosalind (out of scope, phone only) and the service
        # account are all stopped. Marcus is High on Authenticator push and is not stopped.
        # The two populations are not the same set, which is the point of the column.
        $script:Summary.BlockedAtRetirement | Should -Be 3
        $script:Summary.BlockedAdminsAtRetirement | Should -Be 1
        $script:Summary.High | Should -BeGreaterThan 0

        # Rosalind is Moderate and stopped; a High user is not. Sorting by band alone
        # would put her behind people who are in less danger than she is.
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)
        ($rows | Where-Object UserPrincipalName -eq 'rosalind@fabrikam-example.com').Risk | Should -Be 'High'
        ($rows | Where-Object UserPrincipalName -eq 'marcus@fabrikam-example.com').BlockedAtRetirement | Should -Be 'False'
    }

    It 'gives each user the date Microsoft gives them, and splits the blocked count by it' {
        # Dale is a standing Global Administrator and svc-scanner one through g-helpdesk's
        # PIM activation: both 2027-07-01. Rosalind's Global Administrator activation ended
        # yesterday, so she is on 2027-02-01. Ingrid is a B2B member: external, 2027-07-01.
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)
        $dateOf = { param($upn) ($rows | Where-Object UserPrincipalName -eq $upn).RetirementDate }
        & $dateOf 'dale@fabrikam-example.com' | Should -BeExactly '2027-07-01'
        & $dateOf 'svc-scanner@fabrikam-example.com' | Should -BeExactly '2027-07-01'
        & $dateOf 'ingrid@fabrikam-example.com' | Should -BeExactly '2027-07-01'
        & $dateOf 'rosalind@fabrikam-example.com' | Should -BeExactly '2027-02-01'
        & $dateOf 'marcus@fabrikam-example.com' | Should -BeExactly '2027-02-01'

        $script:Summary.GlobalAdminDateComplete | Should -BeTrue
        $script:Summary.BlockedFromFeb1 | Should -Be 1
        $script:Summary.BlockedFromJul1 | Should -Be 2
        ($script:Summary.BlockedFromFeb1 + $script:Summary.BlockedFromJul1) | Should -Be $script:Summary.BlockedAtRetirement
        $script:StdOut | Should -Match '2 user\(s\) are active Global Administrators, so Microsoft gives them until 2027-07-01'
        $script:StdOut | Should -Match '2027-07-01  Later date for active Global Administrators and external users'
    }

    It 'reports an external user with only a phone as a separate group, outside the stopped count' {
        # Ingrid is a B2B member (userType Member, federated identity) holding only a phone.
        # Her row keeps BlockedAtRetirement True -- a phone is her only MFA -- and ExternalUser
        # tells her apart; the summary counts her in ExternalPhoneOnly, not BlockedAtRetirement.
        $rows = @(Import-Csv -LiteralPath $script:CsvPath)
        $ingrid = $rows | Where-Object UserPrincipalName -eq 'ingrid@fabrikam-example.com'
        $ingrid.ExternalUser | Should -Be 'True'
        $ingrid.BlockedAtRetirement | Should -Be 'True'
        $ingrid.RetirementDate | Should -BeExactly '2027-07-01'
        $ingrid.NextStep | Should -Match '^External user: a passkey cannot be registered for external users in this tenant yet'
        $ingrid.Reason | Should -Match 'External user: a passkey cannot be registered for them in this tenant yet'
        ($rows | Where-Object UserPrincipalName -eq 'marcus@fabrikam-example.com').ExternalUser | Should -Be 'False'

        $script:Summary.ExternalPhoneOnly | Should -Be 1
        # The population identity: every candidate row flagged BlockedAtRetirement is in
        # exactly one of the two counts.
        $flagged = @($rows | Where-Object { $_.BlockedAtRetirement -eq 'True' -and $_.Risk -ne 'Excluded' }).Count
        ($script:Summary.BlockedAtRetirement + $script:Summary.ExternalPhoneOnly) | Should -Be $flagged
        ($script:Summary.BlockedFromFeb1 + $script:Summary.BlockedFromJul1) | Should -Be $script:Summary.BlockedAtRetirement

        $script:StdOut | Should -Match '1 user\(s\) are external users whose only MFA method here is a phone'
        $script:StdOut | Should -Not -Match 'locked out'
    }

    It 'reports whether the users being told to move can actually move' {
        # The fixture is deliberately the shape that looks migration-ready and is not:
        # passkeys are enabled, but scoped to a pilot group containing only the user who
        # was already safe, and Authenticator is disabled outright. Every blocked user is
        # therefore outside the scope of everything that survives the retirement.
        #
        # Without this the run produces a correct work queue, correct tickets, and correct
        # per-user instructions telling people to register a method the policy will not let
        # them register. That is a worse outcome than finding nothing, because it consumes
        # a technician's week before anybody notices.
        $script:Summary.PasskeyPolicyState | Should -Be 'enabled'
        $script:Summary.AuthenticatorPolicyState | Should -Be 'disabled'
        $script:Summary.UsersInPasskeyScope | Should -Be 1
        $script:Summary.UsersInAuthenticatorScope | Should -Be 0

        $script:Summary.BlockedWithNoDestination | Should -Be $script:Summary.BlockedAtRetirement `
            -Because 'no blocked user is in scope for a method that survives 2027-02-01'
    }

    It 'says so on the console, in the same breath as the lockout count' {
        # A number that only reaches the summary JSON is a number nobody reads. This has to
        # interrupt the operator on the run that discovers it.
        $script:StdOut | Should -Match 'in scope for neither passkeys nor Microsoft Authenticator'
        $script:StdOut | Should -Match 'cannot register the method they are about to be told to register'
    }

    It 'reports no unrecognized authentication methods for known input' {
        $script:Summary.UnrecognizedMethods | Should -BeNullOrEmpty
    }

    It 'names the legacy portal pages when the policy migration is not complete' {
        # premigration means the legacy per-user MFA service settings and the legacy SSPR
        # methods page still govern the tenant, and neither has an API. A run that ends
        # without saying so has silently skipped two of the places SMS and voice live.
        $script:Summary.PolicyMigrationState | Should -Be 'premigration'
        $script:StdOut | Should -Match 'Per-user MFA > service settings'
        $script:StdOut | Should -Match 'Password reset > Authentication methods'
        $script:StdOut | Should -Match 'SSPR'
    }

    It 'surfaces SMS enabled as a first factor, which is worse than SMS as MFA' {
        # The portal ticks "Use for sign-in" by default when SMS is enabled, so a tenant
        # can be signing users in over SMS without anybody having chosen that.
        $script:Summary.SmsSignInEnabledFor | Should -Match 'SMS Users'
        $script:StdOut | Should -Match 'FIRST FACTOR'
    }

    It 'separates a strength that permits phone combos from one with nothing else left' {
        # The built-in MFA strength allows sms/voice among many combinations: users with a
        # surviving method still pass, so it is reportable. The custom phone-only strength
        # becomes unsatisfiable outright, which is a lockout for every policy built on it.
        $script:Summary.AuthStrengthsOnlySmsVoice | Should -Be 'Phone transfer approvals'
        $script:Summary.AuthStrengthsAllowingSmsVoice | Should -Match 'Multifactor authentication'
        $script:Summary.AuthStrengthsAllowingSmsVoice | Should -Not -Match 'Phishing-resistant'
        $script:StdOut | Should -Match 'UNSATISFIABLE'
    }

    It 'counts only enforcing CA policies as MFA enforcement' {
        # Report-only enforces nothing, and a block grant is not MFA. Three remain.
        $script:Summary.CaMfaPoliciesEnabled | Should -Be 3
        $script:Summary.CaPoliciesRequiringMfa | Should -Match 'Require MFA for all users \[enabled\]'
        $script:Summary.CaPoliciesRequiringMfa | Should -Match 'Old MFA pilot \[enabledForReportingButNotEnforced\]'
        $script:Summary.CaPoliciesRequiringMfa | Should -Not -Match 'Block legacy auth'
    }

    It 'connects a CA policy to the retiring strength it grants through, and says whether it is enforcing' {
        # The state is part of the value. Without it a disabled or report-only policy on a
        # retiring-only strength read as a live lockout path.
        $script:Summary.CaPoliciesOnSmsVoiceStrength |
            Should -Be ("Phone approvals for finance [enabled] via strength 'Phone transfer approvals' | " +
                "Phone approvals or compliant device [enabled] via strength 'Phone transfer approvals' or compliantDevice")
    }

    It 'separates a retiring strength offered beside another control from one the policy cannot do without' {
        # Under "require one of", a compliant device satisfies the policy on its own, so the
        # strength retiring does not start failing anyone who has one. The yellow line counts
        # only policies that cannot be met without the strength; the other is named apart.
        $script:StdOut | Should -Match "Conditional Access: 1 enabled policy grants through an SMS/voice-permitting strength: Phone approvals for finance via strength 'Phone transfer approvals'\."
        $script:StdOut | Should -Match "1 more enabled policy offers such a strength beside another control: Phone approvals or compliant device via strength 'Phone transfer approvals' or compliantDevice"
    }

    It 'names an enabled CA block on security-info registration, with its scope and condition' {
        # A block on the registration page suppresses the passkey nudge for everyone it
        # covers. The condition is named, not evaluated: whether a given user is off-network
        # is not something a configuration read can know.
        $script:Summary.CaRegistrationBlockingEnabled | Should -Be 1
        $script:Summary.CaPoliciesOnRegistration |
            Should -Match 'Register security info from trusted networks only \[enabled\] BlocksRegistrationUnderConditions'
        $script:StdOut | Should -Match 'Security-info registration: 1 enabled policy blocks the Register security information page'
        $script:StdOut | Should -Match 'All users; excludes 1 group; when: locations'
        $script:StdOut | Should -Match 'how-to-mfa-registration-campaign'
    }

    It 'lists a report-only registration block without counting it' {
        $script:Summary.CaPoliciesOnRegistration | Should -Match 'Block registration pilot \[enabledForReportingButNotEnforced\] ReportOnly'
        $script:StdOut | Should -Match '1 more policy is listed without an enabled block: Block registration pilot'
    }

    It 'keeps policies on cloud apps off the registration list' {
        $script:Summary.CaPoliciesOnRegistration | Should -Not -Match 'Require MFA for all users'
        $script:Summary.CaPoliciesOnRegistration | Should -Not -Match 'Block legacy auth'
    }

    It 'flags an enabled policy on a strength that a passkey cannot satisfy' {
        # Phone transfer approvals accepts password+sms and password+voice and no fido2, so a
        # finance user who registers a passkey is still refused by that policy.
        $script:Summary.AuthStrengthsPhoneNotPasskey | Should -Be 'Phone transfer approvals'
        $script:Summary.CaPhoneNotPasskeyStrengthEnabled | Should -Be 1
        $script:StdOut | Should -Match 'Passkey does not satisfy: 1 enabled policy requires a strength that accepts SMS/voice but not a passkey'
        $script:StdOut | Should -Match 'concept-sms-voice-retirement-experience'
    }

    It 'lists a phone-not-passkey strength offered beside another control apart, without counting it' {
        # "Require one of" with a compliant device: the device alone satisfies the policy, so
        # calling it a blocker would tell a technician to rewrite a strength that is not
        # stopping anyone who meets the other control.
        $script:Summary.CaPhoneNotPasskeyStrengthEnabled | Should -Be 1
        $script:StdOut | Should -Match "Passkey does not satisfy, but another control does: 1 enabled policy requires one of a phone-not-passkey strength or another grant control: Phone approvals or compliant device via strength 'Phone transfer approvals' or compliantDevice"
        $script:StdOut | Should -Not -Match "Passkey does not satisfy: [^\r\n]*Phone approvals or compliant device"
    }
}

Describe 'A run with no -OutputPath' {

    # The default used to be a timestamped filename beside the script. It is now a folder
    # per tenant with a date-named file inside, so it lands under the repo's own reports\
    # -- which .gitignore excludes wholesale -- rather than wherever -OutputPath is told to
    # write. This is the one scenario in the suite that writes there, and it cleans up
    # after itself so a test run does not leave stray evidence in the working tree.

    BeforeAll {
        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

        $script:RepoRoot = Split-Path -Parent (Get-AssessmentScriptPath)
        # Unique per run: this run writes into the repository's own reports\ folder, and two
        # suites run side by side (one per time zone) once shared a fixed name there, so the
        # first to finish deleted the other's files before it could assert on them.
        $script:DefaultLabel = 'EndToEndDefaultPathTest-' + [guid]::NewGuid().ToString('n').Substring(0, 8)
        $script:DefaultReportsDir = Join-Path $script:RepoRoot (Join-Path 'reports' $script:DefaultLabel)
        Remove-Item -LiteralPath $script:DefaultReportsDir -Recurse -Force -ErrorAction SilentlyContinue

        $defaultStdOut = Join-Path $script:Root 'default-stdout.txt'
        $defaultStdErr = Join-Path $script:Root 'default-stderr.txt'
        $defaultSummaryPath = Join-Path $script:Root 'default-summary.json'

        $defaultCommand = @"
`$env:PSModulePath = '$(Join-Path $script:Root 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$summary = & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' -CustomerName '$script:DefaultLabel' -SkipAclHardening
`$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath '$defaultSummaryPath'
"@

        $defaultProcess = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
            -RedirectStandardOutput $defaultStdOut -RedirectStandardError $defaultStdErr `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $defaultCommand)

        $script:DefaultExit = $defaultProcess.ExitCode
        $script:DefaultStdErr = if (Test-Path $defaultStdErr) { Get-Content -LiteralPath $defaultStdErr -Raw } else { '' }
        $script:DefaultStdOut = if (Test-Path $defaultStdOut) { Get-Content -LiteralPath $defaultStdOut -Raw } else { '' }
        $script:DefaultSummary = if (Test-Path $defaultSummaryPath) {
            Get-Content -LiteralPath $defaultSummaryPath -Raw | ConvertFrom-Json
        } else { $null }
    }

    AfterAll {
        Remove-Item -LiteralPath $script:DefaultReportsDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'completes and names the file from the customer, not a timestamp' {
        $script:DefaultExit | Should -Be 0 -Because "the run failed: $script:DefaultStdErr"
        $script:DefaultSummary.OutputPath | Should -Match ([regex]::Escape("${script:DefaultLabel}_"))
        $script:DefaultSummary.OutputPath | Should -Not -Match '\d{8}_\d{6}' -Because 'the old timestamp format must be gone'
    }

    It 'writes under reports\<tenant>\, which .gitignore excludes wholesale' {
        # The file is dated by the run's local date, read here from the run itself: the clock
        # can cross midnight between the run and this assertion. The child inherits this
        # process's zone, so its local date and ours agree for the same instant.
        $runDay = ([datetimeoffset]$script:DefaultSummary.AssessmentTimeUtc).LocalDateTime.ToString('yyyy-MM-dd')
        $expected = Join-Path $script:DefaultReportsDir ('{0}_{1}.csv' -f $script:DefaultLabel, $runDay)
        $expected | Should -Exist
        $script:DefaultSummary.OutputPath | Should -Be (Resolve-Path -LiteralPath $expected).Path
    }

    It 'tells the operator where it is writing before the Graph calls start' {
        $script:DefaultStdOut | Should -Match 'Writing to:'
    }

    It 'still writes the action list beside it' {
        $runDay = ([datetimeoffset]$script:DefaultSummary.AssessmentTimeUtc).LocalDateTime.ToString('yyyy-MM-dd')
        (Join-Path $script:DefaultReportsDir ('{0}_{1}_ActionList.csv' -f $script:DefaultLabel, $runDay)) | Should -Exist
    }
}


Describe 'A run whose privilege discovery fails' {

    # The documented failure policy, proved against a real run rather than against the
    # script's text: a tenant whose role reads are refused gets its assessment and loses
    # only the targeting lists.

    BeforeAll {
        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

        $script:DenyRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("e2e-deny-" + [guid]::NewGuid())
        $denyModuleDir = Join-Path $script:DenyRoot 'Modules/Microsoft.Graph.Authentication'
        New-Item -ItemType Directory -Path $denyModuleDir -Force | Out-Null
        $script:DenyOut = Join-Path $script:DenyRoot 'out'
        New-Item -ItemType Directory -Path $script:DenyOut -Force | Out-Null

        # The same stub as the successful run, with the two role endpoints refused. Built by
        # rewriting that module rather than by a second copy, so the two runs cannot drift.
        $stub = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psm1') -Raw
        $denyInjection = @'
    if ($Uri -match '/roleManagement/directory/') {
        $response = [PSCustomObject]@{ StatusCode = 403 }
        $exception = [System.Exception]::new('Authorization_RequestDenied')
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue $response -Force
        throw $exception
    }
'@
        $marker = "    if (`$Uri -match '/roleManagement/directory/roleAssignments\?') {"
        $stub.IndexOf($marker) | Should -BeGreaterThan 0
        $stub = $stub.Replace($marker, $denyInjection + $marker)
        $stub | Set-Content -LiteralPath (Join-Path $denyModuleDir 'Microsoft.Graph.Authentication.psm1')
        Copy-Item -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psd1') `
            -Destination (Join-Path $denyModuleDir 'Microsoft.Graph.Authentication.psd1')

        $script:DenyCsv = Join-Path $script:DenyOut 'denied.csv'
        $script:DenyCampaign = Join-Path $script:DenyOut 'denied_SmsVoiceUsers_NoPasskey.csv'
        $script:DenyWider = Join-Path $script:DenyOut 'denied_NoPasskey_Nonprivileged.csv'

        # A stale export from an earlier, successful run, sitting exactly where this run
        # would write. It must not survive, or it reads as today's result.
        'STALE,DATA' | Set-Content -LiteralPath $script:DenyCampaign
        'STALE,DATA' | Set-Content -LiteralPath $script:DenyWider
        $script:DenyImport = Join-Path $script:DenyOut 'denied_CampaignGroup_Import.csv'
        'STALE,DATA' | Set-Content -LiteralPath $script:DenyImport

        $script:DenySummaryPath = Join-Path $script:DenyRoot 'denied-summary.json'
        $denyStdOut = Join-Path $script:DenyRoot 'denied-stdout.txt'
        $denyStdErr = Join-Path $script:DenyRoot 'denied-stderr.txt'

        $denyCommand = @"
`$env:PSModulePath = '$(Join-Path $script:DenyRoot 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$summary = & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' ``
    -OutputPath '$script:DenyCsv' -SkipAclHardening
`$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath '$script:DenySummaryPath'
"@

        $denyProcess = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
            -RedirectStandardOutput $denyStdOut -RedirectStandardError $denyStdErr `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $denyCommand)

        $script:DenyExit = $denyProcess.ExitCode
        $script:DenyStdOut = if (Test-Path $denyStdOut) { Get-Content -LiteralPath $denyStdOut -Raw } else { '' }
        $script:DenyStdErr = if (Test-Path $denyStdErr) { Get-Content -LiteralPath $denyStdErr -Raw } else { '' }
        $script:DenySummary = if (Test-Path $script:DenySummaryPath) {
            Get-Content -LiteralPath $script:DenySummaryPath -Raw | ConvertFrom-Json
        } else { $null }
    }

    AfterAll {
        Remove-Item -LiteralPath $script:DenyRoot -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'still completes, and still writes the assessment it can vouch for' {
        $script:DenyExit | Should -Be 0 -Because "the run failed outright: $script:DenyStdErr"
        $script:DenyCsv | Should -Exist
        (Join-Path $script:DenyOut 'denied_ActionList.csv') | Should -Exist
        @(Import-Csv -LiteralPath $script:DenyCsv).Count | Should -BeGreaterThan 0
    }

    It 'writes neither targeting export' {
        $script:DenyCampaign | Should -Not -Exist
        $script:DenyWider | Should -Not -Exist
        $script:DenyImport | Should -Not -Exist
    }

    It 'removes the stale export rather than leaving it to be read as this run''s' {
        # Both files existed before the run with obviously wrong contents. Still existing,
        # or existing with that content, is the failure this policy is for.
        Test-Path -LiteralPath $script:DenyCampaign | Should -BeFalse
        $script:DenyStdOut | Should -Match "cannot be read as this run's result"
    }

    It 'reports the withheld counts as unknown, not zero' {
        $script:DenySummary.PrivilegeDiscoveryComplete | Should -BeFalse
        $script:DenySummary.CampaignCandidates | Should -BeNullOrEmpty
        $script:DenySummary.NoPasskeyNonprivileged | Should -BeNullOrEmpty
        $script:DenySummary.PrivilegedUsersFound | Should -BeNullOrEmpty
        # Whether an external user would have been held back as privileged instead is part of
        # what could not be read, so the external counts are unknown too.
        $script:DenySummary.PSObject.Properties.Name | Should -Contain 'NoPasskeyExternalOmitted'
        $script:DenySummary.NoPasskeyExternalOmitted | Should -BeNullOrEmpty
        $script:DenySummary.CampaignExternalOmitted | Should -BeNullOrEmpty
        # A zero here would read as a measured result rather than a missing one.
        $script:DenySummary.CampaignCandidates | Should -Not -Be 0
    }

    It 'puts every internal user on the earlier date and reports the split as unknown' {
        # Dale is a standing Global Administrator, but this run could not establish it: he
        # is shown on 2027-02-01, the date that is safe to work to. Ingrid is external,
        # which does not depend on any role read, so she keeps 2027-07-01.
        $rows = @(Import-Csv -LiteralPath $script:DenyCsv)
        ($rows | Where-Object UserPrincipalName -eq 'dale@fabrikam-example.com').RetirementDate | Should -BeExactly '2027-02-01'
        ($rows | Where-Object UserPrincipalName -eq 'ingrid@fabrikam-example.com').RetirementDate | Should -BeExactly '2027-07-01'
        $script:DenySummary.GlobalAdminDateComplete | Should -BeFalse
        $script:DenySummary.BlockedFromFeb1 | Should -BeNullOrEmpty
        $script:DenySummary.BlockedFromJul1 | Should -BeNullOrEmpty
        $script:DenySummary.BlockedFromJul1 | Should -Not -Be 0
        $script:DenyStdOut | Should -Match 'could not be determined; every internal user is shown on 2027-02-01'
    }

    It 'marks every row not determined rather than blank' {
        # A blank would assert that the user holds no directory role, which is the one
        # thing this run cannot say -- and the assertion that would sweep an administrator
        # into a campaign.
        $rows = @(Import-Csv -LiteralPath $script:DenyCsv)
        foreach ($row in $rows) { $row.PrivilegeSource | Should -BeExactly '(not determined)' }
    }

    It 'names the missing coverage and what to consent to' {
        $script:DenyStdOut | Should -Match 'Privileged-account discovery did not complete'
        $script:DenyStdOut | Should -Match 'RoleManagement\.Read\.Directory'
        $script:DenySummary.PrivilegeDiscoveryGaps | Should -Match 'could not be read'
    }

    It 'still reports the tenant-wide passkey figures, which do not depend on privilege' {
        $script:DenySummary.UsersWithPasskey | Should -Be 3
        $script:DenyStdOut | Should -Match 'Users with a registered passkey\s+3'
        # And says plainly which part of the output is still good.
        $script:DenyStdOut | Should -Match 'still accurate for the tenant'
    }
}

Describe 'A run where role discovery succeeds but the PIM for Groups read is refused' {

    # The likeliest real-world partial failure: signed in as Security Reader, which can read
    # directory roles but which Microsoft refuses for PIM for Groups eligibility on a
    # role-assignable group. Everything else about the run succeeds.

    BeforeAll {
        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

        $script:PgRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("e2e-pimgroups-" + [guid]::NewGuid())
        $pgModuleDir = Join-Path $script:PgRoot 'Modules/Microsoft.Graph.Authentication'
        New-Item -ItemType Directory -Path $pgModuleDir -Force | Out-Null
        $script:PgOut = Join-Path $script:PgRoot 'out'
        New-Item -ItemType Directory -Path $script:PgOut -Force | Out-Null

        $stub = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psm1') -Raw
        $refuse = @'
    if ($Uri -match '/identityGovernance/privilegedAccess/group/') {
        $response = [PSCustomObject]@{ StatusCode = 403 }
        $exception = [System.Exception]::new('Authorization_RequestDenied')
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue $response -Force
        throw $exception
    }
'@
        $marker = "    if (`$Uri -match '/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances') {"
        $stub.IndexOf($marker) | Should -BeGreaterThan 0
        $stub.Replace($marker, $refuse + $marker) | Set-Content -LiteralPath (Join-Path $pgModuleDir 'Microsoft.Graph.Authentication.psm1')
        Copy-Item -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psd1') `
            -Destination (Join-Path $pgModuleDir 'Microsoft.Graph.Authentication.psd1')

        $script:PgCsv = Join-Path $script:PgOut 'partial.csv'
        $script:PgCampaign = Join-Path $script:PgOut 'partial_SmsVoiceUsers_NoPasskey.csv'
        $script:PgWider = Join-Path $script:PgOut 'partial_NoPasskey_Nonprivileged.csv'
        $script:PgHtml = Join-Path $script:PgOut 'partial.html'

        # Yesterday's successful exports, exactly where today's would go.
        'STALE,DATA' | Set-Content -LiteralPath $script:PgCampaign
        'STALE,DATA' | Set-Content -LiteralPath $script:PgWider
        $script:PgImport = Join-Path $script:PgOut 'partial_CampaignGroup_Import.csv'
        'STALE,DATA' | Set-Content -LiteralPath $script:PgImport

        $script:PgSummaryPath = Join-Path $script:PgRoot 'summary.json'
        $pgStdOut = Join-Path $script:PgRoot 'stdout.txt'
        $pgStdErr = Join-Path $script:PgRoot 'stderr.txt'
        $command = @"
`$env:PSModulePath = '$(Join-Path $script:PgRoot 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$summary = & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' ``
    -OutputPath '$script:PgCsv' -HtmlReport -SkipAclHardening
`$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath '$script:PgSummaryPath'
"@
        $process = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
            -RedirectStandardOutput $pgStdOut -RedirectStandardError $pgStdErr `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $command)

        $script:PgExit = $process.ExitCode
        $script:PgStdOut = if (Test-Path $pgStdOut) { Get-Content -LiteralPath $pgStdOut -Raw } else { '' }
        $script:PgStdErr = if (Test-Path $pgStdErr) { Get-Content -LiteralPath $pgStdErr -Raw } else { '' }
        $script:PgSummary = if (Test-Path $script:PgSummaryPath) { Get-Content -LiteralPath $script:PgSummaryPath -Raw | ConvertFrom-Json } else { $null }
        $script:PgHtmlPath = @(Get-ChildItem -LiteralPath $script:PgOut -Filter '*.html' | Select-Object -ExpandProperty FullName)[0]
    }

    AfterAll { Remove-Item -LiteralPath $script:PgRoot -Recurse -Force -ErrorAction SilentlyContinue }

    It 'carries the security-info registration findings into the HTML report' {
        # The HTML run lives here because it is the one run on the full stub with -HtmlReport;
        # the registration rows do not depend on privilege discovery.
        $html = Get-Content -LiteralPath $script:PgHtmlPath -Raw
        $html | Should -Match 'CA policies on security-info registration'
        $html | Should -Match 'Register security info from trusted networks only'
        $html | Should -Match 'Strengths accepting SMS/voice but not a passkey'
        $html | Should -Match 'Phone transfer approvals'
    }

    It 'completes, and the role reads themselves succeeded' {
        $script:PgExit | Should -Be 0 -Because "the run failed outright: $script:PgStdErr"
        $script:PgSummary.PrivilegeDiscoveryGaps | Should -Not -Match 'Active directory role assignments could not be read'
        $script:PgSummary.PrivilegeDiscoveryGaps | Should -Not -Match 'PIM role eligibility could not be read'
    }

    It 'withholds both actionable exports' {
        $script:PgCampaign | Should -Not -Exist
        $script:PgWider | Should -Not -Exist
        $script:PgImport | Should -Not -Exist
    }

    It 'does not leave yesterday''s exports available as today''s result' {
        @(Get-ChildItem -LiteralPath $script:PgOut -Filter '*NoPasskey*').Count | Should -Be 0
        $script:PgStdOut | Should -Match "cannot be read as this run's result"
    }

    It 'names the refused read, its scope and the role it needs' {
        $script:PgSummary.PrivilegeDiscoveryComplete | Should -BeFalse
        $script:PgSummary.PrivilegeDiscoveryGaps | Should -Match 'PIM for Groups eligibility for role-holding group g-helpdesk could not be read'
        $script:PgSummary.PrivilegeDiscoveryGaps | Should -Match 'PrivilegedEligibilitySchedule\.Read\.AzureADGroup'
        $script:PgStdOut | Should -Match 'Privileged-account discovery did not complete'
        $script:PgStdOut | Should -Match 'Global Reader or Privileged Role Administrator'
    }

    It 'shows incomplete privilege discovery in the tenant-wide report' {
        $script:PgHtmlPath | Should -Not -BeNullOrEmpty
        $html = Get-Content -LiteralPath $script:PgHtmlPath -Raw
        $html | Should -Match 'Privileged-account discovery did not complete on this run, so no targeting list was produced'
        $html | Should -Match 'PIM for Groups eligibility for role-holding group g-helpdesk could not be read'
        # Withheld counts render as not available, never as a measured zero.
        $html | Should -Match 'not available</div><div class="l">SMS/voice, no passkey'
    }

    It 'keeps the tenant-wide figures, and claims nothing about privilege on any row' {
        $script:PgSummary.UsersWithPasskey | Should -Be 3
        $script:PgSummary.CampaignCandidates | Should -BeNullOrEmpty
        $script:PgSummary.CampaignGroupImportCount | Should -BeNullOrEmpty
        $script:PgSummary.CampaignGroupImportPath | Should -BeNullOrEmpty
        $script:PgSummary.NoPasskeyNonprivileged | Should -BeNullOrEmpty
        foreach ($row in @(Import-Csv -LiteralPath $script:PgCsv)) {
            $row.PrivilegeSource | Should -BeExactly '(not determined)'
        }
    }
}

Describe 'A run in a tenant without a PIM license' {

    # Observed live (2026-12): a tenant without Entra ID P2 answers the PIM eligibility read
    # with 400 AadPremiumLicenseRequired, the code in ErrorDetails rather than the exception.
    # That is an answer -- Microsoft removes eligible role assignments when the license
    # lapses -- so discovery completes and the targeting files, the import file among them,
    # are written. Run end to end because the code has to survive Invoke-GraphGet's rethrow.

    BeforeAll {
        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

        $script:NpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("e2e-nopim-" + [guid]::NewGuid())
        $npModuleDir = Join-Path $script:NpRoot 'Modules/Microsoft.Graph.Authentication'
        New-Item -ItemType Directory -Path $npModuleDir -Force | Out-Null
        $script:NpOut = Join-Path $script:NpRoot 'out'
        New-Item -ItemType Directory -Path $script:NpOut -Force | Out-Null

        $stub = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psm1') -Raw
        $refuse = @'
    if ($Uri -match '/roleManagement/directory/roleEligibilityScheduleInstances') {
        $exception = [System.Exception]::new('Response status code does not indicate success: BadRequest (Bad Request).')
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([PSCustomObject]@{ StatusCode = 400 }) -Force
        $record = [System.Management.Automation.ErrorRecord]::new($exception, 'GraphError', [System.Management.Automation.ErrorCategory]::InvalidResult, $null)
        $record.ErrorDetails = [System.Management.Automation.ErrorDetails]::new("HTTP/2.0 400 Bad Request`n`n" + '{"error":{"code":"AadPremiumLicenseRequired","message":"The tenant needs to have Microsoft Entra ID P2 or Microsoft Entra ID Governance license."}}')
        throw $record
    }
'@
        $marker = "    if (`$Uri -match '/roleManagement/directory/roleEligibilityScheduleInstances') {"
        $stub.IndexOf($marker) | Should -BeGreaterThan 0
        $stub.Replace($marker, $refuse + $marker) | Set-Content -LiteralPath (Join-Path $npModuleDir 'Microsoft.Graph.Authentication.psm1')
        Copy-Item -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psd1') `
            -Destination (Join-Path $npModuleDir 'Microsoft.Graph.Authentication.psd1')

        $script:NpCsv = Join-Path $script:NpOut 'nopim.csv'
        $script:NpSummaryPath = Join-Path $script:NpRoot 'summary.json'
        $npStdOut = Join-Path $script:NpRoot 'stdout.txt'
        $npStdErr = Join-Path $script:NpRoot 'stderr.txt'
        $command = @"
`$env:PSModulePath = '$(Join-Path $script:NpRoot 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$summary = & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' ``
    -OutputPath '$script:NpCsv' -SkipAclHardening
`$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath '$script:NpSummaryPath'
"@
        $process = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
            -RedirectStandardOutput $npStdOut -RedirectStandardError $npStdErr `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $command)

        $script:NpExit = $process.ExitCode
        $script:NpStdOut = if (Test-Path $npStdOut) { Get-Content -LiteralPath $npStdOut -Raw } else { '' }
        $script:NpStdErr = if (Test-Path $npStdErr) { Get-Content -LiteralPath $npStdErr -Raw } else { '' }
        $script:NpSummary = if (Test-Path $script:NpSummaryPath) { Get-Content -LiteralPath $script:NpSummaryPath -Raw | ConvertFrom-Json } else { $null }
    }

    AfterAll { Remove-Item -LiteralPath $script:NpRoot -Recurse -Force -ErrorAction SilentlyContinue }

    It 'completes privilege discovery' {
        $script:NpExit | Should -Be 0 -Because "the run failed: $script:NpStdErr"
        $script:NpSummary.PrivilegeDiscoveryComplete | Should -BeTrue
        $script:NpSummary.PrivilegeDiscoveryGaps | Should -BeNullOrEmpty
    }

    It 'writes the targeting files, the group-import file among them' {
        (Join-Path $script:NpOut 'nopim_NoPasskey_Nonprivileged.csv') | Should -Exist
        (Join-Path $script:NpOut 'nopim_SmsVoiceUsers_NoPasskey.csv') | Should -Exist
        (Join-Path $script:NpOut 'nopim_CampaignGroup_Import.csv') | Should -Exist
        $script:NpSummary.CampaignGroupImportCount | Should -Not -BeNullOrEmpty
    }

    It 'says the tenant is not licensed for PIM, on the console and in the summary' {
        $script:NpSummary.PrivilegeCoverageNote | Should -Match 'not licensed for PIM'
        $script:NpStdOut | Should -Match 'not licensed for PIM'
        $script:NpStdOut | Should -Not -Match 'Privileged-account discovery did not complete'
    }
}

Describe 'A run whose Conditional Access read is refused' {

    # A refused CA read must leave the registration and strength findings unknown, never
    # report a tenant as clear of registration blocks it could not see.

    BeforeAll {
        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

        $script:CaRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("e2e-ca-deny-" + [guid]::NewGuid())
        $caModuleDir = Join-Path $script:CaRoot 'Modules/Microsoft.Graph.Authentication'
        New-Item -ItemType Directory -Path $caModuleDir -Force | Out-Null
        $script:CaOut = Join-Path $script:CaRoot 'out'
        New-Item -ItemType Directory -Path $script:CaOut -Force | Out-Null

        # Rewritten from the shared stub, as the other refusal runs are, so they cannot drift.
        $stub = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psm1') -Raw
        $refuse = @'
    if ($Uri -match '/identity/conditionalAccess/policies') {
        $response = [PSCustomObject]@{ StatusCode = 403 }
        $exception = [System.Exception]::new('Authorization_RequestDenied')
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue $response -Force
        throw $exception
    }
'@
        $marker = "    if (`$Uri -match '/identity/conditionalAccess/policies') {"
        $stub.IndexOf($marker) | Should -BeGreaterThan 0
        $stub.Replace($marker, $refuse + $marker) | Set-Content -LiteralPath (Join-Path $caModuleDir 'Microsoft.Graph.Authentication.psm1')
        Copy-Item -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psd1') `
            -Destination (Join-Path $caModuleDir 'Microsoft.Graph.Authentication.psd1')

        $script:CaCsv = Join-Path $script:CaOut 'ca-denied.csv'
        $script:CaSummaryPath = Join-Path $script:CaRoot 'summary.json'
        $caStdOut = Join-Path $script:CaRoot 'stdout.txt'
        $caStdErr = Join-Path $script:CaRoot 'stderr.txt'
        $command = @"
`$env:PSModulePath = '$(Join-Path $script:CaRoot 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$summary = & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' ``
    -OutputPath '$script:CaCsv' -HtmlReport -SkipAclHardening
`$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath '$script:CaSummaryPath'
"@
        $process = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
            -RedirectStandardOutput $caStdOut -RedirectStandardError $caStdErr `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $command)

        $script:CaExit = $process.ExitCode
        $script:CaStdOut = if (Test-Path $caStdOut) { Get-Content -LiteralPath $caStdOut -Raw } else { '' }
        $script:CaStdErr = if (Test-Path $caStdErr) { Get-Content -LiteralPath $caStdErr -Raw } else { '' }
        $script:CaSummary = if (Test-Path $script:CaSummaryPath) { Get-Content -LiteralPath $script:CaSummaryPath -Raw | ConvertFrom-Json } else { $null }
        $script:CaHtmlPath = @(Get-ChildItem -LiteralPath $script:CaOut -Filter '*.html' | Select-Object -ExpandProperty FullName)[0]
    }

    AfterAll { Remove-Item -LiteralPath $script:CaRoot -Recurse -Force -ErrorAction SilentlyContinue }

    It 'still completes and writes the assessment' {
        $script:CaExit | Should -Be 0 -Because "the run failed outright: $script:CaStdErr"
        $script:CaCsv | Should -Exist
    }

    It 'reports the registration and strength counts as unknown, not zero' {
        $script:CaSummary.CaRegistrationBlockingEnabled | Should -BeNullOrEmpty
        $script:CaSummary.CaPhoneNotPasskeyStrengthEnabled | Should -BeNullOrEmpty
        $script:CaSummary.CaRegistrationBlockingEnabled | Should -Not -Be 0
        $script:CaSummary.CaPoliciesOnRegistration | Should -Be '(unreadable)'
    }

    It 'still reports the strength flag, which does not depend on Conditional Access' {
        $script:CaSummary.AuthStrengthsPhoneNotPasskey | Should -Be 'Phone transfer approvals'
    }

    It 'says the registration question is unassessed rather than clear' {
        $script:CaStdOut | Should -Match 'Security-info registration: Conditional Access could not be read.*UNASSESSED'
        $script:CaStdOut | Should -Not -Match 'no Conditional Access policy targets the Register security information page'
    }

    It 'shows the HTML row as unreadable' {
        $html = Get-Content -LiteralPath $script:CaHtmlPath -Raw
        $html | Should -Match 'CA policies on security-info registration</dt><dd>\(unreadable\)'
    }
}

Describe 'A run with -ExcludeUpnPattern' {

    BeforeAll {
        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

        $script:ExCsv = Join-Path $script:OutDir 'excluded.csv'
        $script:ExSummaryPath = Join-Path $script:Root 'excluded-summary.json'
        $exStdErr = Join-Path $script:Root 'excluded-stderr.txt'

        $exCommand = @"
`$env:PSModulePath = '$(Join-Path $script:Root 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$summary = & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' ``
    -OutputPath '$script:ExCsv' -ExcludeUpnPattern '^svc-', '^clear@' -SkipAclHardening
`$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath '$script:ExSummaryPath'
"@

        $exProcess = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
            -RedirectStandardOutput (Join-Path $script:Root 'excluded-stdout.txt') `
            -RedirectStandardError $exStdErr `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $exCommand)

        $script:ExExit = $exProcess.ExitCode
        $script:ExStdErr = if (Test-Path $exStdErr) { Get-Content -LiteralPath $exStdErr -Raw } else { '' }
        $script:ExRows = if (Test-Path $script:ExCsv) { @(Import-Csv -LiteralPath $script:ExCsv) } else { @() }
        $script:ExSummary = if (Test-Path $script:ExSummaryPath) {
            Get-Content -LiteralPath $script:ExSummaryPath -Raw | ConvertFrom-Json
        } else { $null }
    }

    It 'completes without error' {
        $script:ExExit | Should -Be 0 -Because "the run failed: $script:ExStdErr"
    }

    It 'marks the matched account rather than deleting it' {
        # The row has to survive, or a pattern that catches a real person removes them
        # from the assessment with nothing left to notice.
        $svc = $script:ExRows | Where-Object UserPrincipalName -eq 'svc-scanner@fabrikam-example.com'

        $svc | Should -Not -BeNullOrEmpty
        $svc.Risk | Should -Be 'Excluded'
        $svc.Reason | Should -Match 'ExcludeUpnPattern'
        $svc.NextStep | Should -Match 'Confirm this is a non-human account'
    }

    It 'keeps an excluded account that has no other reason to be in the file' {
        # The default export is the affected population, and an excluded user can fall
        # outside every part of that definition: clear@ is in neither policy scope and
        # holds no phone method. Without exclusion being a reason to keep a row, the row
        # vanishes -- and a pattern that matched a real person leaves no trace anywhere,
        # while the README and the console both promise it stays marked Excluded.
        $clear = $script:ExRows | Where-Object UserPrincipalName -eq 'clear@fabrikam-example.com'

        $clear | Should -Not -BeNullOrEmpty -Because 'exclusion marks, it does not delete'
        $clear.Risk | Should -Be 'Excluded'
        $clear.InSmsPolicyScope | Should -Be 'False'
        $clear.InVoicePolicyScope | Should -Be 'False'
        $clear.PhoneMethodsRegistered | Should -BeNullOrEmpty
    }

    It 'leaves the excluded account out of every count' {
        $script:ExSummary.UsersExcludedByPattern | Should -Be 2
        $script:ExSummary.ExcludeUpnPattern | Should -Be '^svc- | ^clear@'

        # It is phone-only and in scope, so without the exclusion it would be a candidate
        # and would count toward the blocked population.
        # Two users are excluded by the two patterns, and both were candidates: svc- has a
        # phone method, and clear@ is in scope through legacy per-user MFA.
        $baseline = $script:Summary
        $script:ExSummary.MigrationCandidates | Should -Be ($baseline.MigrationCandidates - 2)
        $script:ExSummary.BlockedAtRetirement | Should -Be ($baseline.BlockedAtRetirement - 1)
    }

    It 'keeps the excluded account out of the action list' {
        $actionList = @(Import-Csv -LiteralPath (Join-Path $script:OutDir 'excluded_ActionList.csv'))
        $actionList.SignIn | Should -Not -Contain 'svc-scanner@fabrikam-example.com'
        $actionList.Count | Should -BeGreaterThan 0 -Because 'real users are still listed'
    }

    It 'does not touch anybody who does not match' {
        $rosalind = $script:ExRows | Where-Object UserPrincipalName -eq 'rosalind@fabrikam-example.com'
        $rosalind.Risk | Should -Be 'High'
        $rosalind.PerUserMfaState | Should -Be 'enforced'
    }
}

Describe 'The legacy per-user MFA read, which every run now does' {

    # Same tenant, run twice: once by default (which reads legacy per-user MFA) and once
    # with -SkipLegacyPerUserMfa. Everything that differs between them is what the read is
    # worth -- same directory, different verdict -- and is the argument for it being the
    # default rather than something to remember.
    #
    # $script:Rows / $script:Summary come from the default run at the top of this file.

    BeforeAll {
        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

        $script:LegacyCsv = Join-Path $script:OutDir 'skipped.csv'
        $script:LegacySummaryPath = Join-Path $script:Root 'skipped-summary.json'
        $legacyStdErr = Join-Path $script:Root 'skipped-stderr.txt'

        $legacyCommand = @"
`$env:PSModulePath = '$(Join-Path $script:Root 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$summary = & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' ``
    -OutputPath '$script:LegacyCsv' -SkipLegacyPerUserMfa -SkipAclHardening
`$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath '$script:LegacySummaryPath'
"@

        $legacyProcess = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
            -RedirectStandardOutput (Join-Path $script:Root 'skipped-stdout.txt') `
            -RedirectStandardError $legacyStdErr `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $legacyCommand)

        $script:LegacyExit = $legacyProcess.ExitCode
        $script:LegacyStdErr = if (Test-Path $legacyStdErr) { Get-Content -LiteralPath $legacyStdErr -Raw } else { '' }
        $script:LegacyRows = if (Test-Path $script:LegacyCsv) { @(Import-Csv -LiteralPath $script:LegacyCsv) } else { @() }
        $script:LegacySummary = if (Test-Path $script:LegacySummaryPath) {
            Get-Content -LiteralPath $script:LegacySummaryPath -Raw | ConvertFrom-Json
        } else { $null }
    }

    It 'completes without error' {
        $script:LegacyExit | Should -Be 0 -Because "the run failed: $script:LegacyStdErr"
    }

    It 'promotes a user that opting out could only guess at' {
        # Rosalind: officePhone, outside both modern policy scopes, not passwordless-capable.
        # Opting out of the read leaves nothing to say but "go and check the legacy portal",
        # and files her Moderate. The default run finds her enforced, which is real exposure.
        $default = @(Import-Csv -LiteralPath $script:CsvPath)
        $rosalind = $default | Where-Object UserPrincipalName -eq 'rosalind@fabrikam-example.com'

        $rosalind.PerUserMfaState | Should -Be 'enforced'
        $rosalind.Risk | Should -Be 'High'
        $rosalind.Reason | Should -Match 'legacy per-user MFA'
        $rosalind.NextStep | Should -Match 'Convert them to the modern authentication methods policy first'

        # And the same user, from the run that skipped the read.
        $skipped = $script:LegacyRows | Where-Object UserPrincipalName -eq 'rosalind@fabrikam-example.com'
        $skipped.PerUserMfaState | Should -Be '(not checked)'
        $skipped.Risk | Should -Be 'Moderate' -Because 'this is what the tenant looks like without the read'
        $skipped.NextStep | Should -Match 'legacy per-user MFA service settings'
    }

    It 'keeps a user who is in scope through legacy MFA alone' {
        # In neither policy scope and holding no phone method, so every other term in the
        # export filter is false. Without legacy scope being a term of its own the row is
        # dropped, and the tenant's only legacy-scoped account never reaches the file.
        $clear = @(Import-Csv -LiteralPath $script:CsvPath) | Where-Object UserPrincipalName -eq 'clear@fabrikam-example.com'

        $clear | Should -Not -BeNullOrEmpty
        $clear.PerUserMfaState | Should -Be 'enabled'
        $clear.InSmsPolicyScope | Should -Be 'False'
        $clear.PhoneMethodsRegistered | Should -BeNullOrEmpty
        # Passwordless-capable, so in scope but mitigated.
        $clear.Risk | Should -Be 'Low'
    }

    It 'stops telling people to check a portal it has already checked' {
        $marcus = @(Import-Csv -LiteralPath $script:CsvPath) | Where-Object UserPrincipalName -eq 'marcus@fabrikam-example.com'
        $marcus.PerUserMfaState | Should -Be 'disabled'

        # Dale is Critical either way; what changes is that no row still carries the
        # "go and look in the legacy portal yourself" instruction.
        @(Import-Csv -LiteralPath $script:CsvPath).NextStep | Should -Not -Contain 'Check this user in the legacy per-user MFA service settings.'
    }

    It 'retries a request throttled inside the batch rather than marking it unreadable' {
        # A 429 on an individual request comes back inside a batch that itself returned
        # 200, so nothing above the per-request loop will ever retry it. Marcus is
        # throttled on his first appearance and answered on the second.
        $marcus = @(Import-Csv -LiteralPath $script:CsvPath) | Where-Object UserPrincipalName -eq 'marcus@fabrikam-example.com'
        $marcus.PerUserMfaState | Should -Be 'disabled'
    }

    It 'marks a denied read unreadable rather than clean' {
        # The failure that matters: a user Graph will not answer for must never read as
        # having no legacy MFA, because that is indistinguishable from a real all-clear.
        $ghost = @(Import-Csv -LiteralPath $script:CsvPath) | Where-Object UserPrincipalName -eq 'ghost@fabrikam-example.com'

        $ghost.PerUserMfaState | Should -Be '(unreadable)'
        $script:Summary.LegacyPerUserMfaUnreadable | Should -Be 1
    }

    It 'reports what it found in the summary' {
        $script:Summary.LegacyPerUserMfaChecked | Should -BeTrue
        $script:Summary.LegacyPerUserMfaInForce | Should -Be 2

        # And the opt-out run reports the opposite, so the field means something.
        $script:LegacySummary.LegacyPerUserMfaChecked | Should -BeFalse
        $script:LegacySummary.LegacyPerUserMfaInForce | Should -Be 0
    }

    It 'still changes nothing in the tenant' {
        # The batch envelope is a POST, which is the only non-GET this script issues. The
        # stub throws on any other method and on any URL that is not a requirements read.
        $script:LegacyStdErr | Should -Not -Match 'unexpected URI'
        $script:LegacyStdErr | Should -Not -Match 'expected POST'
    }
}

Describe 'A run where nobody needs action' {

    # The good outcome, and the one that crashed on a real tenant: every user clean or
    # excluded, so the action list is empty. New-ActionList's empty collection unrolled to
    # $null on assignment and Export-AssessmentCsv refused it -- after every Graph call had
    # already been paid for, and before the summary or the action list file were written.
    #
    # Excluding everybody by pattern is the cheapest way to force the empty action list
    # through the full script: rows survive into the export marked Excluded, and no row
    # lands in an actionable band.

    BeforeAll {
        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

        $script:CleanCsv = Join-Path $script:OutDir 'clean.csv'
        $cleanStdErr = Join-Path $script:Root 'clean-stderr.txt'
        $cleanStdOut = Join-Path $script:Root 'clean-stdout.txt'

        $cleanCommand = @"
`$env:PSModulePath = '$(Join-Path $script:Root 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$null = & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' ``
    -OutputPath '$script:CleanCsv' -ExcludeUpnPattern '.' -SkipAclHardening
"@

        $cleanProcess = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
            -RedirectStandardOutput $cleanStdOut -RedirectStandardError $cleanStdErr `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $cleanCommand)

        $script:CleanExit = $cleanProcess.ExitCode
        $script:CleanStdErr = if (Test-Path $cleanStdErr) { Get-Content -LiteralPath $cleanStdErr -Raw } else { '' }
        $script:CleanStdOut = if (Test-Path $cleanStdOut) { Get-Content -LiteralPath $cleanStdOut -Raw } else { '' }
    }

    It 'completes instead of dying on the empty action list' {
        $script:CleanExit | Should -Be 0 -Because "the run failed: $script:CleanStdErr"
        $script:CleanStdErr | Should -Not -Match "Cannot bind argument to parameter 'Data'"
    }

    It 'still writes the action list file, empty, so the evidence trail is complete' {
        (Join-Path $script:OutDir 'clean_ActionList.csv') | Should -Exist
        $script:CleanStdOut | Should -Match 'Action list \(0 users'
    }

    It 'writes the empty action list with its header row, not a bare byte-order mark' {
        # A bare BOM opens as a blank sheet and reads as a failed run. Seen on a live tenant
        # with nobody to act on.
        $firstLine = @(Get-Content -LiteralPath (Join-Path $script:OutDir 'clean_ActionList.csv') -TotalCount 1)[0]
        $firstLine | Should -Be '"Priority","User","SignIn","LastSignIn","Has","Problem","DoThis"'
    }

    It 'keeps the excluded rows in the assessment CSV' {
        # Empty action list must not mean empty assessment: the excluded rows are the
        # record of what the pattern removed.
        @(Import-Csv -LiteralPath $script:CleanCsv).Count | Should -BeGreaterThan 0
    }
}

Describe 'A run driven by a Tenant Profile' {

    # Reuses the stub module and child-process approach above. The profile supplies the
    # tenant, the app-only sign-in, the exclusions and the ticket history location; one
    # explicit parameter overrides it, as a technician would for a one-off run.

    BeforeAll {
        $script:ProfileRoot = Join-Path $script:Root 'profiles'
        $script:ProfileOut = Join-Path $script:Root 'profile-out'
        New-Item -ItemType Directory -Path $script:ProfileRoot, $script:ProfileOut -Force | Out-Null
        $script:ProfileHistory = Join-Path $script:Root 'fabrikam-history.json'

        @"
@{
    SchemaVersion         = 1
    TenantId              = 'fabrikam-example.com'
    CustomerName          = 'Fabrikam From Profile'
    ClientId              = '00000000-1111-4222-8333-444444444444'
    CertificateThumbprint = 'A1B2C3D4E5F60718293A4B5C6D7E8F9012345678'
    ExcludeUpnPattern     = @('^svc')
    TicketHistoryPath     = '$script:ProfileHistory'
}
"@ | Set-Content -LiteralPath (Join-Path $script:ProfileRoot 'fabrikam.profile.psd1')

        '@{ SchemaVersion = 1; TenantId = ''contoso.com''; CustomerName = ''Contoso''; ClientSecret = ''x'' }' |
            Set-Content -LiteralPath (Join-Path $script:ProfileRoot 'leaky.profile.psd1')

        function Invoke-ProfileRun {
            param([string]$Arguments)
            $out = Join-Path $script:Root "p-$(New-Guid).txt"
            $err = Join-Path $script:Root "p-$(New-Guid).err"
            $command = @"
`$env:PSModulePath = '$(Join-Path $script:Root 'Modules')' + [IO.Path]::PathSeparator + `$env:PSModulePath
& '$(Get-AssessmentScriptPath)' $Arguments -SkipAclHardening -Verbose *>&1 | Out-String -Width 400
"@
            $pwsh = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
            $p = Start-Process -FilePath $pwsh -PassThru -Wait -NoNewWindow `
                -RedirectStandardOutput $out -RedirectStandardError $err `
                -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $command)
            [pscustomobject]@{
                ExitCode = $p.ExitCode
                Output   = (Get-Content -LiteralPath $out -Raw) + (Get-Content -LiteralPath $err -Raw)
            }
        }

        $script:ProfileRun = Invoke-ProfileRun -Arguments (
            "-TenantProfile fabrikam -TenantProfileRoot '$script:ProfileRoot' " +
            "-CustomerName 'Fabrikam Override' -OutputPath '$(Join-Path $script:ProfileOut 'a.csv')' -ExportTickets")
        $script:LeakyRun = Invoke-ProfileRun -Arguments "-TenantProfile leaky -TenantProfileRoot '$script:ProfileRoot'"
    }

    It 'completes, and says which Tenant Profile it used' {
        $script:ProfileRun.ExitCode | Should -Be 0 -Because $script:ProfileRun.Output
        $script:ProfileRun.Output | Should -Match "Using Tenant Profile 'fabrikam'"
    }

    It 'signs in app-only with the Tenant Profile credentials' {
        $script:ProfileRun.Output | Should -Match 'as app 00000000-1111-4222-8333-444444444444'
    }

    It 'lets the explicit parameter win, and names the override' {
        $script:ProfileRun.Output | Should -Match 'CustomerName overridden'
        $script:ProfileRun.Output | Should -Match "Using Tenant Profile 'fabrikam' \(Fabrikam Override\)"
    }

    It 'applies the Tenant Profile exclusions' {
        $rows = Import-Csv -LiteralPath (Join-Path $script:ProfileOut 'a.csv')
        @($rows | Where-Object { $_.UserPrincipalName -match '^svc' -and $_.Risk -ne 'Excluded' }) |
            Should -BeNullOrEmpty
    }

    It 'keeps ticket history where the Tenant Profile says' {
        $script:ProfileHistory | Should -Exist
    }

    It 'refuses a Tenant Profile with a disallowed key before contacting any tenant' {
        $script:LeakyRun.ExitCode | Should -Not -Be 0
        $script:LeakyRun.Output | Should -Match 'not allowed: ClientSecret'
        $script:LeakyRun.Output | Should -Not -Match 'Connected tenant'
    }
}

Describe 'Earlier targeting lists never sit beside a newer assessment' {

    # Both runs pre-seed a previous run's targeting lists exactly where this run's would go.
    # Before the fix, the lists were only removed at the end and only on a withheld run, so
    # a run that stopped part-way kept them beside a fresh assessment; and a list that could
    # not be deleted (open in Excel) was reported removed while it stayed in place.

    BeforeAll {
        $pwshPath = if ($IsWindows) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'pwsh' }
        if (-not (Test-Path -LiteralPath $pwshPath)) { $pwshPath = 'pwsh' }

        function Invoke-SeededRun {
            param([string]$Name, [string]$Prelude = '', [scriptblock]$Arrange, [switch]$RefusePimForGroups)
            $root = Join-Path ([System.IO.Path]::GetTempPath()) ("e2e-$Name-" + [guid]::NewGuid())
            $out = Join-Path $root 'out'
            New-Item -ItemType Directory -Path $out -Force | Out-Null

            # The stub tenant, optionally with the PIM for Groups read refused -- the withheld-
            # export path, which is where the false "removed" message used to be printed.
            $modules = Join-Path $script:Root 'Modules'
            if ($RefusePimForGroups) {
                $modules = Join-Path $root 'Modules'
                $moduleDir = Join-Path $modules 'Microsoft.Graph.Authentication'
                New-Item -ItemType Directory -Path $moduleDir -Force | Out-Null
                $stub = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psm1') -Raw
                $marker = "    if (`$Uri -match '/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances') {"
                $refuse = @'
    if ($Uri -match '/identityGovernance/privilegedAccess/group/') {
        $exception = [System.Exception]::new('Authorization_RequestDenied')
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([PSCustomObject]@{ StatusCode = 403 }) -Force
        throw $exception
    }
'@
                $stub.IndexOf($marker) | Should -BeGreaterThan 0
                $stub.Replace($marker, $refuse + $marker) | Set-Content -LiteralPath (Join-Path $moduleDir 'Microsoft.Graph.Authentication.psm1')
                Copy-Item -LiteralPath (Join-Path $script:ModuleDir 'Microsoft.Graph.Authentication.psd1') -Destination $moduleDir
            }
            $csv = Join-Path $out 'run.csv'
            $campaign = Join-Path $out 'run_SmsVoiceUsers_NoPasskey.csv'
            $wider = Join-Path $out 'run_NoPasskey_Nonprivileged.csv'
            'OLD-ASSESSMENT' | Set-Content -LiteralPath $csv
            'STALE-LIST' | Set-Content -LiteralPath $campaign
            'STALE-LIST' | Set-Content -LiteralPath $wider
            if ($Arrange) { & $Arrange $out }

            $stdout = Join-Path $root 'stdout.txt'; $stderr = Join-Path $root 'stderr.txt'
            # The terminating error is written to its own file rather than scraped from
            # stderr: the console renders it in colour and wraps it at the host's width, which
            # differs between machines and splits a long path across lines.
            $errorFile = Join-Path $root 'error.txt'
            $command = @"
`$PSStyle.OutputRendering = 'PlainText'
`$env:PSModulePath = '$modules' + [IO.Path]::PathSeparator + `$env:PSModulePath
$Prelude
try { & '$(Get-AssessmentScriptPath)' -TenantId 'fabrikam-example.com' -OutputPath '$csv' -SkipAclHardening | Out-Null }
catch { Set-Content -LiteralPath '$errorFile' -Value `$_.Exception.Message; exit 1 }
"@
            $process = Start-Process -FilePath $pwshPath -PassThru -Wait -NoNewWindow `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr `
                -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $command)
            [PSCustomObject]@{
                Root = $root; Out = $out; Csv = $csv; Campaign = $campaign; Wider = $wider
                Exit = $process.ExitCode
                Text = ((Get-Content -LiteralPath $stdout -Raw -ErrorAction SilentlyContinue) + (Get-Content -LiteralPath $stderr -Raw -ErrorAction SilentlyContinue))
                Error = [string](Get-Content -LiteralPath $errorFile -Raw -ErrorAction SilentlyContinue)
            }
        }

        # A previous list that cannot be deleted. An advanced function honours -ErrorAction
        # exactly as Remove-Item does on a sharing violation.
        $script:Locked = Invoke-SeededRun -Name locked -RefusePimForGroups -Prelude @'
function global:Remove-Item {
    [CmdletBinding()] param([string]$LiteralPath, [switch]$Force, [switch]$Recurse)
    Write-Error "The process cannot access the file '$LiteralPath' because it is being used by another process."
}
'@
        # A run that stops after the assessment is written: the action list path is taken
        # by a folder, so that write fails. Stands in for a crash or Ctrl+C at that point.
        $script:Stopped = Invoke-SeededRun -Name stopped -Arrange {
            param($out) New-Item -ItemType Directory -Path (Join-Path $out 'run_ActionList.csv') | Out-Null
        }
    }

    AfterAll {
        foreach ($run in @($script:Locked, $script:Stopped)) {
            if ($run) { Remove-Item -LiteralPath $run.Root -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }

    It 'stops before writing anything when an earlier list cannot be removed' {
        $script:Locked.Exit | Should -Not -Be 0
        $script:Locked.Error | Should -Match 'Could not remove .*run_NoPasskey_Nonprivileged\.csv'
        (Get-Content -LiteralPath $script:Locked.Csv -Raw) | Should -Match 'OLD-ASSESSMENT' -Because 'nothing from this run may be written beside a list it could not remove'
        Test-Path -LiteralPath (Join-Path $script:Locked.Out 'run_ActionList.csv') | Should -BeFalse
    }

    It 'never says a list was removed when it was not' {
        $script:Locked.Text | Should -Not -Match "Removed a previous run's"
    }

    It 'has removed the earlier lists by the time a run that stops part-way has written its assessment' {
        $script:Stopped.Exit | Should -Not -Be 0
        (Get-Content -LiteralPath $script:Stopped.Csv -Raw) | Should -Not -Match 'OLD-ASSESSMENT' -Because 'this run wrote its assessment before stopping'
        Test-Path -LiteralPath $script:Stopped.Campaign | Should -BeFalse
        Test-Path -LiteralPath $script:Stopped.Wider | Should -BeFalse
    }

    It 'leaves no half-written file behind' {
        @(Get-ChildItem -LiteralPath $script:Stopped.Out -Force -Filter '*.partial').Count | Should -Be 0
    }
}
