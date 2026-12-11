#Requires -Version 7.0
#Requires -Modules Pester

# Cover for the per-user retirement date.
#
# Microsoft gives active Global Administrators and external users until 2027-07-01 and
# everyone else, internal guests and PIM-eligible-but-not-activated Global Administrators
# included, 2027-02-01 (SMS and voice retirement FAQ,
# https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-faq).
# Getting a user on the later date wrongly tells a technician they have five more months
# than they do, so every rule below that grants the later date has a test that withholds it.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @(
            'Get-PropertyValue'
            'Get-PrivilegedUserSet'
            'Get-PrivilegeReadHint'
            'Test-PimNotLicensed'
            'Test-AssignmentWindowActive'
            'Test-ExternalUser'
            'Get-UserRetirementDate'
            'Get-RetirementWording'
        ))

    $script:GraphBase = 'https://graph.microsoft.com/v1.0'
    $script:AssessmentPath = Get-AssessmentScriptPath
    $script:AssessmentText = Get-Content -LiteralPath $script:AssessmentPath -Raw
    $script:SweepText = Get-Content -LiteralPath (Get-SweepScriptPath) -Raw
    $script:Columns = Get-ScriptArrayVariable -Path $script:AssessmentPath -Name 'AssessmentColumns'
    $script:SweepColumns = Get-ScriptArrayVariable -Path (Get-SweepScriptPath) -Name 'columns'

    # Lifted from the script rather than retyped, so a typo in the constant fails here.
    if ($script:AssessmentText -notmatch "\`$script:GlobalAdminRoleId = '([0-9a-f-]+)'") { throw 'GlobalAdminRoleId not found in the assessment script.' }
    $script:GlobalAdminRoleId = $Matches[1]
    $script:OtherRoleId = 'fe930be7-5e62-47db-91af-98c3a49a38b1'

    $script:Now = [datetime]::Parse('2026-12-11T12:00:00Z').ToUniversalTime()
    $script:Users = @{ 'u-ga' = 1; 'u-grouped' = 1; 'u-activated' = 1; 'u-eligible' = 1; 'u-other' = 1; 'u-plain' = 1 }
}

Describe 'Active Global Administrators are found for the later date' {

    BeforeEach {
        $script:Assignments = @()
        $script:Eligibility = @()
        $script:ScheduleInstances = @()
        $script:GroupMembers = @{}
        $script:FailAssignments = $null
        $script:FailSchedule = $null
        $script:ScheduleUris = [System.Collections.Generic.List[string]]::new()

        function Get-GraphCollection {
            param([string]$Uri)

            # Matched first: -match is case-insensitive, so 'roleAssignments' would also
            # match 'roleAssignmentScheduleInstances'.
            if ($Uri -match '/roleManagement/directory/roleAssignmentScheduleInstances') {
                $script:ScheduleUris.Add($Uri)
                if ($script:FailSchedule) { throw $script:FailSchedule }
                return $script:ScheduleInstances
            }
            if ($Uri -match '/roleManagement/directory/roleAssignments') {
                if ($script:FailAssignments) { throw $script:FailAssignments }
                return $script:Assignments
            }
            if ($Uri -match '/roleManagement/directory/roleEligibilityScheduleInstances') { return $script:Eligibility }
            if ($Uri -match 'privilegedAccess/group/eligibilityScheduleInstances') { return @() }
            if ($Uri -match '/groups/([^/]+)/owners$') { return @() }
            if ($Uri -match '/groups/([^/]+)/transitiveMembers') {
                $groupId = $Matches[1]
                if ($script:GroupMembers.ContainsKey($groupId)) {
                    return @($script:GroupMembers[$groupId] | ForEach-Object { [PSCustomObject]@{ id = $_ } })
                }
                throw (New-GraphError -Status 404 -Message 'Request_ResourceNotFound')
            }
            throw "Unexpected URI: $Uri"
        }
    }

    It 'finds a standing Global Administrator assigned directly' {
        $script:Assignments = @([PSCustomObject]@{ principalId = 'u-ga'; roleDefinitionId = $script:GlobalAdminRoleId })
        $result = Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now

        $result.GlobalAdminUserIds.Contains('u-ga') | Should -BeTrue
        $result.GlobalAdminComplete | Should -BeTrue
    }

    It 'matches the role id whatever case it came back in' {
        $script:Assignments = @([PSCustomObject]@{ principalId = 'u-ga'; roleDefinitionId = $script:GlobalAdminRoleId.ToUpperInvariant() })
        (Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now).GlobalAdminUserIds.Contains('u-ga') | Should -BeTrue
    }

    It 'finds a Global Administrator through a role-assignable group' {
        $script:Assignments = @([PSCustomObject]@{ principalId = 'g-admins'; roleDefinitionId = $script:GlobalAdminRoleId })
        $script:GroupMembers['g-admins'] = @('u-grouped')
        $result = Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now

        $result.GlobalAdminUserIds.Contains('u-grouped') | Should -BeTrue
        $result.UserIds.Contains('u-grouped') | Should -BeTrue
    }

    It 'finds a PIM activation that only the schedule instances show, and holds the user back as privileged' {
        $script:ScheduleInstances = @([PSCustomObject]@{ principalId = 'u-activated'; roleDefinitionId = $script:GlobalAdminRoleId
                assignmentType = 'Activated'; startDateTime = '2026-12-11T09:00:00Z'; endDateTime = '2026-12-11T17:00:00Z' })
        $result = Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now

        $result.GlobalAdminUserIds.Contains('u-activated') | Should -BeTrue
        $result.UserIds.Contains('u-activated') | Should -BeTrue
        $result.Sources['u-activated'] | Should -BeExactly 'Active role'
    }

    It 'asks Graph for Global Administrator only' {
        Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now | Out-Null
        $script:ScheduleUris.Count | Should -Be 1
        $script:ScheduleUris[0] | Should -Match "roleDefinitionId eq '$($script:GlobalAdminRoleId)'"
    }

    It 'does not count an activation that has expired' {
        $script:ScheduleInstances = @([PSCustomObject]@{ principalId = 'u-activated'; roleDefinitionId = $script:GlobalAdminRoleId
                assignmentType = 'Activated'; startDateTime = '2026-12-10T09:00:00Z'; endDateTime = '2026-12-10T17:00:00Z' })
        (Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now).GlobalAdminUserIds.Contains('u-activated') | Should -BeFalse
    }

    It 'does not count a Global Administrator who is only PIM-eligible' {
        # The FAQ: eligible but not activated is a regular user for this purpose.
        $script:Eligibility = @([PSCustomObject]@{ principalId = 'u-eligible'; roleDefinitionId = $script:GlobalAdminRoleId
                startDateTime = '2026-01-01T00:00:00Z'; endDateTime = $null })
        $result = Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now

        $result.UserIds.Contains('u-eligible') | Should -BeTrue
        $result.GlobalAdminUserIds.Contains('u-eligible') | Should -BeFalse
        $result.GlobalAdminComplete | Should -BeTrue
    }

    It 'does not count another directory role' {
        $script:Assignments = @([PSCustomObject]@{ principalId = 'u-other'; roleDefinitionId = $script:OtherRoleId })
        $result = Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now

        $result.UserIds.Contains('u-other') | Should -BeTrue
        $result.GlobalAdminUserIds.Contains('u-other') | Should -BeFalse
    }

    It 'does not count a schedule instance for another role even if the filter was ignored' {
        $script:ScheduleInstances = @([PSCustomObject]@{ principalId = 'u-other'; roleDefinitionId = $script:OtherRoleId; assignmentType = 'Assigned' })
        (Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now).GlobalAdminUserIds.Contains('u-other') | Should -BeFalse
    }

    It 'treats a tenant without a PIM license as having no activations, not as a gap' {
        $script:Assignments = @([PSCustomObject]@{ principalId = 'u-ga'; roleDefinitionId = $script:GlobalAdminRoleId })
        $script:FailSchedule = New-PimUnlicensedErrorRecord
        $result = Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now

        $result.GlobalAdminComplete | Should -BeTrue
        $result.GlobalAdminGaps.Count | Should -Be 0
        $result.GlobalAdminUserIds.Contains('u-ga') | Should -BeTrue
    }

    It 'marks the Global Administrator set incomplete on any other refusal, without withholding the exports' {
        $script:Assignments = @([PSCustomObject]@{ principalId = 'u-ga'; roleDefinitionId = $script:GlobalAdminRoleId })
        $script:FailSchedule = New-GraphError -Status 403 -Message 'Forbidden'
        $result = Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now

        $result.Complete | Should -BeTrue
        $result.GlobalAdminComplete | Should -BeFalse
        $result.GlobalAdminGaps[0] | Should -Match 'Active Global Administrator assignments'
        # What was found is still reported; only the claim of completeness is withheld.
        $result.GlobalAdminUserIds.Contains('u-ga') | Should -BeTrue
    }

    It 'marks the Global Administrator set incomplete when privilege discovery is' {
        $script:FailAssignments = New-GraphError -Status 403 -Message 'Forbidden'
        $result = Get-PrivilegedUserSet -EnabledUserIndex $script:Users -Now $script:Now

        $result.Complete | Should -BeFalse
        $result.GlobalAdminComplete | Should -BeFalse
    }
}

Describe 'External users are told apart by how they sign in, not by userType' {

    It 'reads <Case> as <Expected>' -ForEach @(
        @{ Case = 'an Entra B2B guest'; Expected = $true
           User = [PSCustomObject]@{ userType = 'Guest'; externalUserState = 'Accepted'
               identities = @([PSCustomObject]@{ signInType = 'federated'; issuer = 'ExternalAzureAD' }) } }
        @{ Case = 'a B2B member'; Expected = $true
           User = [PSCustomObject]@{ userType = 'Member'
               identities = @([PSCustomObject]@{ signInType = 'federated'; issuer = 'northwind-example.com' }) } }
        @{ Case = 'a Google guest'; Expected = $true
           User = [PSCustomObject]@{ userType = 'Guest'
               identities = @([PSCustomObject]@{ signInType = 'federated'; issuer = 'google.com' }) } }
        @{ Case = 'an invitee who has not redeemed yet'; Expected = $true
           User = [PSCustomObject]@{ userType = 'Guest'; externalUserState = 'PendingAcceptance'
               identities = @([PSCustomObject]@{ signInType = 'userPrincipalName'; issuer = 'fabrikam-example.com' }) } }
        @{ Case = 'an internal guest'; Expected = $false
           User = [PSCustomObject]@{ userType = 'Guest'; externalUserState = $null
               identities = @([PSCustomObject]@{ signInType = 'userPrincipalName'; issuer = 'fabrikam-example.com' }) } }
        @{ Case = 'an internal member'; Expected = $false
           User = [PSCustomObject]@{ userType = 'Member'
               identities = @([PSCustomObject]@{ signInType = 'userPrincipalName'; issuer = 'fabrikam-example.com' }) } }
        @{ Case = 'a user whose identities did not come back'; Expected = $false
           User = [PSCustomObject]@{ userType = 'Guest' } }
        @{ Case = 'nothing at all'; Expected = $false; User = $null }
    ) {
        Test-ExternalUser -User $User | Should -Be $Expected
    }

    It 'asks Graph for both properties on the user read' {
        $script:AssessmentText | Should -Match "\`$userSelect = '[^']*\bidentities\b[^']*'"
        $script:AssessmentText | Should -Match "\`$userSelect = '[^']*\bexternalUserState\b[^']*'"
    }
}

Describe 'Each user gets the date Microsoft gives them' {

    It 'gives <Case> <Expected>' -ForEach @(
        @{ Case = 'an internal user'; External = $false; Ga = $false; Complete = $true; Expected = '2027-02-01' }
        @{ Case = 'an external user'; External = $true; Ga = $false; Complete = $true; Expected = '2027-07-01' }
        @{ Case = 'an active Global Administrator'; External = $false; Ga = $true; Complete = $true; Expected = '2027-07-01' }
        @{ Case = 'a Global Administrator found by an incomplete read'; External = $false; Ga = $true; Complete = $false; Expected = '2027-02-01' }
        @{ Case = 'an external user when the Global Administrator read was incomplete'; External = $true; Ga = $false; Complete = $false; Expected = '2027-07-01' }
    ) {
        Get-UserRetirementDate -IsExternal $External -IsActiveGlobalAdmin $Ga -GlobalAdminComplete $Complete | Should -BeExactly $Expected
    }

    It 'writes RetirementDate right after BlockedAtRetirement' {
        $index = [array]::IndexOf([string[]]$script:Columns, 'BlockedAtRetirement')
        $script:Columns[$index + 1] | Should -BeExactly 'RetirementDate'
        $script:Columns.Count | Should -Be 21
    }

    It 'splits the blocked count by date over the candidate rows, and reports unknown as null' {
        $script:AssessmentText | Should -Match 'BlockedFromFeb1\s+= \$\(if \(\$privilegeSet\.GlobalAdminComplete\) \{ @\(\$candidateRows '
        $script:AssessmentText | Should -Match 'BlockedFromJul1\s+= \$\(if \(\$privilegeSet\.GlobalAdminComplete\) \{ @\(\$candidateRows [^\n]*\} else \{ \$null \}\)'
    }

    It 'carries the split through the sweep: on the row and in the columns written' {
        foreach ($field in 'BlockedFromFeb1', 'BlockedFromJul1', 'GlobalAdminDateComplete') {
            $script:SweepText | Should -Match "$field\s+= & \`$get '$field'"
            $script:SweepColumns | Should -Contain $field
        }
    }
}

Describe 'Sentences about the later date follow their own tense' {

    BeforeAll {
        $script:LaterFuture = '\b(will|from then|gives them until|stay on)\b|until 2027-07-01|from this date'
    }

    It 'gives both tenses of the later date the same set of sentences' {
        $before = Get-RetirementWording -Now ([datetime]::new(2027, 6, 30, 23, 0, 0, [System.DateTimeKind]::Local))
        $after = Get-RetirementWording -Now ([datetime]::new(2027, 7, 1, 0, 30, 0, [System.DateTimeKind]::Local))
        $before.LaterPassed | Should -BeFalse
        $after.LaterPassed | Should -BeTrue
        @($after.PSObject.Properties.Name) | Should -Be @($before.PSObject.Properties.Name)
    }

    It 'is past 1 February and before 1 July in March' {
        $march = Get-RetirementWording -Now ([datetime]::new(2027, 3, 1, 9, 0, 0, [System.DateTimeKind]::Local))
        $march.Passed | Should -BeTrue
        $march.LaterPassed | Should -BeFalse
        $march.LaterBlockedLine | Should -Match 'until 2027-07-01'
    }

    It 'tells nobody after 1 July that something still happens on it' {
        $after = Get-RetirementWording -Now ([datetime]::new(2027, 8, 1, 9, 0, 0, [System.DateTimeKind]::Local))
        foreach ($property in $after.PSObject.Properties | Where-Object Name -like 'Later*' | Where-Object Name -ne 'LaterPassed') {
            $property.Value | Should -Not -Match $script:LaterFuture -Because "$($property.Name) is read after the later date"
        }
    }

    It 'names who gets the later date, and who does not, in the tile <When>' -ForEach @(
        @{ When = 'before'; At = [datetime]::new(2026, 12, 10, 9, 0, 0, [System.DateTimeKind]::Local) }
        @{ When = 'after'; At = [datetime]::new(2027, 8, 1, 9, 0, 0, [System.DateTimeKind]::Local) }
    ) {
        $tile = (Get-RetirementWording -Now $At).LaterTile
        $tile | Should -Match 'active Global Administrators and external users'
        $tile | Should -Match 'PIM-eligible'
        $tile | Should -Match 'internal guest'
    }
}
