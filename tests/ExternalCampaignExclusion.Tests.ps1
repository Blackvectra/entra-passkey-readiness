#Requires -Version 7.4
#Requires -Modules Pester

# Cover for holding external users out of the three targeting exports.
#
# Passkey (FIDO2) registration "isn't supported for external users in the resource tenant"
# (https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues).
# A campaign group is a list of people asked to register a passkey here, so an external user
# on it is a person the campaign can nudge and never clear. They are held back the way
# privileged users are: tagged by Get-NoPasskeyCandidate, split off by the caller from one
# evaluated collection, and counted per file.
#
# Precedence: a user who is both privileged and external is counted as privileged only.
# Privileged accounts are the hand-worked track and PrivilegeSource says why; counting the
# same person in both omitted buckets would make kept + omitted exceed the qualifying set.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @(
            'Get-PropertyValue'
            'Get-NoPasskeyCandidate'
            'Split-NoPasskeyCandidate'
        ))

    $script:NoReportRowMarker = '(no row in registration report)'
    $script:Lists = Get-MethodListsFromScript -Path (Get-AssessmentScriptPath)
    $script:AssessmentText = Get-Content -LiteralPath (Get-AssessmentScriptPath) -Raw
    $script:SweepText = Get-Content -LiteralPath (Get-SweepScriptPath) -Raw
    $script:SweepColumns = Get-ScriptArrayVariable -Path (Get-SweepScriptPath) -Name 'columns'
    $script:Columns = Get-ScriptArrayVariable -Path (Get-AssessmentScriptPath) -Name 'NoPasskeyCandidateColumns'

    function New-Row {
        param(
            [string[]]$Methods,
            [string]$UserId,
            $ExternalUser = $false
        )
        [PSCustomObject]@{
            Risk                 = 'High'
            DisplayName          = 'Test User'
            UserPrincipalName    = "$UserId@contoso-example.com"
            UserType             = 'Member'
            UserId               = $UserId
            AllMethodsRegistered = ($Methods -join '; ')
            ExternalUser         = $ExternalUser
        }
    }

    function Invoke-Split {
        param([object[]]$Rows, [string[]]$Privileged = @(), [switch]$RequirePhoneMethod)
        $set = [System.Collections.Generic.HashSet[string]]::new([string[]]$Privileged)
        $all = @(Get-NoPasskeyCandidate -Rows $Rows -PhoneMethods $script:Lists.PhoneMethods `
                -PasskeyMethods $script:Lists.PasskeyMethods -SurvivingMfaMethods $script:Lists.SurvivingMfaMethods `
                -PrivilegedUserIds $set -PrivilegeSources @{} -RequirePhoneMethod:$RequirePhoneMethod)
        [PSCustomObject]@{ All = $all; Split = (Split-NoPasskeyCandidate -Candidates $all) }
    }

    # One fixture, read by every It and never reassigned in one.
    $script:Rows = @(
        New-Row -Methods 'mobilePhone' -UserId 'u-internal-phone'
        New-Row -Methods 'microsoftAuthenticatorPush' -UserId 'u-internal-app'
        New-Row -Methods 'mobilePhone' -UserId 'u-external-phone' -ExternalUser $true
        # Read back from a CSV the flag is the text 'True'.
        New-Row -Methods 'microsoftAuthenticatorPush' -UserId 'u-external-app' -ExternalUser 'True'
        New-Row -Methods 'mobilePhone' -UserId 'u-external-admin' -ExternalUser $true
        New-Row -Methods 'mobilePhone' -UserId 'u-internal-admin'
        New-Row -Methods 'passKeyDeviceBound' -UserId 'u-external-passkey' -ExternalUser $true
    )
    $script:Privileged = @('u-external-admin', 'u-internal-admin')
}

Describe 'Get-NoPasskeyCandidate tags external users and the caller splits them off' {

    It 'tags each candidate with ExternalUser, read as a bool or as the text True' {
        $result = Invoke-Split -Rows $script:Rows -Privileged $script:Privileged
        ($result.All | Where-Object UserId -eq 'u-external-phone').ExternalUser | Should -BeTrue
        ($result.All | Where-Object UserId -eq 'u-external-app').ExternalUser | Should -BeTrue
        ($result.All | Where-Object UserId -eq 'u-internal-phone').ExternalUser | Should -BeFalse
    }

    It 'treats a row with no ExternalUser column, from an older export, as not external' {
        $old = [PSCustomObject]@{ Risk = 'High'; DisplayName = 'Old'; UserPrincipalName = 'old@contoso-example.com'
            UserType = 'Member'; UserId = 'u-old'; AllMethodsRegistered = 'mobilePhone' }
        $result = Invoke-Split -Rows @($old)
        @($result.Split.Kept).UserId | Should -Be @('u-old')
        @($result.Split.ExternalOmitted).Count | Should -Be 0
    }

    It 'keeps external users off the no-passkey list and counts them as external omitted' {
        $result = Invoke-Split -Rows $script:Rows -Privileged $script:Privileged
        @($result.Split.Kept.UserId) | Should -Be @('u-internal-app', 'u-internal-phone')
        @($result.Split.ExternalOmitted.UserId | Sort-Object) | Should -Be @('u-external-app', 'u-external-phone')
        @($result.Split.PrivilegedOmitted.UserId | Sort-Object) | Should -Be @('u-external-admin', 'u-internal-admin')
    }

    It 'keeps external users off the SMS/voice list, counting only those who would have been on it' {
        $result = Invoke-Split -Rows $script:Rows -Privileged $script:Privileged -RequirePhoneMethod
        @($result.Split.Kept.UserId) | Should -Be @('u-internal-phone')
        # u-external-app holds no phone, so it was never on this file and is not counted here.
        @($result.Split.ExternalOmitted.UserId) | Should -Be @('u-external-phone')
    }

    It 'counts a privileged external user as privileged only (privileged wins)' {
        $result = Invoke-Split -Rows $script:Rows -Privileged $script:Privileged
        $result.Split.ExternalOmitted.UserId | Should -Not -Contain 'u-external-admin'
        $result.Split.PrivilegedOmitted.UserId | Should -Contain 'u-external-admin'
    }

    It 'adds kept + privileged + external back up to the qualifying set, each user once, <Name>' -ForEach @(
        @{ Name = 'no-passkey list'; Phone = $false }
        @{ Name = 'SMS/voice list'; Phone = $true }
    ) {
        $result = Invoke-Split -Rows $script:Rows -Privileged $script:Privileged -RequirePhoneMethod:$Phone
        $ids = @($result.Split.Kept.UserId) + @($result.Split.PrivilegedOmitted.UserId) + @($result.Split.ExternalOmitted.UserId)
        $ids.Count | Should -Be $result.All.Count
        @($ids | Sort-Object -Unique).Count | Should -Be $ids.Count
    }

    It 'does not publish the ExternalUser tag on the exports' {
        $script:Columns | Should -Not -Contain 'ExternalUser'
    }
}

Describe 'The assessment publishes the external hold-back' {

    It 'splits the exports with Split-NoPasskeyCandidate, not with a second filter' {
        $script:AssessmentText | Should -Match '\$noPasskeySplit = Split-NoPasskeyCandidate -Candidates \$allNoPasskey'
        $script:AssessmentText | Should -Match '\$campaignSplit = Split-NoPasskeyCandidate -Candidates \$allCampaign'
    }

    It 'adds the external omitted counts from the split collections when discovery completes' {
        $script:AssessmentText | Should -Match 'NotePropertyName NoPasskeyExternalOmitted -NotePropertyValue \$noPasskeyExternalOmitted\.Count'
        $script:AssessmentText | Should -Match 'NotePropertyName CampaignExternalOmitted -NotePropertyValue \$campaignExternalOmitted\.Count'
    }

    It 'sets them to $null, not 0, when privilege discovery is incomplete' {
        $script:AssessmentText | Should -Match 'NotePropertyName NoPasskeyExternalOmitted -NotePropertyValue \$null'
        $script:AssessmentText | Should -Match 'NotePropertyName CampaignExternalOmitted -NotePropertyValue \$null'
    }

    It 'carries both counts through the sweep: on the row and in the columns written' {
        foreach ($field in 'NoPasskeyExternalOmitted', 'CampaignExternalOmitted') {
            $script:SweepText | Should -Match "$field\s+= & \`$get '$field'"
            $script:SweepColumns | Should -Contain $field
        }
    }

    It 'no longer tells the technician to leave external users out by hand' {
        $script:AssessmentText | Should -Not -Match 'leave them out of the campaign group'
    }

    It 'prints how many external users were held out of the lists' {
        $script:AssessmentText | Should -Match 'External users held out of the lists \(they cannot register a passkey in this tenant\)'
    }
}
