#Requires -Version 7.4
#Requires -Modules Pester

# Regression cover for a bug hunt over the whole repository, looking for two things: a loop
# that never ends, and a result that is confidently wrong.
#
# Each block below is a defect that was live, not a hypothetical. They are grouped here
# rather than scattered into the topic files because of what they have in common: a number
# or a label that reads as authoritative and is not.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @(
            'Get-PropertyValue'
            'Get-GraphCollection'
            'Get-FriendlyMethodName'
            'Test-OnlyPhoneBasedMfa'
        ))

    $script:NoReportRowMarker = '(no row in registration report)'

    # The classification arrays as the script defines them, read from the script rather
    # than retyped, so this file cannot pass against a copy that has drifted from the real
    # one -- which is the exact shape of the bug these tests exist to catch.
    $script:Lists = Get-MethodListsFromScript -Path (Get-AssessmentScriptPath)

    # Resolved once here and read from $script: inside the It bodies. Pester runs an It in
    # a scope that does not see functions dot-sourced into BeforeAll, so calling a path
    # helper inline inside an It fails with 'not recognized as a name of a cmdlet'.
    $script:AssessmentPath = Get-AssessmentScriptPath
    $script:SweepPath = Get-SweepScriptPath

    function Test-Blocked {
        param([string[]]$Methods)
        Test-OnlyPhoneBasedMfa -MethodsRegistered $Methods `
            -PhoneMethods $script:Lists.PhoneMethods `
            -SurvivingMfaMethods $script:Lists.SurvivingMfaMethods
    }
}

Describe 'Graph pagination terminates' {
    # Get-GraphCollection loops on @odata.nextLink, a value the server supplies, and it had
    # no bound of any kind. An endpoint returning a nextLink pointing back at the page that
    # produced it -- an unhonoured $skiptoken, or a gateway rewriting the URL -- span here
    # forever, appending a page of duplicates on every pass. Unattended, that is a
    # ninety-tenant sweep that never finishes and never says why.

    It 'throws instead of looping when a page is returned as the next page of itself' {
        $script:calls = 0
        function Invoke-GraphGet {
            param($Uri)
            $script:calls++
            if ($script:calls -gt 200) { throw 'LOOPED: the guard did not fire' }
            [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 'u1' }); '@odata.nextLink' = $Uri }
        }

        { Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/users' } |
            Should -Throw -ExpectedMessage '*looped*'
        $script:calls | Should -BeLessOrEqual 2 -Because 'the cycle is caught the second time the same URI appears, not after a timeout'
    }

    It 'throws instead of looping when pages advance forever' {
        $script:calls = 0
        function Invoke-GraphGet {
            param($Uri)
            $script:calls++
            if ($script:calls -gt 500) { throw 'LOOPED: the guard did not fire' }
            # A fresh URI every time, so the cycle check cannot catch it. Only the cap can.
            [PSCustomObject]@{ value = @([PSCustomObject]@{ id = "u$script:calls" }); '@odata.nextLink' = "$($Uri.Split('?')[0])?`$skiptoken=$script:calls" }
        }

        { Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/users' -MaxPages 10 } |
            Should -Throw -ExpectedMessage '*exceeded 10 pages*'
    }

    It 'still returns every page of a collection that ends normally' {
        $script:calls = 0
        function Invoke-GraphGet {
            param($Uri)
            $script:calls++
            $next = if ($script:calls -lt 3) { "$($Uri.Split('?')[0])?page=$script:calls" } else { $null }
            [PSCustomObject]@{ value = @([PSCustomObject]@{ id = "u$script:calls" }); '@odata.nextLink' = $next }
        }

        $result = Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/users'
        $result.Count | Should -Be 3 -Because 'the guards must not truncate an ordinary multi-page read'
    }
}

Describe 'A method that survives the retirement is not reported as a lockout' {
    # BlockedAtRetirement is the headline number, and the one read aloud to a client.
    # Over-warning is the deliberate default for a method nobody recognises, but a method
    # Microsoft documents as satisfying MFA is not unrecognised. It is known, and counting
    # it as a lockout is simply wrong.

    It 'does not report a user holding an external MFA provider as losing their sign-in' {
        # Microsoft: a sign-in completed with an external authentication method "is
        # considered to meet the Microsoft Entra MFA requirement". It is not SMS or voice,
        # so it survives. Without it in the list, a tenant standardised on Duo, Okta or RSA
        # had every phone-holding user reported as stranded.
        Test-Blocked -Methods @('mobilePhone', 'externalAuthMethod') | Should -BeFalse
    }

    It 'still reports a user holding only a phone as losing their sign-in' {
        Test-Blocked -Methods @('mobilePhone') | Should -BeTrue
    }

    It 'reports a QR code holder as losing their sign-in, because that method is single-factor' {
        # Deliberately the opposite call from externalAuthMethod, for a documented reason:
        # Microsoft describes QR code authentication as "a single-factor method in which
        # the PIN (something you know) is a credential". It survives the retirement but
        # does not keep a phone-only frontline worker signed in.
        Test-Blocked -Methods @('mobilePhone', 'qrCode') | Should -BeTrue
    }

    It 'classifies qrCode rather than leaving it to surface as an unknown spelling' {
        $script:Lists.NonMfaMethods | Should -Contain 'qrCode'
        $script:Lists.SurvivingMfaMethods | Should -Not -Contain 'qrCode'
    }

    It 'keeps externalAuthMethod in the surviving list, not merely out of the phone list' {
        $script:Lists.SurvivingMfaMethods | Should -Contain 'externalAuthMethod'
    }
}

Describe 'Method names a technician reads are the right names' {
    It 'calls mobileCall a phone, not an office phone' {
        # usageAuthMethod: mobileCall is "the mobile call authentication method" -- a voice
        # call to the mobile number. It was mapped to 'Office phone', which sends whoever
        # works the row to the wrong number, and to the wrong record to update.
        Get-FriendlyMethodName 'mobileCall' | Should -Be 'Phone'
    }

    It 'keeps officePhone as the office phone' {
        Get-FriendlyMethodName 'officePhone' | Should -Be 'Office phone'
    }

    It 'keeps alternateMobileCall as the alternate phone' {
        Get-FriendlyMethodName 'alternateMobileCall' | Should -Be 'Alt phone'
    }

    It 'names the two methods added to the classification lists' {
        Get-FriendlyMethodName 'externalAuthMethod' | Should -Be 'External MFA provider'
        Get-FriendlyMethodName 'qrCode' | Should -Be 'QR code + PIN'
    }

    It 'does not repeat an unrecognised method that appears twice' {
        Get-FriendlyMethodName 'somethingNew; somethingNew' | Should -Be 'somethingNew'
    }

    It 'still lists distinct unrecognised methods' {
        Get-FriendlyMethodName 'alpha; beta' | Should -Be 'alpha + beta'
    }
}

Describe 'Advice is written against the clock the report is dated with' {
    # The countdown tiles key off the assessment time; the remediation steps under them
    # used to key off the wall clock. In a live run those agree, so nothing was visibly
    # wrong -- until a sample report dated 17 August was regenerated in September and came
    # out saying both '15 days until auto-enablement' and 'they were auto-enabled already',
    # in the same document. A report describes the world as of when the data was taken.

    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name 'Get-RemediationStep')
    }

    It 'writes the nudge in the future tense before the auto-enablement date' {
        $step = Get-RemediationStep -Risk 'High' -HasPhoneMethodRegistered $false `
            -UserType 'Member' -PhoneMethodsRegistered '' -Now ([datetime]'2026-08-17')
        $step | Should -Match 'will be auto-enabled'
    }

    It 'writes it in the past tense after that date' {
        $step = Get-RemediationStep -Risk 'High' -HasPhoneMethodRegistered $false `
            -UserType 'Member' -PhoneMethodsRegistered '' -Now ([datetime]'2026-09-16')
        $step | Should -Match 'were auto-enabled'
    }

    It 'names the date either way, so the reader knows which one it means' {
        foreach ($when in @([datetime]'2026-08-17', [datetime]'2026-09-16')) {
            $step = Get-RemediationStep -Risk 'High' -HasPhoneMethodRegistered $false `
                -UserType 'Member' -PhoneMethodsRegistered '' -Now $when
            $step | Should -Match '2026-09-01'
        }
    }

    It 'switches the Low-band nudge sentence on the same boundary' {
        $before = Get-RemediationStep -Risk 'Low' -HasPhoneMethodRegistered $false `
            -UserType 'Member' -PhoneMethodsRegistered '' -Now ([datetime]'2026-08-17')
        $after = Get-RemediationStep -Risk 'Low' -HasPhoneMethodRegistered $false `
            -UserType 'Member' -PhoneMethodsRegistered '' -Now ([datetime]'2026-09-16')
        $before | Should -Match 'Expect a registration nudge'
        $after | Should -Match 'began on 2026-09-01'
    }
}

Describe 'A carried-forward tenant is not presented as a current one' {
    # The sweep's -Resume copies a tenant that already succeeded straight into the next
    # summary. That summary is named for the day it was written, so a tenant measured six
    # weeks ago sat in a file dated today with nothing on the row to say so -- and the
    # estate report ranked the estate on it. A stale zero reads as "nobody is stranded
    # here" exactly like a fresh one.

    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        . (Import-ScriptFunction -Path (Get-EstateReportScriptPath) -Name @(
                'Get-Column'
                'ConvertTo-Count'
                'ConvertTo-SafeHtml'
                'Get-EstateRollup'
                'New-EstateReportHtml'
            ))

        function New-DatedRow {
            param([string]$Customer, $Assessed, [string]$Status = 'Success')
            [PSCustomObject]@{
                Customer                  = $Customer
                Status                    = $Status
                AssessmentConfidence      = 'Complete'
                PolicyMigrationState      = 'migrationComplete'
                BlockedAtRetirement       = 0
                BlockedAdminsAtRetirement = 0
                Critical                  = 0
                High                      = 0
                MigrationCandidates       = 0
                EnabledUsersAssessed      = 10
                AssessmentTimeUtc         = $Assessed
                Error                     = ''
            }
        }

        $script:Clock = [datetime]::SpecifyKind([datetime]'2026-09-16T12:00:00', 'Utc')
    }

    It 'names a tenant assessed longer ago than the threshold' {
        $rows = @(
            New-DatedRow -Customer 'Fresh' -Assessed '2026-09-15T08:00:00.0000000Z'
            New-DatedRow -Customer 'Stale' -Assessed '2026-07-14T08:00:00.0000000Z'
        )
        $rollup = Get-EstateRollup -Rows $rows -GeneratedAt $script:Clock
        $rollup.TenantsStale | Should -Be 1
        @($rollup.Stale | ForEach-Object { $_.Customer }) | Should -Be @('Stale')
    }

    It 'leaves a tenant assessed inside the threshold alone' {
        $rows = @(New-DatedRow -Customer 'Fresh' -Assessed '2026-09-10T08:00:00.0000000Z')
        (Get-EstateRollup -Rows $rows -GeneratedAt $script:Clock).TenantsStale | Should -Be 0
    }

    It 'treats a row with no assessment date as undated rather than current' {
        # Summaries written before the column existed. Silently assuming they are fresh is
        # the same mistake in a new place.
        $rows = @(New-DatedRow -Customer 'Old build' -Assessed '')
        (Get-EstateRollup -Rows $rows -GeneratedAt $script:Clock).TenantsStale | Should -Be 1
    }

    It 'treats an unparseable assessment date as undated' {
        $rows = @(New-DatedRow -Customer 'Mangled' -Assessed 'not a date')
        (Get-EstateRollup -Rows $rows -GeneratedAt $script:Clock).TenantsStale | Should -Be 1
    }

    It 'does not also report a failed tenant as stale' {
        # A tenant that did not report already has its own band above this one. Naming it
        # twice is how a reader learns to skim past both.
        $rows = @(New-DatedRow -Customer 'Failed' -Assessed '' -Status 'Failed')
        $rollup = Get-EstateRollup -Rows $rows -GeneratedAt $script:Clock
        $rollup.TenantsFailed | Should -Be 1
        $rollup.TenantsStale | Should -Be 0
    }

    It 'puts the stale tenants in a band above the table, with the date they were measured' {
        $rows = @(
            New-DatedRow -Customer 'Fresh Co' -Assessed '2026-09-15T08:00:00.0000000Z'
            New-DatedRow -Customer 'Stale Co' -Assessed '2026-07-14T08:00:00.0000000Z'
        )
        $html = New-EstateReportHtml -Rollup (Get-EstateRollup -Rows $rows -GeneratedAt $script:Clock) `
            -Heading 'Estate' -GeneratedAt $script:Clock -SourceName 'SweepSummary_test.csv'

        $html | Should -Match 'carries figures older than 14 days'
        $html | Should -Match 'Stale Co'
        $html | Should -Match 'assessed 2026-07-14'
        # The band sits before the table it is warning about, or it is not a warning.
        $html.IndexOf('carries figures older') | Should -BeLessThan $html.IndexOf('Customers, worst first')
    }

    It 'says nothing when every tenant is current' {
        $rows = @(New-DatedRow -Customer 'Fresh Co' -Assessed '2026-09-15T08:00:00.0000000Z')
        $html = New-EstateReportHtml -Rollup (Get-EstateRollup -Rows $rows -GeneratedAt $script:Clock) `
            -Heading 'Estate' -GeneratedAt $script:Clock -SourceName 'SweepSummary_test.csv'
        $html | Should -Not -Match 'figures older than'
    }
}

Describe 'The sweep records when each tenant was actually assessed' {
    It 'exports AssessmentTimeUtc as a summary column' {
        # The estate report can only flag a stale row if the sweep wrote the date down.
        # Asserted against the sweep's canonical column list, which is what Export-Csv
        # projects every row onto.
        Get-Content -Raw -LiteralPath $script:SweepPath | Should -Match "'AssessmentTimeUtc'"
    }

    It 'reads it from the per-tenant assessment summary' {
        Get-Content -Raw -LiteralPath $script:SweepPath | Should -Match 'AssessmentTimeUtc\s+=\s+&'
    }

    It 'is a field the assessment actually publishes' {
        # The other half of the same contract. If the assessment stopped emitting it, the
        # sweep would write an empty column and every tenant would read as undated.
        Get-Content -Raw -LiteralPath $script:AssessmentPath | Should -Match 'AssessmentTimeUtc\s+='
    }
}

Describe 'Tickets put the stranded ahead of the merely unmigrated' {
    # When -MaxIndividualTickets cuts the High list, the sort order decides who gets a
    # personal ticket and who falls into the bulk campaign. It was admin-then-alphabetical,
    # so a phone-only user actually stopped at sign-in could land in the bulk pile while a
    # non-blocked user with Authenticator got their own P2. The action list already ranks
    # lockout above admin; the tickets have to agree with it.

    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @(
                'Get-PropertyValue'
                'Test-RowFlag'
                'Get-RemediationStep'
                'Get-RetirementWording'
                'Get-TicketNextStep'
                'Test-NeedsTicket'
                'New-TicketExport'
                'Protect-CsvInjection'
                'Export-AssessmentCsv'
                'Protect-OutputFile'
                'New-ProtectedDirectory', 'Write-ProtectedFile'
            ))
        $script:NoReportRowMarker = '(no row in registration report)'

        function New-HighRow {
            param([string]$Name, [bool]$Blocked, [bool]$Admin = $false)
            [PSCustomObject]@{
                Risk                   = 'High'
                Reason                 = 'test'
                NextStep               = 'test'
                BlockedAtRetirement    = $Blocked
                DisplayName            = $Name
                UserPrincipalName      = "$($Name.ToLower())@fabrikam-example.com"
                UserType               = 'Member'
                IsAdmin                = $Admin
                InSmsPolicyScope       = $true
                InVoicePolicyScope     = $false
                PerUserMfaState        = 'disabled'
                DaysSinceLastSignIn    = 3
                PhoneMethodsRegistered = 'mobilePhone'
                AllMethodsRegistered   = if ($Blocked) { 'mobilePhone' } else { 'mobilePhone; microsoftAuthenticatorPush' }
                PreferredMethod        = 'Phone'
                IsPasswordlessCapable  = $false
                UserId                 = [guid]::NewGuid().ToString()
            }
        }

        $script:TicketDir = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $script:TicketDir | Out-Null

        # A fixed clock either side of each deadline. These tests once read the wall clock,
        # so the wording they checked changed under them on 2026-09-01 with no commit.
        $script:BeforeNudge = [datetime]::new(2026, 8, 17, 9, 0, 0, [System.DateTimeKind]::Local)
        $script:BeforeCutoff = [datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local)
        $script:AfterCutoff = [datetime]::new(2027, 2, 15, 9, 0, 0, [System.DateTimeKind]::Local)
    }

    AfterAll { Remove-Item -LiteralPath $script:TicketDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'gives the individual ticket to the blocked user, not the alphabetically earlier one' {
        # Two High users, one slot. "Aaron" is safe (has Authenticator); "Zoe" is stranded.
        $rows = @(
            New-HighRow -Name 'Aaron' -Blocked $false
            New-HighRow -Name 'Zoe' -Blocked $true
        )
        $path = Join-Path $script:TicketDir 'one-slot_Tickets.csv'
        $null = New-TicketExport -Rows $rows -Path $path -Customer 'Fabrikam' -MaxIndividual 1 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
        $tickets = @(Import-Csv -LiteralPath $path)

        $individual = @($tickets | Where-Object { $_.ContactEmail })
        $individual.Count | Should -Be 1
        $individual[0].ContactEmail | Should -Be 'zoe@fabrikam-example.com'
    }

    It 'names the stranded users at the top of the bulk ticket they overflowed into' {
        $rows = @(
            New-HighRow -Name 'Aaron' -Blocked $false
            New-HighRow -Name 'Zoe' -Blocked $true
            New-HighRow -Name 'Yusuf' -Blocked $true
        )
        $path = Join-Path $script:TicketDir 'overflow_Tickets.csv'
        $null = New-TicketExport -Rows $rows -Path $path -Customer 'Fabrikam' -MaxIndividual 1 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
        $bulk = @(Import-Csv -LiteralPath $path | Where-Object { -not $_.ContactEmail -and $_.Risk -eq 'High' })

        $bulk.Count | Should -Be 1
        # Both stranded users sort ahead of Aaron; the alphabetical tie-break gives the one
        # slot to Yusuf, so Zoe overflows and must be called out by name. Aaron, who is not
        # stranded, must not appear in that call-out.
        $bulk[0].Description | Should -Match 'Of these, 1 hold a phone as their ONLY method'
        $bulk[0].Description | Should -Match 'Work those first: zoe@fabrikam-example.com'
        $bulk[0].Description | Should -Not -Match 'Work those first:.*aaron@'
    }

    It 'says so when nobody in the bulk ticket is stranded' {
        $rows = @(
            New-HighRow -Name 'Aaron' -Blocked $false
            New-HighRow -Name 'Bea' -Blocked $false
        )
        $path = Join-Path $script:TicketDir 'safe_Tickets.csv'
        $null = New-TicketExport -Rows $rows -Path $path -Customer 'Fabrikam' -MaxIndividual 1 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
        $bulk = @(Import-Csv -LiteralPath $path | Where-Object { -not $_.ContactEmail -and $_.Risk -eq 'High' })
        $bulk[0].Description | Should -Match 'None of these is stopped at sign-in'
    }

    Context 'dated by -Now, not by the wall clock' {
        BeforeAll {
            function Get-TicketsAt {
                param([datetime]$At, [string]$Name)
                $critical = New-HighRow -Name 'Root' -Blocked $true -Admin $true
                $critical.Risk = 'Critical'
                $moderate = New-HighRow -Name 'Mo' -Blocked $false
                $moderate.Risk = 'Moderate'
                $rows = @(
                    $critical
                    $moderate
                    New-HighRow -Name 'Aaron' -Blocked $false
                    New-HighRow -Name 'Zoe' -Blocked $true
                    New-HighRow -Name 'Yusuf' -Blocked $true
                )
                $path = Join-Path $script:TicketDir "${Name}_Tickets.csv"
                $null = New-TicketExport -Rows $rows -Path $path -Customer 'Fabrikam' -MaxIndividual 2 -History @{} -SkipAclHardening -Now $At
                $tickets = @(Import-Csv -LiteralPath $path)
                [PSCustomObject]@{
                    Critical = @($tickets | Where-Object Risk -eq 'Critical')[0]
                    Bulk     = @($tickets | Where-Object { -not $_.ContactEmail -and $_.Risk -eq 'High' })[0]
                    Moderate = @($tickets | Where-Object Risk -eq 'Moderate')[0]
                    All      = $tickets
                }
            }
        }

        It 'works to the nudge before 2026-09-01' {
            $t = Get-TicketsAt -At $script:BeforeNudge -Name 'before-nudge'
            $t.Critical.DueDate | Should -Be '2026-09-01'
            $t.Bulk.Description | Should -Match 'rather than waiting for the Microsoft-managed default'
            $t.Moderate.DueDate | Should -Be '2027-02-01'
        }

        It 'works to the cutoff between the two dates, without telling anyone to wait for the nudge' {
            $t = Get-TicketsAt -At $script:BeforeCutoff -Name 'before-cutoff'
            $t.Critical.DueDate | Should -Be '2027-02-01'
            $t.Critical.Description | Should -Match 'is retired on 2027-02-01 this account cannot satisfy MFA'
            $t.Bulk.Description | Should -Match 'has been in effect since 2026-09-01'
            $t.Bulk.Description | Should -Not -Match 'rather than waiting'
            $t.Bulk.Description | Should -Match 'are stopped at sign-in on 2027-02-01'
            $t.Moderate.DueDate | Should -Be '2027-02-01'
        }

        It 'is due on the day it is raised after 2027-02-01, never on a date already gone by' {
            # A ticket due in the past lands in the PSA overdue on arrival.
            $t = Get-TicketsAt -At $script:AfterCutoff -Name 'after-cutoff'
            foreach ($ticket in $t.All) {
                $ticket.DueDate | Should -Be '2027-02-15' -Because "$($ticket.Summary) was raised on 2027-02-15"
            }
        }

        It 'describes the retirement as past after 2027-02-01' {
            $t = Get-TicketsAt -At $script:AfterCutoff -Name 'after-cutoff-wording'
            $t.Critical.Description | Should -Match 'was retired on 2027-02-01'
            $t.Critical.Description | Should -Not -Match 'is retired on 2027-02-01|will\s+be blocked'
            $t.Bulk.Description | Should -Match 'have been stopped at sign-in since 2027-02-01'
            $t.Bulk.Description | Should -Not -Match 'are stopped at sign-in on 2027-02-01'
        }

        It 'dates a UTC instant by the local day it falls on, as the output file is' {
            # The script passes its UTC start time. 23:30 UTC on 31 January is already
            # 1 February east of UTC and still 31 January west of it.
            $instant = [datetime]::new(2027, 1, 31, 23, 30, 0, [System.DateTimeKind]::Utc)
            $localDay = $instant.ToLocalTime().Date
            $t = Get-TicketsAt -At $instant -Name 'utc-instant'
            $expected = if ($localDay -ge [datetime]'2027-02-01') { $localDay.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { '2027-02-01' }
            $t.Critical.DueDate | Should -Be $expected
        }
    }

    Context 'a row on the later date works to it' {
        # Microsoft gives active Global Administrators and external users until 2027-07-01.
        # Their tickets say so and fall due on that date, not on 1 February; once it too has
        # passed they read as now and fall due on the day raised. Priority is unchanged.
        BeforeAll {
            function Get-LaterTicketAt {
                param([datetime]$At, [string]$Name)
                $critical = New-HighRow -Name 'Root' -Blocked $true -Admin $true
                $critical.Risk = 'Critical'
                $critical | Add-Member -NotePropertyName RetirementDate -NotePropertyValue '2027-07-01'
                $high = New-HighRow -Name 'Guest' -Blocked $true
                $high | Add-Member -NotePropertyName RetirementDate -NotePropertyValue '2027-07-01'
                $path = Join-Path $script:TicketDir "${Name}_Tickets.csv"
                $null = New-TicketExport -Rows @($critical, $high) -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $At
                $tickets = @(Import-Csv -LiteralPath $path)
                [PSCustomObject]@{
                    Critical = @($tickets | Where-Object Risk -eq 'Critical')[0]
                    High     = @($tickets | Where-Object Risk -eq 'High')[0]
                }
            }
        }

        It 'is due on 2027-07-01 and says the account has until then, before 1 February' {
            $t = Get-LaterTicketAt -At $script:BeforeCutoff -Name 'later-before'
            $t.Critical.DueDate | Should -Be '2027-07-01'
            $t.High.DueDate | Should -Be '2027-07-01'
            $t.Critical.Priority | Should -Be 'P1 - Critical'
            ($t.Critical.Description -replace '\s+', ' ') | Should -Match 'this account has until 2027-07-01'
        }

        It 'is still due on 2027-07-01 between the two dates' {
            $t = Get-LaterTicketAt -At $script:AfterCutoff -Name 'later-between'
            $t.Critical.DueDate | Should -Be '2027-07-01'
            ($t.Critical.Description -replace '\s+', ' ') | Should -Match 'was retired on 2027-02-01, with no opt-out. As an active Global Administrator'
        }

        It 'reads as now and is due the day raised once 2027-07-01 has passed' {
            $t = Get-LaterTicketAt -At ([datetime]::new(2027, 8, 2, 9, 0, 0, [System.DateTimeKind]::Local)) -Name 'later-after'
            $t.Critical.DueDate | Should -Be '2027-08-02'
            $t.High.DueDate | Should -Be '2027-08-02'
            ($t.Critical.Description -replace '\s+', ' ') | Should -Match '2027-07-01, has passed too'
            $t.Critical.Description | Should -Not -Match 'has until'
        }

        It 'treats a row without the column, from an older export, as due on 2027-02-01' {
            $row = New-HighRow -Name 'Old' -Blocked $true
            $path = Join-Path $script:TicketDir 'older_Tickets.csv'
            $null = New-TicketExport -Rows @($row) -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
            @(Import-Csv -LiteralPath $path)[0].DueDate | Should -Be '2027-02-01'
        }
    }

    Context 'an external user with only a phone gets their own ticket' {
        # External users cannot register a passkey in the resource tenant yet (Learn, passkey
        # known issues), so the passkey ticket would send a technician after a fix that does
        # not exist. Their ticket names the group, gives the surviving-method advice, and
        # works to 2027-07-01.
        BeforeAll {
            function New-ExternalRow {
                param([string]$Name)
                $row = New-HighRow -Name $Name -Blocked $true
                $row.UserType = 'Guest'
                $row | Add-Member -NotePropertyName RetirementDate -NotePropertyValue '2027-07-01'
                $row | Add-Member -NotePropertyName ExternalUser -NotePropertyValue $true
                $row
            }
            function Get-ExternalTicketAt {
                param([datetime]$At, [string]$Name)
                $path = Join-Path $script:TicketDir "${Name}_Tickets.csv"
                $null = New-TicketExport -Rows @(New-ExternalRow -Name 'Ext') -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $At
                @(Import-Csv -LiteralPath $path)[0]
            }
        }

        It 'has its own heading and summary, and never asks for a passkey' {
            $t = Get-ExternalTicketAt -At $script:BeforeCutoff -Name 'external-before'
            $t.Description | Should -Match 'EXTERNAL USER WITH ONLY A PHONE FOR MFA'
            $t.Description | Should -Not -Match 'USER AT RISK OF BEING STOPPED'
            $t.Summary | Should -Match '^MFA method migration \(external user\)'
            ($t.Description -replace '\s+', ' ') | Should -Match 'Microsoft Authenticator or another surviving method in this tenant'
            ($t.Description -replace '\s+', ' ') | Should -Match 'trust MFA from their home tenant in cross-tenant access settings'
            $t.Description | Should -Not -Match 'Direct the user to register a passkey'
            $t.Description | Should -Not -Match 'locked out'
            $t.Priority | Should -Be 'P2 - High'
        }

        It 'is due on 2027-07-01 before then, and on the day raised once it has passed' {
            # Not the 2026-09-01 nudge: it asks for a passkey, which they cannot register here.
            (Get-ExternalTicketAt -At $script:BeforeNudge -Name 'external-before-nudge').DueDate | Should -Be '2027-07-01'
            (Get-ExternalTicketAt -At $script:AfterCutoff -Name 'external-between').DueDate | Should -Be '2027-07-01'
            (Get-ExternalTicketAt -At ([datetime]::new(2027, 8, 2, 9, 0, 0, [System.DateTimeKind]::Local)) -Name 'external-after').DueDate | Should -Be '2027-08-02'
        }

        It 'gives a privileged external user the external ticket, kept at P1 and naming the role' {
            # The privileged ticket's step 2 is "register a FIDO2 security key or platform
            # passkey", which an external user cannot do in this tenant. The external body
            # applies; the privilege stays visible in the priority, summary and body.
            $row = New-ExternalRow -Name 'Partner'
            $row.Risk = 'Critical'
            $row.IsAdmin = $true
            $row | Add-Member -NotePropertyName PrivilegeSource -NotePropertyValue 'Exchange Administrator'
            $path = Join-Path $script:TicketDir 'external-privileged_Tickets.csv'
            $null = New-TicketExport -Rows @($row) -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $script:BeforeNudge
            $t = @(Import-Csv -LiteralPath $path)[0]
            $t.Description | Should -Match 'EXTERNAL USER WITH ONLY A PHONE FOR MFA'
            $t.Description | Should -Not -Match 'PRIVILEGED ACCOUNT AT RISK'
            $t.Description | Should -Not -Match 'Register a FIDO2 security key or platform passkey'
            $t.Description | Should -Match 'Privileged access: Exchange Administrator'
            $t.Summary | Should -Match '^MFA method migration \(privileged external user\)'
            $t.Priority | Should -Be 'P1 - Critical'
            $t.Risk | Should -Be 'Critical'
            $t.DueDate | Should -Be '2027-07-01'
        }

        It 'names the registration report when discovery found no role for a privileged external user' {
            $row = New-ExternalRow -Name 'Partner'
            $row.Risk = 'Critical'
            $row.IsAdmin = $true
            $path = Join-Path $script:TicketDir 'external-privileged-report_Tickets.csv'
            $null = New-TicketExport -Rows @($row) -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
            @(Import-Csv -LiteralPath $path)[0].Description | Should -Match 'Privileged access: admin per registration report'
        }

        It 'gives a privileged external user who holds a surviving method the external advice too' {
            # Not phone-only, so not stopped at retirement, but the privileged ticket's FIDO2
            # step is still one they cannot follow here. The row's own NextStep is the
            # privileged passkey instruction in an export from before this change, so the
            # ticket must not take its Next step from the row.
            $row = New-HighRow -Name 'Partner' -Blocked $false -Admin $true
            $row.Risk = 'Critical'
            $row.NextStep = 'Schedule a session and register a FIDO2 security key or platform passkey.'
            $row | Add-Member -NotePropertyName RetirementDate -NotePropertyValue '2027-07-01'
            $row | Add-Member -NotePropertyName ExternalUser -NotePropertyValue $true
            $row | Add-Member -NotePropertyName PrivilegeSource -NotePropertyValue 'Exchange Administrator'
            $path = Join-Path $script:TicketDir 'external-privileged-surviving_Tickets.csv'
            $null = New-TicketExport -Rows @($row) -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
            $t = @(Import-Csv -LiteralPath $path)[0]
            $t.Description | Should -Match 'PRIVILEGED EXTERNAL USER WITH A PHONE METHOD'
            $t.Description | Should -Not -Match 'ONLY A PHONE'
            $t.Description | Should -Not -Match 'PRIVILEGED ACCOUNT AT RISK'
            $t.Description | Should -Not -Match 'FIDO2 security key'
            $t.Description | Should -Match 'Privileged access: Exchange Administrator'
            $t.Description | Should -Match 'passkeys-fido2#known-issues'
            ($t.Description -replace '\s+', ' ') | Should -Match 'already hold'
            $t.Summary | Should -Match '^MFA method migration \(privileged external user\)'
            $t.Priority | Should -Be 'P1 - Critical'
            $t.DueDate | Should -Be '2027-07-01'
        }

        It 'gives a High-band external user who is not phone-only the external advice, not the campaign' {
            # The High ticket and NextStep say "include in the passkey registration campaign",
            # but the campaign lists leave external users out and they cannot register one here.
            $row = New-HighRow -Name 'Visitor' -Blocked $false
            $row.UserType = 'Guest'
            $row.NextStep = 'Include in the passkey registration campaign.'
            $row | Add-Member -NotePropertyName RetirementDate -NotePropertyValue '2027-07-01'
            $row | Add-Member -NotePropertyName ExternalUser -NotePropertyValue $true
            $path = Join-Path $script:TicketDir 'external-high-surviving_Tickets.csv'
            $null = New-TicketExport -Rows @($row) -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
            $t = @(Import-Csv -LiteralPath $path)[0]
            $t.Description | Should -Match 'EXTERNAL USER IN SMS/VOICE POLICY SCOPE'
            $t.Description | Should -Not -Match 'ONLY A PHONE|USER AT RISK OF BEING STOPPED|PRIVILEGED'
            $t.Description | Should -Not -Match 'Include in the passkey registration campaign|Direct the user to register a passkey'
            $t.Description | Should -Match 'passkeys-fido2#known-issues'
            ($t.Description -replace '\s+', ' ') | Should -Match 'Leave them out of the passkey registration campaign'
            $t.Summary | Should -Match '^MFA method migration \(external user\)'
            $t.Priority | Should -Be 'P2 - High'
            $t.DueDate | Should -Be '2027-07-01'
        }

        It 'names external users who are not phone-only apart in a batched ticket' {
            $outside = New-HighRow -Name 'Outside' -Blocked $false
            $outside | Add-Member -NotePropertyName RetirementDate -NotePropertyValue '2027-07-01'
            $outside | Add-Member -NotePropertyName ExternalUser -NotePropertyValue $true
            $rows = @(New-HighRow -Name 'Filler' -Blocked $false; $outside)
            $path = Join-Path $script:TicketDir 'external-surviving-batched_Tickets.csv'
            $null = New-TicketExport -Rows $rows -Path $path -Customer 'Fabrikam' -MaxIndividual 0 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
            $bulk = @(Import-Csv -LiteralPath $path | Where-Object { -not $_.ContactEmail })[0]
            $bulk.Description | Should -Match '1 is an external user who is not phone-only[^\n]*outside@'
        }

        It 'leaves an internal privileged user on the privileged ticket' {
            $row = New-HighRow -Name 'Admin' -Blocked $false -Admin $true
            $row.Risk = 'Critical'
            $row | Add-Member -NotePropertyName ExternalUser -NotePropertyValue $false
            $path = Join-Path $script:TicketDir 'internal-privileged_Tickets.csv'
            $null = New-TicketExport -Rows @($row) -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
            @(Import-Csv -LiteralPath $path)[0].Description | Should -Match 'PRIVILEGED ACCOUNT AT RISK'
        }

        It 'names external users apart from the stranded in a batched ticket' {
            $rows = @(
                New-HighRow -Name 'Filler' -Blocked $false
                New-HighRow -Name 'Inside' -Blocked $true
                New-ExternalRow -Name 'Outside'
            )
            $path = Join-Path $script:TicketDir 'external-batched_Tickets.csv'
            $null = New-TicketExport -Rows $rows -Path $path -Customer 'Fabrikam' -MaxIndividual 0 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
            $bulk = @(Import-Csv -LiteralPath $path | Where-Object { -not $_.ContactEmail })[0]
            $bulk.Description | Should -Match 'Of these, 1 hold a phone as their ONLY method that satisfies MFA[^\n]*inside@'
            $bulk.Description | Should -Not -Match 'Work those first:[^\n]*outside@'
            $bulk.Description | Should -Match 'Separately, 1 is an external user[^\n]*outside@'
        }

        It 'does not say everyone holds a surviving method when the only stranded are external' {
            $rows = @(New-HighRow -Name 'Filler' -Blocked $false; New-ExternalRow -Name 'Outside')
            $path = Join-Path $script:TicketDir 'external-only-batched_Tickets.csv'
            $null = New-TicketExport -Rows $rows -Path $path -Customer 'Fabrikam' -MaxIndividual 0 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
            $bulk = @(Import-Csv -LiteralPath $path | Where-Object { -not $_.ContactEmail })[0]
            $bulk.Description | Should -Not -Match 'each holds a method that survives'
            $bulk.Description | Should -Match 'Of these, 1 is an external user'
        }

        It 'names external users in the Moderate ticket with a method they can actually confirm, <When>' -ForEach @(
            @{ When = 'before 1 July'; At = [datetime]::new(2026, 12, 11, 9, 0, 0, [System.DateTimeKind]::Local); Tense = 'cannot be registered for external users in this tenant\s+yet' }
            @{ When = 'after 1 July'; At = [datetime]::new(2027, 8, 2, 9, 0, 0, [System.DateTimeKind]::Local); Tense = 'could not be registered for external users in this tenant\s+when assessed' }
        ) {
            # Step 4 says remove the phone once a phishing-resistant method is confirmed. For
            # an external user that is a passkey, which cannot be registered for them here.
            $internal = New-HighRow -Name 'Stale' -Blocked $false
            $internal.Risk = 'Moderate'
            $external = New-ExternalRow -Name 'Outside'
            $external.Risk = 'Moderate'
            $external.BlockedAtRetirement = $false
            $path = Join-Path $script:TicketDir "moderate-external-$($At.Year)_Tickets.csv"
            $null = New-TicketExport -Rows @($internal, $external) -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $At
            $t = @(Import-Csv -LiteralPath $path | Where-Object Risk -eq 'Moderate')[0]
            $t.Description | Should -Match "5\. Of these, 1 is an external user\. A passkey $Tense"
            $t.Description | Should -Match 'passkeys-fido2#known-issues'
            ($t.Description -replace '\s+', ' ') | Should -Match 'confirm Microsoft Authenticator or another surviving method here, or trust MFA from their home tenant'
            $t.Description | Should -Match 'outside@fabrikam-example\.com'
            $t.Description | Should -Not -Match 'stale@fabrikam-example\.com\s*$'
        }

        It 'adds no external step to a Moderate ticket with no external users' {
            $internal = New-HighRow -Name 'Stale' -Blocked $false
            $internal.Risk = 'Moderate'
            $path = Join-Path $script:TicketDir 'moderate-internal_Tickets.csv'
            $null = New-TicketExport -Rows @($internal) -Path $path -Customer 'Fabrikam' -MaxIndividual 5 -History @{} -SkipAclHardening -Now $script:BeforeCutoff
            $t = @(Import-Csv -LiteralPath $path | Where-Object Risk -eq 'Moderate')[0]
            $t.Description | Should -Not -Match '5\. Of these'
            $t.Description | Should -Not -Match 'external'
        }
    }
}

Describe 'The work queue and the headline number are the same people' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @(
                'Get-PropertyValue'
                'Test-RowFlag'
                'Get-SignInAgeSortKey'
                'Get-FriendlyMethodName'
                'Get-FriendlySignInAge'
                'Get-ActionListEntry'
                'New-ActionList'
            ))
        $script:NoReportRowMarker = '(no row in registration report)'
        $script:SignInAgeNever = '(none recorded)'
        $script:SignInAgeUnavailable = '(not available)'
        $script:StaleSignInDays = 90
    }

    It 'lists a stranded user even if a future band put them outside Critical/High/Moderate' {
        # Cannot happen with the current classification, and that is the point: if it ever
        # can, the count says one thing and the queue another, and nobody notices.
        $row = [PSCustomObject]@{
            Risk = 'Low'; BlockedAtRetirement = 'True'; IsAdmin = 'False'; DisplayName = 'Edge Case'
            UserPrincipalName = 'edge@fabrikam-example.com'; UserType = 'Member'; PerUserMfaState = 'disabled'
            DaysSinceLastSignIn = '2'; InSmsPolicyScope = 'True'; InVoicePolicyScope = 'False'
            PhoneMethodsRegistered = 'mobilePhone'; AllMethodsRegistered = 'mobilePhone'
        }
        $list = @(New-ActionList -Rows @($row))
        $list.Count | Should -Be 1
        $list[0].Priority | Should -Be '1 - Lockout'
    }

    It 'still leaves an ordinary Low user off the queue' {
        $row = [PSCustomObject]@{
            Risk = 'Low'; BlockedAtRetirement = 'False'; IsAdmin = 'False'; DisplayName = 'Fine'
            UserPrincipalName = 'fine@fabrikam-example.com'; UserType = 'Member'; PerUserMfaState = 'disabled'
            DaysSinceLastSignIn = '2'; InSmsPolicyScope = 'True'; InVoicePolicyScope = 'False'
            PhoneMethodsRegistered = 'mobilePhone'; AllMethodsRegistered = 'mobilePhone; passKeyDeviceBound'
        }
        @(New-ActionList -Rows @($row)).Count | Should -Be 0
    }

    It 'tells an external user with only a phone apart, with a fix that is not a passkey, on their own date' {
        # Imported CSV strings, as a re-run from an export would pass them.
        $row = [PSCustomObject]@{
            Risk = 'High'; BlockedAtRetirement = 'True'; IsAdmin = 'False'; DisplayName = 'Partner'
            UserPrincipalName = 'partner_contoso-example.com#EXT#@fabrikam-example.com'; UserType = 'Guest'; PerUserMfaState = 'disabled'
            DaysSinceLastSignIn = '2'; InSmsPolicyScope = 'True'; InVoicePolicyScope = 'False'
            PhoneMethodsRegistered = 'mobilePhone'; AllMethodsRegistered = 'mobilePhone'
            RetirementDate = '2027-07-01'; ExternalUser = 'True'
        }
        $entry = @(New-ActionList -Rows @($row))[0]
        $entry.Priority | Should -Be '1 - Lockout'
        $entry.Problem | Should -Match '^External user'
        $entry.Problem | Should -Match 'after 2027-07-01'
        $entry.DoThis | Should -Match 'Microsoft Authenticator or another surviving method'
        $entry.DoThis | Should -Not -Match 'passkey'
    }

    It 'gives external users who are not phone-only a fix that is not a passkey, <Case>' -ForEach @(
        # A passkey cannot be registered for external users in the resource tenant, and the
        # campaign lists leave them out, so neither "register a FIDO2 key" nor "include in
        # the passkey campaign" is a step anyone can follow for them.
        @{ Case = 'admin'; Admin = 'True'; UserType = 'Member'; Legacy = 'disabled'; Priority = '2 - Admin' }
        @{ Case = 'guest'; Admin = 'False'; UserType = 'Guest'; Legacy = 'disabled'; Priority = '3 - Migrate' }
        @{ Case = 'B2B member'; Admin = 'False'; UserType = 'Member'; Legacy = 'disabled'; Priority = '3 - Migrate' }
        @{ Case = 'on legacy MFA'; Admin = 'False'; UserType = 'Member'; Legacy = 'enforced'; Priority = '3 - Migrate' }
    ) {
        $row = [PSCustomObject]@{
            Risk = 'High'; BlockedAtRetirement = 'False'; IsAdmin = $Admin; DisplayName = 'Partner'
            UserPrincipalName = 'partner_contoso-example.com#EXT#@fabrikam-example.com'; UserType = $UserType; PerUserMfaState = $Legacy
            DaysSinceLastSignIn = '2'; InSmsPolicyScope = 'True'; InVoicePolicyScope = 'False'
            PhoneMethodsRegistered = 'mobilePhone'; AllMethodsRegistered = 'mobilePhone; microsoftAuthenticatorPush'
            RetirementDate = '2027-07-01'; ExternalUser = 'True'
        }
        $entry = @(New-ActionList -Rows @($row))[0]
        $entry.Priority | Should -Be $Priority
        $entry.Problem | Should -Match '^External (user|admin)'
        $entry.DoThis | Should -Match 'Microsoft Authenticator or another surviving method'
        $entry.DoThis | Should -Match 'not register|cannot be registered|out of the passkey campaign'
        $entry.DoThis | Should -Not -Match 'FIDO2|register a passkey|Include in the passkey'
    }

    It 'keeps the legacy conversion step for an external user on legacy MFA' {
        $row = [PSCustomObject]@{
            Risk = 'High'; BlockedAtRetirement = 'False'; IsAdmin = 'False'; DisplayName = 'Partner'
            UserPrincipalName = 'partner_contoso-example.com#EXT#@fabrikam-example.com'; UserType = 'Member'; PerUserMfaState = 'enforced'
            DaysSinceLastSignIn = '2'; InSmsPolicyScope = 'True'; InVoicePolicyScope = 'False'
            PhoneMethodsRegistered = 'mobilePhone'; AllMethodsRegistered = 'mobilePhone; microsoftAuthenticatorPush'
            RetirementDate = '2027-07-01'; ExternalUser = 'True'
        }
        @(New-ActionList -Rows @($row))[0].DoThis | Should -Match 'legacy per-user MFA'
    }

    It 'asks the role owner about an external admin' {
        $row = [PSCustomObject]@{
            Risk = 'Critical'; BlockedAtRetirement = 'False'; IsAdmin = 'True'; DisplayName = 'Partner'
            UserPrincipalName = 'partner_contoso-example.com#EXT#@fabrikam-example.com'; UserType = 'Member'; PerUserMfaState = 'disabled'
            DaysSinceLastSignIn = '2'; InSmsPolicyScope = 'True'; InVoicePolicyScope = 'False'
            PhoneMethodsRegistered = 'mobilePhone'; AllMethodsRegistered = 'mobilePhone; microsoftAuthenticatorPush'
            RetirementDate = '2027-07-01'; ExternalUser = 'True'
        }
        @(New-ActionList -Rows @($row))[0].DoThis | Should -Match 'still needs'
    }

    It 'gives an internal user the date on their row, not a fixed 2027-02-01' {
        $row = [PSCustomObject]@{
            Risk = 'Critical'; BlockedAtRetirement = 'True'; IsAdmin = 'True'; DisplayName = 'Root'
            UserPrincipalName = 'root@fabrikam-example.com'; UserType = 'Member'; PerUserMfaState = 'disabled'
            DaysSinceLastSignIn = '2'; InSmsPolicyScope = 'True'; InVoicePolicyScope = 'False'
            PhoneMethodsRegistered = 'mobilePhone'; AllMethodsRegistered = 'mobilePhone'
            RetirementDate = '2027-07-01'; ExternalUser = 'False'
        }
        $entry = @(New-ActionList -Rows @($row))[0]
        $entry.Problem | Should -Match '2027-07-01'
        $entry.Problem | Should -Not -Match 'External'
    }
}

Describe 'Numbers beside each other in one report agree with each other' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        $script:AssessmentText = Get-Content -Raw -LiteralPath (Get-AssessmentScriptPath)
    }

    It 'computes the executive-summary denominator over the same rows as its numerator' {
        # PasswordlessCapableInScope is counted over candidate rows, which never include an
        # Excluded user. The in-scope denominator beneath it has to leave them out too.
        $script:AssessmentText | Should -Match "InVoicePolicyScope\) -and \`$_\.Risk -ne 'Excluded' \}\)\.Count"
    }

    It 'carries the policy state on every CA policy named against a retiring strength' {
        # The green MFA line was already fixed to stop naming disabled policies as if they
        # enforced something. The yellow strength line one above it had the same problem.
        $script:AssessmentText | Should -Match "\[\`$\(\`$_\.State\)\] via strength"
    }
}

Describe 'Next-page links are followed only to the Graph host the read started on' {

    # @odata.nextLink is server-supplied and followed verbatim. Microsoft.Graph.Authentication
    # (2.41.2, observed) does not attach the token to a foreign host, but it does send the
    # request, and the reply would be read as this tenant's data.

    BeforeAll {
        . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @('Get-PropertyValue', 'Get-GraphCollection'))
        function Invoke-GraphGet {
            param($Uri)
            $script:Requested.Add($Uri)
            if ($script:Requested.Count -eq 1) {
                return [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 'u1' }); '@odata.nextLink' = $script:NextLink }
            }
            [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 'u2' }) }
        }
    }

    BeforeEach { $script:Requested = [System.Collections.Generic.List[string]]::new() }

    It 'follows a next page on the same host, keeping its path and query exactly' {
        $script:NextLink = 'https://graph.microsoft.com/v1.0/users?$select=id&$top=999&$skiptoken=X%2BY%3D'
        $result = @(Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/users?$select=id&$top=999')
        $result.Count | Should -Be 2
        $script:Requested[1] | Should -BeExactly $script:NextLink
    }

    It 'accepts a host that differs only in letter case' {
        $script:NextLink = 'https://Graph.Microsoft.com/beta/users?$skiptoken=1'
        @(Get-GraphCollection -Uri 'https://graph.microsoft.com/beta/users').Count | Should -Be 2
    }

    It 'refuses <Name> and requests nothing from it' -ForEach @(
        @{ Name = 'another host'; Link = 'https://attacker.example/v1.0/users?$skiptoken=1' }
        @{ Name = 'plain HTTP to the Graph host'; Link = 'http://graph.microsoft.com/v1.0/users?$skiptoken=1' }
        @{ Name = 'a look-alike suffix'; Link = 'https://graph.microsoft.com.attacker.example/v1.0/users' }
        @{ Name = 'a look-alike prefix'; Link = 'https://evilgraph.microsoft.com/v1.0/users' }
        @{ Name = 'user info before the host'; Link = 'https://graph.microsoft.com@attacker.example/v1.0/users' }
        @{ Name = 'credentials in user info'; Link = 'https://user:pass@graph.microsoft.com/v1.0/users' }
        @{ Name = 'a different port'; Link = 'https://graph.microsoft.com:8443/v1.0/users' }
        @{ Name = 'a relative link'; Link = '/v1.0/users?$skiptoken=1' }
        @{ Name = 'a scheme-relative link'; Link = '//attacker.example/v1.0/users' }
    ) {
        $script:NextLink = $Link
        { Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/users' } | Should -Throw '*unexpected destination*'
        $script:Requested.Count | Should -Be 1 -Because 'the foreign link must never be requested'
    }
}

Describe 'Days since sign-in count whole days elapsed' {
    # The age was a fractional TotalDays cast to [int], which rounds: a user last seen 89 days
    # and 12 hours ago read 90, crossed StaleSignInDays, and was flagged STALE in the fix
    # script and the action list while still inside the 90-day window.

    BeforeAll {
        . (Import-ScriptFunction -Path (Get-AssessmentScriptPath) -Name @('Get-PropertyValue', 'Get-SignInAge'))
        $script:SignInAgeNever = '(none recorded)'
        $script:SignInAgeUnavailable = '(not available)'
        $script:AgeNow = [datetime]::new(2026, 12, 10, 12, 0, 0, [System.DateTimeKind]::Utc)
    }

    It 'reads <Hours> hours since sign-in as <Days> days' -ForEach @(
        @{ Hours = 89 * 24 + 12; Days = 89 }
        @{ Hours = 89 * 24 + 23; Days = 89 }
        @{ Hours = 90 * 24; Days = 90 }
        @{ Hours = 11; Days = 0 }
        @{ Hours = 13; Days = 0 }
    ) {
        $signedIn = $script:AgeNow.AddHours(-$Hours).ToString('o')
        $activity = [pscustomobject]@{ lastSuccessfulSignInDateTime = $signedIn }
        Get-SignInAge -SignInActivity $activity -Now $script:AgeNow | Should -Be $Days
    }
}
