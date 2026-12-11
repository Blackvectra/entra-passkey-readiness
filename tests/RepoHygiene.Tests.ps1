#Requires -Version 7.4
#Requires -Modules Pester

# Structural checks on the repository itself.
#
# These exist because the repository shipped with every file at the root while the
# README, the script help text, and the .gitignore negations all referenced docs/ and
# examples/ paths. Nothing failed loudly: the links 404'd on GitHub, and the
# !examples/tenants.sample.csv negation silently could not rescue a file that lived
# somewhere else. Layout drift is invisible to a human reviewer and trivial for CI.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot

    # Filename suffixes that mean "this is tenant evidence". Kept in one place because two
    # tests use them: one looks for such files in the repo, the other checks this list has
    # not fallen behind the names the scripts write.
    $script:EvidenceSuffixes = @(
        '_ActionList\.csv$'
        '_RemediationGroup\.csv$'
        '_Tickets\.csv$'
        '_SmsVoiceUsers_NoPasskey\.csv$'
        '_NoPasskey_Nonprivileged\.csv$'
        '_CampaignGroup_Import\.csv$'
        '_MfaSatisfied\.csv$'
        '_MfaNeedsSetup\.csv$'
        '_TicketHistory\.json$'
        '^TicketHistory\.json$'
        # Passkey campaign: the audience and its excluded list name every active user; the
        # plan and change record name the group, its members and the break-glass accounts.
        '_CampaignAudience\.csv$'
        '_Excluded\.csv$'
        '_CampaignPlan\.json$'
        '_CampaignChange\.json$'
    )
}

Describe 'Repository layout' {

    Context 'Relative links in documentation' {

        It 'resolves every relative link in every markdown file' {
            $markdown = Get-ChildItem -Path $script:RepoRoot -Filter '*.md' -Recurse -File |
                Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' }

            $markdown | Should -Not -BeNullOrEmpty -Because 'the repo has documentation to check'

            $broken = foreach ($file in $markdown) {
                $content = Get-Content -LiteralPath $file.FullName -Raw
                foreach ($match in [regex]::Matches($content, '\[[^\]]*\]\(([^)\s]+)\)')) {
                    $target = $match.Groups[1].Value

                    # External links and pure anchors are out of scope for this check.
                    if ($target -match '^(https?:|mailto:|#)') { continue }

                    $target = ($target -split '#')[0]
                    if ([string]::IsNullOrWhiteSpace($target)) { continue }

                    $resolved = Join-Path (Split-Path -Parent $file.FullName) $target
                    if (-not (Test-Path -LiteralPath $resolved)) {
                        "$($file.Name) -> $target"
                    }
                }
            }

            $broken | Should -BeNullOrEmpty -Because "every relative link must resolve:`n$($broken -join "`n")"
        }
    }

    Context 'Gitignore negations' {

        It 'points every un-ignore rule at a path that actually exists' {
            # A negation like !examples/tenants.sample.csv only does anything if the file
            # is really at that path. When it is not, the tracked copy survives on inertia
            # and the next contributor to re-add the file finds git refusing it.
            $gitignore = Join-Path $script:RepoRoot '.gitignore'
            $negations = Get-Content -LiteralPath $gitignore |
                Where-Object { $_ -match '^!' } |
                ForEach-Object { $_.TrimStart('!').Trim() }

            $negations | Should -Not -BeNullOrEmpty -Because 'the .gitignore uses negations to allow fictional samples'

            $misplaced = foreach ($pattern in $negations) {
                # Skip wildcard patterns; only literal paths can be checked this way.
                if ($pattern -match '[*?\[]') { continue }
                if (Test-Path -LiteralPath (Join-Path $script:RepoRoot $pattern)) { continue }

                # A negation pointing at nothing is fine on its own; it is a common
                # convention to pre-declare one for a file the repo may add later. It is
                # only a defect when the named file exists somewhere else, because that
                # is exactly the layout drift this suite is here to catch.
                $leaf = Split-Path -Leaf $pattern
                $elsewhere = @(Get-ChildItem -Path $script:RepoRoot -Filter $leaf -Recurse -File |
                        Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' })

                if ($elsewhere.Count -gt 0) {
                    $actual = ($elsewhere | ForEach-Object {
                            $_.FullName.Substring($script:RepoRoot.Length).TrimStart('\', '/')
                        }) -join ', '
                    "!$pattern does not match the file, which is at: $actual"
                }
            }

            $misplaced | Should -BeNullOrEmpty -Because "a negation must match where the file really is:`n$($misplaced -join "`n")"
        }
    }

    Context 'Paths referenced from the scripts' {

        It 'resolves docs/ paths mentioned in script comments and help text' {
            $scripts = Get-ChildItem -Path $script:RepoRoot -Filter '*.ps1' -File

            $broken = foreach ($file in $scripts) {
                $content = Get-Content -LiteralPath $file.FullName -Raw
                # Trailing dot is excluded from the capture, or a reference at the end of
                # a sentence picks up the full stop and never resolves.
                foreach ($match in [regex]::Matches($content, '(?<path>(?:docs|examples)/[A-Za-z0-9._-]*[A-Za-z0-9])')) {
                    $target = $match.Groups['path'].Value
                    if (-not (Test-Path -LiteralPath (Join-Path $script:RepoRoot $target))) {
                        "$($file.Name) -> $target"
                    }
                }
            }

            $broken | Should -BeNullOrEmpty -Because "script references must resolve:`n$($broken -join "`n")"
        }
    }
}

Describe 'Scripts parse' {

    It 'parses <Name> with no syntax errors' -TestCases @(
        @{ Name = 'Get-EntraSmsVoiceMigrationImpact.ps1' }
        @{ Name = 'Invoke-EntraSmsVoiceSweep.ps1' }
        @{ Name = 'Compare-EntraSmsVoiceAssessment.ps1' }
        @{ Name = 'EntraSmsVoice.TenantProfile.ps1' }
    ) {
        $path = Join-Path $script:RepoRoot $Name
        $path | Should -Exist

        $errors = $null
        $tokens = $null
        [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) | Out-Null

        $errors.Count | Should -Be 0 -Because "$Name must parse: $($errors.Message -join '; ')"
    }
}

Describe 'Evidence hygiene' {

    It 'tracks no file that looks like a real tenant export' {
        # The .gitignore is a safety net, not a control. A real export names privileged
        # accounts and states which of them lack a phishing-resistant method; it belongs
        # in the client documentation store, never here.
        #
        # The name patterns are parenthesised as a group. Without that, `A -and B -or C`
        # binds as `(A -and B) -or C`, so the .git exclusion only guards the first pattern.
        $suspect = Get-ChildItem -Path $script:RepoRoot -Recurse -File |
            Where-Object {
                $_.FullName -notmatch '[\\/]\.git[\\/]' -and
                $_.FullName -notmatch '[\\/]examples[\\/]' -and
                (
                    $_.Name -match '^(EntraSmsVoiceMigrationImpact_|SweepSummary_)' -or
                    $_.Name -match ($script:EvidenceSuffixes -join '|')
                )
            }

        $suspect | Should -BeNullOrEmpty -Because "these look like live exports:`n$($suspect.Name -join "`n")"
    }

    It 'tracks no real Tenant Profile' {
        # A profile names a client, their tenant and the certificate used to read it. Only
        # the fictional example belongs in the repo; the .gitignore is the net, this is the check.
        $tracked = @(git -C $script:RepoRoot ls-files -- '*.profile.psd1' 'profiles/*')
        $real = @($tracked | Where-Object { $_ -ne 'examples/Example.profile.psd1' })

        $real | Should -BeNullOrEmpty -Because "real Tenant Profiles must never be committed:`n$($real -join "`n")"
    }

    It 'covers every artefact the scripts actually write' {
        # The check above went stale once already: outputs were renamed and the pattern
        # list was not, so the safety net silently stopped covering the new filenames.
        # Rather than trust a hand-maintained list, read the suffixes the scripts build and
        # require each one to be matched.
        $literals = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($file in Get-ChildItem -Path $script:RepoRoot -Filter '*.ps1' -File) {
            $content = Get-Content -LiteralPath $file.FullName -Raw
            foreach ($match in [regex]::Matches($content, "'(?<s>_[A-Za-z][A-Za-z_]*\.(?:csv|json))'")) {
                [void]$literals.Add($match.Groups['s'].Value)
            }
        }

        $literals.Count | Should -BeGreaterThan 0 -Because 'the scripts build output names from suffix literals'

        $uncovered = foreach ($suffix in $literals) {
            $sample = "EntraSmsVoiceMigrationImpact_Contoso_20260817$suffix"
            if ($sample -notmatch ($script:EvidenceSuffixes -join '|')) { $suffix }
        }

        $uncovered | Should -BeNullOrEmpty -Because "the evidence check does not cover:`n$($uncovered -join "`n")"
    }
}

Describe 'Functions do not reach into the script param block' {

    # A function that reads $SkipAclHardening out of ambient scope works when the script
    # calls it and breaks the moment anything else does -- a test, the sample generator --
    # because the variable simply is not there. Static analysis cannot see the read either,
    # so it reports the assignment in the caller as dead code. That combination failed CI
    # twice before the writers were given real parameters.
    #
    # Connect-AssessmentGraph is the one exception, and it is deliberate: it is the script's
    # own connect step, called once from one place, meaningless anywhere else.

    BeforeAll {
        $script:AllowedAmbientReaders = @('Connect-AssessmentGraph')
    }

    It 'takes shared settings as parameters rather than reading them out of scope' {
        $errors = $null
        $tokens = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            (Get-AssessmentScriptPath), [ref]$tokens, [ref]$errors)

        $scriptParams = @($ast.ParamBlock.Parameters.Name.VariablePath.UserPath)
        $offenders = @()

        foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            if ($fn.Name -in $script:AllowedAmbientReaders) { continue }

            $declared = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            if ($fn.Body.ParamBlock) {
                foreach ($p in $fn.Body.ParamBlock.Parameters) { [void]$declared.Add($p.Name.VariablePath.UserPath) }
            }
            foreach ($a in $fn.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
                if ($a.Left -is [System.Management.Automation.Language.VariableExpressionAst]) {
                    [void]$declared.Add($a.Left.VariablePath.UserPath)
                }
            }
            foreach ($f in $fn.FindAll({ $args[0] -is [System.Management.Automation.Language.ForEachStatementAst] }, $true)) {
                [void]$declared.Add($f.Variable.VariablePath.UserPath)
            }

            $ambient = @($fn.FindAll({ $args[0] -is [System.Management.Automation.Language.VariableExpressionAst] }, $true) |
                ForEach-Object { $_.VariablePath.UserPath } |
                Where-Object { $_ -in $scriptParams -and -not $declared.Contains($_) } |
                Sort-Object -Unique)

            if ($ambient.Count -gt 0) { $offenders += "$($fn.Name) reads $($ambient -join ', ')" }
        }

        $offenders -join ' | ' | Should -BeNullOrEmpty
    }
}

Describe 'App-only setup lists every permission the assessment requests' {

    # An app-only sweep set up from instructions that list fewer permissions than the script
    # requests is refused the privilege reads in every tenant, and every tenant's targeting
    # exports are withheld. The instructions said four after two more were added.

    BeforeAll {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Get-AssessmentScriptPath), [ref]$null, [ref]$null)
        $assignment = @($ast.FindAll({
                    $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                    $args[0].Left.Extent.Text -eq '$requiredScopes'
                }, $true))
        $assignment.Count | Should -Be 1
        $script:Scopes = @([scriptblock]::Create($assignment[0].Right.Extent.Text).Invoke())
        $script:Scopes.Count | Should -BeGreaterThan 4

        $root = Split-Path -Parent (Get-AssessmentScriptPath)
        $playbook = Get-Content -LiteralPath (Join-Path $root 'docs/Operations-Playbook.md') -Raw
        $start = $playbook.IndexOf('### 1. App registration and consent')
        $script:PlaybookSection = $playbook.Substring($start, $playbook.IndexOf('###', $start + 5) - $start)

        # The sweep's comment-based help, read as text: the .NOTES block is where an
        # operator setting up app-only access looks for the permission list.
        $sweep = Get-Content -LiteralPath (Get-SweepScriptPath) -Raw
        $notes = $sweep.IndexOf('.NOTES')
        $notes | Should -BeGreaterThan 0
        $script:SweepNotes = $sweep.Substring($notes, $sweep.IndexOf('#>', $notes) - $notes)
    }

    It 'names <_> in the playbook''s app registration step' -ForEach @(
        'Policy.Read.All', 'AuditLog.Read.All', 'User.Read.All', 'GroupMember.Read.All',
        'RoleManagement.Read.Directory', 'PrivilegedEligibilitySchedule.Read.AzureADGroup'
    ) {
        $_ | Should -BeIn $script:Scopes -Because 'the list here must match the script'
        $script:PlaybookSection | Should -Match ([regex]::Escape($_))
        $script:SweepNotes | Should -Match ([regex]::Escape($_))
    }

    It 'states the same count everywhere it states one' {
        $count = @('zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight')[$script:Scopes.Count]
        $root = Split-Path -Parent (Get-AssessmentScriptPath)
        (Get-Content -LiteralPath (Join-Path $root 'README.md') -Raw) | Should -Match "App-only runs need the same $count Graph permissions"
        $script:PlaybookSection | Should -Match "The $count permissions are required"
        $script:SweepNotes | Should -Match "require the $count Graph permissions"
        (Get-Content -LiteralPath (Get-AssessmentScriptPath) -Raw) | Should -Match "App-only: the same $count must be granted"
    }
}

Describe 'Security claims and source hygiene' {

    It 'names, for every control in SECURITY.md, the test that proves it' {
        # SECURITY.md has twice claimed protection the code did not give, and nothing
        # noticed. Each control row now names its proving test, or says "Not tested" out
        # loud, so a claim cannot quietly outlive the behaviour it describes.
        $text = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'SECURITY.md') -Raw
        $section = ($text -split '## Controls built into the code')[1] -split "`n## " | Select-Object -First 1
        $rows = @($section -split "`r?`n" | Where-Object { $_ -match '^\|' })

        $rows.Count | Should -BeGreaterThan 2
        $rows[0] | Should -Match '\|\s*Proven by\s*\|\s*$' -Because 'the table needs a Proven by column'

        foreach ($row in $rows[2..($rows.Count - 1)]) {
            $cell = ($row.Trim().Trim('|') -split '\|')[-1].Trim()
            if ($cell -eq 'Not tested') { continue }
            $named = @([regex]::Matches($cell, '`(tests/[^`]+\.Tests\.ps1)`') | ForEach-Object { $_.Groups[1].Value })
            $named | Should -Not -BeNullOrEmpty -Because "row '$($row.Substring(0, [Math]::Min(40, $row.Length)))' must name a test file or say Not tested"
            foreach ($file in $named) {
                Join-Path $script:RepoRoot $file | Should -Exist
            }
        }
    }

    It 'has no invisible or direction-changing characters in any script' {
        # Line and paragraph separators, zero-width characters and bidirectional overrides
        # can make code read differently from how it runs (Trojan Source). One once reached
        # a security regex here, caught only indirectly by an encoding rule.
        $pattern = '[\u200B-\u200F\u202A-\u202E\u2028\u2029\u2060-\u2064\u2066-\u2069]'
        $hits = foreach ($file in Get-ChildItem -Path $script:RepoRoot -Filter '*.ps1' -Recurse -File) {
            $lineNo = 0
            foreach ($line in [System.IO.File]::ReadAllLines($file.FullName)) {
                $lineNo++
                if ($line -match $pattern) { "$($file.Name):$lineNo" }
            }
        }
        $hits | Should -BeNullOrEmpty
    }
}

Describe 'Line endings and file modes survive a commit' {
    # Both guard properties that only another platform would otherwise reveal: CRLF only
    # bites on a Windows checkout, and a missing executable bit only on Linux and macOS.

    BeforeAll {
        $script:TrackedFiles = @(git -C $script:RepoRoot ls-files -s)
    }

    It 'pins LF for every text file in .gitattributes' {
        $attributes = Join-Path $script:RepoRoot '.gitattributes'
        $attributes | Should -Exist
        (Get-Content -LiteralPath $attributes) -match '^\*\s+.*\beol=lf\b' |
            Should -Not -BeNullOrEmpty -Because 'here-strings take the line endings of the checkout'
    }

    It 'has no CRLF in scripts or published samples' {
        $paths = @(git -C $script:RepoRoot ls-files -- '*.ps1' '*.psm1' '*.psd1' 'examples/*')
        $paths | Should -Not -BeNullOrEmpty
        $crlf = @(foreach ($path in $paths) {
                $bytes = [System.IO.File]::ReadAllBytes((Join-Path $script:RepoRoot $path))
                for ($i = 0; $i -lt $bytes.Length - 1; $i++) {
                    if ($bytes[$i] -eq 13 -and $bytes[$i + 1] -eq 10) { $path; break }
                }
            })
        $crlf | Should -BeNullOrEmpty -Because "these contain CRLF:`n$($crlf -join "`n")"
    }

    It 'commits the documented ./ entry points as executable' {
        # CLAUDE.md, the README and the pre-push hook all run these as ./path.
        $expected = @('tools/Invoke-Checks.ps1', '.githooks/pre-push')
        $notExecutable = @(foreach ($path in $expected) {
                $entry = $script:TrackedFiles | Where-Object { ($_ -split "`t", 2)[1] -eq $path }
                if (-not $entry -or -not $entry.StartsWith('100755')) { $path }
            })
        $notExecutable | Should -BeNullOrEmpty -Because "git must store these as 100755: $($notExecutable -join ', ')"
    }

    It 'runs -AllZones in exactly the time zones CI runs' {
        # A zone added to the CI matrix and not to -AllZones would leave a failure that only
        # CI can show, which is what the local run exists to prevent.
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        $local = @(Get-ScriptArrayVariable -Path (Join-Path $script:RepoRoot 'tools/Invoke-Checks.ps1') -Name 'zones')
        $workflow = Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot '.github/workflows') -File |
            Where-Object { (Get-Content -LiteralPath $_.FullName -Raw) -match 'Invoke-Checks\.ps1' } |
            Select-Object -First 1
        $workflow | Should -Not -BeNullOrEmpty
        $ci = @(Select-String -LiteralPath $workflow.FullName -Pattern '^\s+(?:-\s+)?tz:\s*\[?([^\]\s]+)\]?\s*$' |
                ForEach-Object { $_.Matches[0].Groups[1].Value })
        $ci.Count | Should -BeGreaterThan 1
        @($local | Sort-Object) | Should -Be @($ci | Sort-Object -Unique)
    }

    It 'gives the executable PowerShell entry point a shebang' {
        # Without one, bash runs the file as a shell script and fails on the comment block.
        $first = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'tools/Invoke-Checks.ps1') -TotalCount 1
        $first | Should -Be '#!/usr/bin/env pwsh'
    }
}

Describe 'Functions take the clock as a parameter' {
    # The deadlines are hardcoded and the wording branches on them, so a function that reads
    # the clock in its body changes what it says on the day a deadline passes, with no commit
    # to blame. New-TicketExport did: the published sample tickets and a test would both have
    # changed on 2027-02-01. A function takes -Now with the clock as the parameter's default,
    # and the caller passes the assessment's time. Reads at the top level of a script, where
    # the run's time is decided once, and in param-block defaults are allowed. Found by AST,
    # so a comment naming the pattern does not trip it.

    BeforeAll {
        $script:FindClockReads = {
            param([System.Management.Automation.Language.Ast]$Ast)
            $Ast.FindAll({
                    param($node)
                    $isClock = $false
                    if ($node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Get-Date') {
                        # Get-Date with a date to format or convert is not a clock read; one
                        # with no date, or only -Format/-UFormat and the like, is.
                        $rest = @($node.CommandElements | Select-Object -Skip 1)
                        $givenDate = $false
                        for ($i = 0; $i -lt $rest.Count; $i++) {
                            $element = $rest[$i]
                            if ($element -is [System.Management.Automation.Language.CommandParameterAst]) {
                                if ($element.ParameterName -eq 'Date') { $givenDate = $true }
                                elseif ($null -eq $element.Argument -and $element.ParameterName -ne 'AsUTC') { $i++ }
                            }
                            else { $givenDate = $true }
                        }
                        $isClock = -not $givenDate
                    }
                    elseif ($node -is [System.Management.Automation.Language.MemberExpressionAst] -and $node.Static -and
                        $node.Expression -is [System.Management.Automation.Language.TypeExpressionAst] -and
                        $node.Expression.TypeName.FullName -in @('datetime', 'System.DateTime', 'datetimeoffset', 'System.DateTimeOffset') -and
                        $node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                        $node.Member.Value -in @('Now', 'UtcNow', 'Today')) {
                        $isClock = $true
                    }
                    if (-not $isClock) { return $false }
                    for ($parent = $node.Parent; $parent; $parent = $parent.Parent) {
                        if ($parent -is [System.Management.Automation.Language.ParamBlockAst]) { return $false }
                        if ($parent -is [System.Management.Automation.Language.FunctionDefinitionAst]) { return $true }
                    }
                    return $false
                }, $true)
        }

        # path|function -> why reading the clock there is the point, not a date decision.
        $script:ClockAllowed = @{
            'Get-EntraSmsVoiceMigrationImpact.ps1|Save-TicketHistory' = 'stamps when the history file was written; nothing branches on it'
        }
    }

    It 'recognizes the pattern it bans' {
        # Without this, a detector that matches nothing would pass every script.
        $sample = [System.Management.Automation.Language.Parser]::ParseInput(@'
function Read-Clock {
    param([datetime]$Now = (Get-Date), [datetime]$Utc = [datetime]::UtcNow)
    $a = Get-Date
    $b = Get-Date -Format 'yyyy'
    $c = [datetime]::Now
    $d = [DateTimeOffset]::UtcNow
    $e = [datetime]::Today
    $f = Get-Date -Date $Now -Format 'yyyy'
    $g = Get-Date $Now
    $h = [datetime]::MinValue
}
$top = Get-Date
'@, [ref]$null, [ref]$null)
        @(& $script:FindClockReads $sample).Count | Should -Be 5
    }

    It 'finds no function that reads the clock in its body' {
        $hits = foreach ($path in @(git -C $script:RepoRoot ls-files -- '*.ps1' | Where-Object { $_ -notlike 'tests/*' })) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile(
                (Join-Path $script:RepoRoot $path), [ref]$null, [ref]$null)
            foreach ($node in & $script:FindClockReads $ast) {
                $function = $node.Parent
                while ($function -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $function = $function.Parent }
                if (-not $script:ClockAllowed.ContainsKey("$path|$($function.Name)")) {
                    "${path}:$($node.Extent.StartLineNumber) ($($function.Name))"
                }
            }
        }
        $hits | Should -BeNullOrEmpty -Because 'take -Now with the clock as its default, and pass the assessment time from the caller'
    }

    It 'allows nothing that no longer reads the clock' {
        # An allowlist entry outliving its reason would quietly excuse the next read there.
        foreach ($key in $script:ClockAllowed.Keys) {
            $path, $name = $key -split '\|', 2
            $ast = [System.Management.Automation.Language.Parser]::ParseFile(
                (Join-Path $script:RepoRoot $path), [ref]$null, [ref]$null)
            $function = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
            $function | Should -Not -BeNullOrEmpty -Because "$key is on the allowlist"
            @(& $script:FindClockReads $function).Count | Should -BeGreaterThan 0 -Because "$key is allowlisted to read the clock"
        }
    }
}

Describe 'Day counts are never rounded from TotalDays' {
    # [int] on a fractional TotalDays rounds to the nearest whole day, so the answer depends on
    # the time of day the script runs. It shipped twice: the retirement countdown read 52 days
    # in the afternoon and 53 in the morning, and a user last seen 89.5 days ago read 90 and
    # was flagged stale. Count whole days elapsed with .Days, and days until a date with
    # ($date - $now.Date).Days. Found by AST, so a comment naming the pattern does not trip it.

    BeforeAll {
        $script:FindRoundedDays = {
            param([System.Management.Automation.Language.Ast]$Ast)
            $Ast.FindAll({
                    param($node)
                    $node -is [System.Management.Automation.Language.ConvertExpressionAst] -and
                    $node.Type.TypeName.FullName -in @('int', 'int32', 'long', 'int64', 'System.Int32', 'System.Int64') -and
                    $null -ne $node.Child.Find({
                            param($inner)
                            $inner -is [System.Management.Automation.Language.MemberExpressionAst] -and
                            $inner.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                            $inner.Member.Value -eq 'TotalDays'
                        }, $true)
                }, $true)
        }
    }

    It 'recognizes the pattern it bans' {
        # Without this, a detector that matches nothing would pass every script.
        $sample = [System.Management.Automation.Language.Parser]::ParseInput(
            '$a = [int]($x - $y).TotalDays; $b = [int][math]::Max(0, ($x - $y).TotalDays); $c = ($x - $y).Days',
            [ref]$null, [ref]$null)
        @(& $script:FindRoundedDays $sample).Count | Should -Be 2
    }

    It 'finds no script that casts TotalDays to an integer' {
        $hits = foreach ($path in @(git -C $script:RepoRoot ls-files -- '*.ps1')) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile(
                (Join-Path $script:RepoRoot $path), [ref]$null, [ref]$null)
            foreach ($node in & $script:FindRoundedDays $ast) { "${path}:$($node.Extent.StartLineNumber)" }
        }
        $hits | Should -BeNullOrEmpty -Because 'count whole days with .Days, not by rounding TotalDays'
    }
}
