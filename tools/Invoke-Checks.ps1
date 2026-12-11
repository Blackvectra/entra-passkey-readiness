#!/usr/bin/env pwsh
#Requires -Version 7.4
<#
.SYNOPSIS
    Runs every check CI runs: module presence, PSScriptAnalyzer, Pester.

.DESCRIPTION
    One command, used by CI, the pre-push hook and contributors alike, so a
    local green means the same thing as a CI green.

    The module check comes first and throws, because Invoke-ScriptAnalyzer
    with the module absent is a CommandNotFoundException that, depending on
    how it is invoked, can look indistinguishable from a clean run.

    Exits 0 only when both modules are present, the analyzer reports no
    finding, and every test passes.

.PARAMETER TestResultPath
    Optional NUnit XML path for Pester results (CI uploads it).

.PARAMETER AllZones
    Runs every check once per time zone CI uses (UTC, Pacific/Auckland,
    America/Chicago), one after another, and exits 0 only if all of them
    pass. Linux and macOS only: TZ is read when pwsh starts, and Windows
    ignores it. Sequential on purpose: the end-to-end tests write into the
    repository's reports folder, and parallel suites have collided there.

.EXAMPLE
    ./tools/Invoke-Checks.ps1

.EXAMPLE
    ./tools/Invoke-Checks.ps1 -AllZones
#>
[CmdletBinding()]
param(
    [string]$TestResultPath,
    [switch]$AllZones
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

if ($AllZones) {
    if ($IsWindows) {
        Write-Error 'Windows ignores TZ, so -AllZones cannot change the zone here. Run it on Linux or macOS, or rely on CI.'
        exit 2
    }
    if ($TestResultPath) {
        Write-Error '-AllZones writes no test result file; each zone would overwrite the last.'
        exit 2
    }
    # The zones of the CI matrix in .github/workflows; a test keeps the two lists equal.
    $zones = @('UTC', 'Pacific/Auckland', 'America/Chicago')
    $pwsh = Join-Path $PSHOME 'pwsh'
    $outcomes = foreach ($zone in $zones) {
        Write-Host "`n######## $zone ########" -ForegroundColor Cyan
        $previous = $env:TZ
        try {
            $env:TZ = $zone
            # Out-Host, because this loop's output is $outcomes: without it every line the
            # child prints is collected as an outcome and the suite's own output is hidden.
            & $pwsh -NoProfile -NonInteractive -File $PSCommandPath | Out-Host
            [PSCustomObject]@{ Zone = $zone; ExitCode = $LASTEXITCODE }
        }
        finally { $env:TZ = $previous }
    }
    Write-Host "`n== All zones =="
    foreach ($outcome in $outcomes) {
        Write-Host ('{0,-20} {1}' -f $outcome.Zone, $(if ($outcome.ExitCode -eq 0) { 'passed' } else { "FAILED (exit $($outcome.ExitCode))" })) `
            -ForegroundColor $(if ($outcome.ExitCode -eq 0) { 'Green' } else { 'Red' })
    }
    if (@($outcomes | Where-Object ExitCode -ne 0).Count -gt 0) { exit 1 }
    exit 0
}
$inCi = [bool]$env:GITHUB_ACTIONS

$pester = Get-Module -ListAvailable Pester |
    Where-Object { $_.Version -ge [version]'5.5.0' } |
    Sort-Object Version -Descending | Select-Object -First 1
$analyzer = Get-Module -ListAvailable PSScriptAnalyzer |
    Sort-Object Version -Descending | Select-Object -First 1
$missing = @()
if (-not $pester) { $missing += 'Pester (>= 5.5.0)' }
if (-not $analyzer) { $missing += 'PSScriptAnalyzer' }
if ($missing) {
    Write-Error "Missing module(s): $($missing -join ', '). See CONTRIBUTING.md for the install commands."
    exit 2
}
Write-Host "Pester $($pester.Version), PSScriptAnalyzer $($analyzer.Version)"
# Day counts and file dates depend on the local zone, and CI runs the suite in more than one,
# so say which zone this run is in: a failure that only one leg shows is read by its zone.
$utcOffset = [System.TimeZoneInfo]::Local.GetUtcOffset([datetime]::Now)
Write-Host ('Time zone: {0} (UTC{1}{2:hh\:mm})' -f [System.TimeZoneInfo]::Local.Id, $(if ($utcOffset -lt [timespan]::Zero) { '-' } else { '+' }), $utcOffset.Duration())
Import-Module $pester -Force
Import-Module $analyzer -Force

$failed = $false

Write-Host "`n== PSScriptAnalyzer =="
$findings = @(Invoke-ScriptAnalyzer -Path $repoRoot -Recurse -Settings (Join-Path $repoRoot 'PSScriptAnalyzerSettings.psd1'))
if ($findings.Count -gt 0) {
    $findings | Format-Table -AutoSize RuleName, Severity, ScriptName, Line, Message | Out-String -Width 300 | Write-Host
    if ($inCi) {
        foreach ($f in $findings) {
            $level = if ($f.Severity -eq 'Error') { 'error' } else { 'warning' }
            $file = [IO.Path]::GetRelativePath($repoRoot, $f.ScriptPath)
            Write-Host "::$level file=$file,line=$($f.Line)::$($f.RuleName): $($f.Message)"
        }
    }
    Write-Host "PSScriptAnalyzer reported $($findings.Count) finding(s)." -ForegroundColor Red
    $failed = $true
} else {
    Write-Host 'No findings.'
}

Write-Host "`n== Pester =="
$config = New-PesterConfiguration
$config.Run.Path = (Join-Path $repoRoot 'tests')
$config.Run.PassThru = $true
$config.Output.Verbosity = if ($inCi) { 'Detailed' } else { 'Normal' }
if ($TestResultPath) {
    $config.TestResult.Enabled = $true
    $config.TestResult.OutputPath = $TestResultPath
}
$result = Invoke-Pester -Configuration $config
if ($result.Result -ne 'Passed') {
    Write-Host "Pester: $($result.FailedCount) failed, $($result.FailedBlocksCount) block(s) failed." -ForegroundColor Red
    $failed = $true
}

if ($failed) { exit 1 }
Write-Host "`nAll checks passed." -ForegroundColor Green
exit 0
