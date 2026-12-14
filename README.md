# entra-passkey-readiness

[![CI](https://github.com/Blackvectra/entra-passkey-readiness/actions/workflows/ci.yml/badge.svg)](https://github.com/Blackvectra/entra-passkey-readiness/actions/workflows/ci.yml)
[![PowerShell 7+](https://img.shields.io/badge/PowerShell-7.4%2B-5391FE)](https://learn.microsoft.com/powershell/scripting/install/installing-powershell)
[![Read-only](https://img.shields.io/badge/Graph%20calls-GET%20only-0F9D6E)](#security)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Read-only PowerShell assessment that identifies which Microsoft Entra ID users are exposed to the retirement of Microsoft-provided SMS and voice authentication, and which are ready for passkeys.

It answers a question the Entra portal does not answer directly: **which specific users are both targeted by the SMS/voice Authentication Methods Policy and unable to satisfy MFA without it after the retirement date.**

Every Microsoft Graph call is a GET. It does not modify users, groups, policies, authentication methods, or registration campaigns, which is what makes it safe to run against a customer tenant during business hours without a change window.

---

## Table of contents

| Section | What it covers |
|---|---|
| [Overview](#overview) | The retirement timeline, and the two populations people conflate |
| [Components](#components) | The scripts, the shared helper, and what each one is for |
| [Prerequisites](#prerequisites) | Modules, roles, and Graph permissions |
| [Installation](#installation) | Getting the scripts onto a workstation that will run them |
| [Get started](#get-started) | The first run against one tenant |
| [Usage](#usage) | Estate sweeps, progress tracking, client reports, ticket queues |
| [Tenant Profiles](#tenant-profiles) | Switching client tenants with one name instead of six parameters |
| [Parameter reference](#parameter-reference) | Every parameter on all three scripts |
| [Output reference](#output-reference) | Console summary and CSV schema |
| [Risk classifications](#risk-classifications) | How the five bands are derived |
| [The window](#the-window) | Entering many tenants without hand-editing a CSV |
| [Estate roll-up](#estate-roll-up) | One page across every customer in a sweep |
| [AI client narrative](#ai-client-narrative) | An executive summary drafted by Claude from counts only, with your own API key |
| [Can they actually move?](#can-they-actually-move) | Whether the destination method is even enabled and in scope for the people being told to move |
| [Who actually gets stopped](#who-actually-gets-stopped) | The lockout population, which is not the same as the risk bands |
| [Who has MFA beyond SMS and voice](#who-has-mfa-beyond-sms-and-voice) | Per user and per tenant: who holds a method that keeps working, and who does not |
| [Who has a passkey](#who-has-a-passkey) | Passkey adoption: who has one registered and who does not, and why Windows Hello is not counted |
| [Coverage](#coverage-who-this-actually-finds) | Exactly who this finds, and who it does not |
| [Legacy per-user MFA](#legacy-per-user-mfa) | The exposure the modern policy cannot see |
| [Service accounts](#service-accounts-and-shared-mailboxes) | Keeping non-human accounts out of the work queue |
| [Fixing what it finds](#fixing-what-it-finds) | A reviewed script, never an automatic write |
| [Passkey registration campaign](#passkey-registration-campaign) | Active users into a group, and the registration campaign pointed at it |
| [Troubleshooting](#troubleshooting) | Common failures and what they mean |
| [Known limitations](#known-limitations) | Read before presenting results to a client |
| [Contributing](#contributing) | Tests, linting, and the read-only contract |
| [Security](#security) | Handling tenant evidence |

Further reading, all in [docs/](docs):

| Document | What it covers |
|---|---|
| [Operations Playbook](docs/Operations-Playbook.md) | Running this across an estate: where the time goes, what to automate first, and the recurring loop |
| [Risk Classification](docs/Risk-Classification.md) | The full derivation of the five bands, and the control-framework mapping |
| [MFA Enforcement](docs/MFA-Enforcement.md) | Why a Conditional Access policy is not the same as MFA being enforced |
| [Microsoft Migration Background](docs/Microsoft-Migration-Background.md) | Microsoft's own timeline, and where SMS and voice can hide in a tenant |
| [Passkey Campaign](docs/Passkey-Campaign.md) | Runbook: find active users, group them, and run the passkey registration campaign |

---

## Overview

Microsoft announced on July 13, 2026 that Microsoft-provided SMS and voice authentication in Entra ID is being retired, with passkeys becoming the default authentication experience.

| Date | What happens |
|---|---|
| 2026-09-01 | Users enabled for SMS or voice in the Authentication Methods Policy (AMP) or legacy per-user MFA are auto-enabled for passkeys. The registration campaign is set to Microsoft managed and users are nudged to register. |
| 2026-09-18 | Customer-managed telecom provider options, terms, and pricing published through the Microsoft Security Store. |
| 2026-10-30 | Customer-managed telecom providers can be configured through the Microsoft Security Store. |
| 2027-02-01 | Microsoft-provided SMS and voice delivery is retired. No opt-out. Users whose only MFA method is a phone number are blocked and forced to register a phishing-resistant method. |

A temporary opt-out exists for the 2026-09-01 through 2027-02-01 changes. There is no opt-out for the 2027-02-01 enforcement.

Two distinct populations matter, and conflating them is the most common planning error:

1. **Policy scope** — users targeted by the SMS or voice method in AMP. This set drives the September 1 auto-enablement and nudge, and it is usually the larger set.
2. **Method registration** — users who have a phone number registered as an authentication method. This set drives who gets blocked on February 1.

This tool reports both, per user, in one pass, and classifies the intersection.

### Every place SMS and voice can live

The per-user rows are most of the picture, but not all of it. A run also checks every other area of the tenant where SMS or voice can be configured, and says explicitly which one it cannot reach:

| Area | Covered |
|---|---|
| SMS / voice authentication method policies (nested groups, exclusions) | ✅ Per-user scope resolution |
| SMS enabled as a **first-factor sign-in** method | ✅ Flagged per target — the portal enables this by default when SMS is switched on |
| What each user has registered | ✅ Per-user, including guests |
| Legacy per-user MFA (enabled/enforced) | ✅ Per-user, on every run |
| Legacy MFA **service settings** page and legacy **SSPR methods** page | ⚠️ No API exists. The run reads the policy migration state instead: anything short of `migrationComplete` means both pages still apply, and the console prints the exact portal paths to check |
| Authentication strengths permitting SMS/voice combinations | ✅ Named in the summary, with strengths that have *nothing else left* flagged as unsatisfiable, and those that accept a phone but **not a passkey** flagged separately: [registering a passkey does not satisfy them](https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-experience) |
| Conditional Access MFA enforcement | ✅ Inventory by name and state — whether any enabled policy requires MFA at all, and whether one grants through a retiring strength. Assignments/exclusions are not evaluated |
| Conditional Access on **Register security information** | ✅ Every policy on that user action, with its effect: blocks registration, blocks under named conditions, requires a grant, report-only or disabled. A policy blocking the page [suppresses the passkey registration nudge](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign#frequently-asked-questions) for the users it covers. Conditions are named, not evaluated, and the effect on the 2027-02-01 retirement prompt is not claimed |

Out of scope by Microsoft's own definition: Azure AD B2C tenants (excluded from the retirement), Microsoft Entra External ID (separate retirement, announced later), and third-party MFA providers (unaffected unless the user is also enabled for Entra SMS/voice — which the per-user rows already catch).

### Relationship to Microsoft's analyzer

Microsoft publishes [entra-sms-voice-usage-analyzer](https://github.com/microsoft/entra-sms-voice-usage-analyzer). The two tools answer different questions and are complementary.

| | Microsoft's analyzer | This tool |
|---|---|---|
| Graph scopes | `Policy.Read.All`, `Group.Read.All` | `Policy.Read.All`, `AuditLog.Read.All`, `User.Read.All`, `GroupMember.Read.All`, `RoleManagement.Read.Directory`, `PrivilegedEligibilitySchedule.Read.AzureADGroup` |
| Modules required | 3 | 1 |
| Resolves group targets to users | No | Yes, transitively |
| Reads registration report | No | Yes |
| Reads legacy per-user MFA | No | Yes |
| Output | Policy include/exclude targets | One risk-ranked row per exposed user |
| Answers "is my tenant in scope?" | Yes | Yes |
| Answers "which users get blocked?" | No | Yes |
| Answers "can those users actually register a surviving method?" | No | Yes |

Run Microsoft's script for the authoritative tenant-level policy and campaign view. Run this one to build the remediation work queue.

**The legacy per-user MFA row is the one that bites.** Microsoft's analyzer reads the modern Authentication Methods Policy. A tenant whose migration state is still `preMigration` is also governed by the legacy per-user MFA service settings page, which has no API — so SMS can be live for a large population while the modern policy reads `disabled`. That tenant gets:

```
Registration campaign: disabled
SMS state: disabled
Voice state: disabled
===== IMPACT SUMMARY =====
  SMS/Voice disabled - no action required.
```

…while its administrator reports "a lot of users use SMS as MFA/SSPR method" ([Microsoft Q&A](https://learn.microsoft.com/answers/a/12890397)). Microsoft's own guidance for that tenant is to finish the migration to the modern policy first. Until it is finished, this tool reads legacy per-user MFA per user and reports `PerUserMfaState`, and the sweep marks the tenant `LowerBound` rather than letting its zeroes read as a clean result.

**Date discrepancy worth knowing.** Microsoft's script prints `Jan 28, 2027` as the retirement date in its impact summary. Microsoft Learn does not use that date anywhere. What Learn states is:

- **2027-02-01** is the retirement, and the date by which a customer-managed telecom provider must be configured to keep using SMS or voice.
- **2026-10-30** is when configuring a provider through the Security Store first becomes possible.

Treat `Jan 28, 2027` as an artefact of Microsoft's analyzer rather than a published milestone, and work to February 1. Expect a client who has run both tools to ask.

---

## Components

| Script | Use it to |
|---|---|
| `Get-EntraSmsVoiceMigrationImpact.ps1` | Assess one tenant. This is the core of the project. |
| `Invoke-EntraSmsVoiceSweep.ps1` | Assess many tenants, with optional concurrency and resume. |
| `Compare-EntraSmsVoiceAssessment.ps1` | Diff two assessments to see whether the campaign is moving anybody. Reads files only; no Graph, no permissions. |
| `New-EntraSmsVoiceEstateReport.ps1` | Roll a sweep up into one page ranking every customer. Reads files only. See [Estate roll-up](#estate-roll-up). |
| `New-EntraSmsVoiceAiNarrative.ps1` | Draft a client executive summary with Claude from one assessment's counts. Opt-in; sends no names. See [AI client narrative](#ai-client-narrative). |
| `Show-EntraSmsVoiceSweepGui.ps1` | Windows window over the sweep: type in tenants, press Run, get a folder per customer. See [The window](#the-window). |
| `Get-EntraPasskeyCampaignAudience.ps1` | List one tenant's active users for a passkey registration campaign, and everyone left out with the reason. Read-only. See [Passkey registration campaign](#passkey-registration-campaign). |
| `Set-EntraPasskeyCampaign.ps1` | Put that audience in a security group and point the registration campaign at it. **The one script that writes**, and only with `-Apply`; it previews by default. |
| `EntraSmsVoice.TenantProfile.ps1` | Shared helper that loads and validates [Tenant Profiles](#tenant-profiles). Not run directly; the other scripts load it, and stop if it is missing. |

> [!IMPORTANT]
> Keep the scripts together in one folder. Every assessment script loads `EntraSmsVoice.TenantProfile.ps1` from its own folder, so copying a single `.ps1` elsewhere, or pasting it into a console, no longer works. See [ADR 0001](docs/adr/0001-shared-tenant-profile-helper.md).

---

## Prerequisites

| Requirement | Detail |
|---|---|
| PowerShell | 7.4 or later (enforced by `#Requires`) |
| Module | `Microsoft.Graph.Authentication` (this is the only dependency) |
| Entra role | Global Reader. Security Reader works for everything except one read: if any group holds a directory role, Microsoft requires Global Reader (or Privileged Role Administrator) to read that group's PIM for Groups eligibility, and without it the actionable exports are withheld. |
| Network | Access to `graph.microsoft.com` |

> [!IMPORTANT]
> Run this as Global Reader, not Global Administrator. Security Reader also works unless a group holds a directory role (see the Entra role row above). Nothing in the script needs a privileged role, and running it as one puts a privileged session on the workstation performing the assessment for no benefit.

### Delegated Graph permissions

All six scopes are read-only. The script requests them at connect time and will not proceed without them.

You do not need to run `Connect-MgGraph` yourself. The script connects if there is no usable session, reuses an existing one only after checking that its tenant and scopes match, and aborts rather than assess the wrong customer if an explicit `-TenantId` disagrees with the live context. It prints the connected tenant and the signed-in account before it reads anything.

| Scope | Used for |
|---|---|
| `Policy.Read.All` | Authentication Methods Policy (method configuration, campaign and migration state), legacy per-user MFA state, authentication strengths, Conditional Access policies |
| `AuditLog.Read.All` | `reports/authenticationMethods/userRegistrationDetails` |
| `User.Read.All` | User objects, `accountEnabled`, `userType` |
| `GroupMember.Read.All` | Transitive group membership for AMP include/exclude targets and role-holding groups, and the standing owners of role-holding groups (`/groups/{id}/owners`, for which Microsoft documents this as least privileged) |
| `PrivilegedEligibilitySchedule.Read.AzureADGroup` | PIM for Groups eligibility on groups that hold a directory role — `/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances`. Microsoft documents this as the least-privileged permission for that endpoint. |
| `RoleManagement.Read.Directory` | Who holds a Microsoft Entra directory role — `/roleManagement/directory/roleAssignments` and `/roleManagement/directory/roleEligibilityScheduleInstances` — so privileged accounts can be held out of the bulk registration exports. Microsoft documents this as the least-privileged permission for the first endpoint, and it also satisfies the second, so one consent item covers both. |

If your tenant requires admin consent for delegated Graph scopes, have a Global Administrator or Privileged Role Administrator consent to these six before first run.

---

## Installation

```powershell
git clone https://github.com/Blackvectra/entra-passkey-readiness.git
cd entra-passkey-readiness

# Only needed if downloaded as a zip rather than cloned
Get-ChildItem *.ps1 | Unblock-File

Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

`Microsoft.Graph.Authentication` is the only module required. The scripts call Graph over REST rather than through the resource-specific SDK modules, so there is nothing else to install and nothing to keep in version step.

### "cannot be loaded … is not digitally signed"

If the very first run stops with:

```
File ...\Get-EntraSmsVoiceMigrationImpact.ps1 is not digitally signed.
You cannot run this script on the current system.
```

nothing is wrong with the script or your account. You downloaded the repository as a **zip**, so Windows tagged every extracted file with the Mark of the Web, and your PowerShell execution policy refuses to run downloaded scripts that are not signed. Fix it step by step:

1. **Open PowerShell 7** (`pwsh`), not Windows PowerShell 5.1 — the scripts require 7.4+ and will refuse 5.1 anyway. If `pwsh` is not installed: `winget install Microsoft.PowerShell`, then open a new terminal.

2. **Go to the folder you extracted.** Note that extracting the zip usually creates a doubled folder — the scripts are in the *inner* one:

   ```powershell
   cd C:\Users\<you>\entra-passkey-readiness-main\entra-passkey-readiness-main
   ```

3. **Confirm the diagnosis** — this shows the download tag on each file:

   ```powershell
   Get-ChildItem *.ps1 | Get-Item -Stream Zone.Identifier -ErrorAction SilentlyContinue
   ```

   Output listing `Zone.Identifier` streams means the files are marked as downloaded.

4. **Remove the tag from everything in the folder** (recursive, so the tests and examples are covered too):

   ```powershell
   Get-ChildItem -Recurse | Unblock-File
   ```

5. **Check your execution policy:**

   ```powershell
   Get-ExecutionPolicy -List
   ```

   `RemoteSigned` is the policy this project expects: local and unblocked scripts run, unsigned downloads do not. If every scope reads `Undefined` or `Restricted`, set it for your user only — no admin rights needed:

   ```powershell
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
   ```

6. **Run the script again:**

   ```powershell
   .\Get-EntraSmsVoiceMigrationImpact.ps1
   ```

If step 5 shows a policy set at `MachinePolicy` or `UserPolicy` scope (Group Policy), `Set-ExecutionPolicy` cannot override it — that is your organization's endpoint policy doing its job. Options, in order of preference: clone with `git clone` instead of downloading a zip (cloned files carry no Mark of the Web, so `RemoteSigned` machines run them as local scripts); ask your endpoint team to allow the script; or run it from a machine not under that policy.

**Do not use `-ExecutionPolicy Bypass` as a habit.** It works, but it teaches you to disable a control instead of satisfying it, and this is a tool you may run on customer-facing machines.

---

## Get started

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1
```

That is the whole thing. A browser opens, you sign in as Global Reader (Security Reader works unless a group holds a directory role — see [Prerequisites](#prerequisites)), and you get four spreadsheets in a folder named for the tenant (plus the two [no-passkey exports](#the-no-passkey-exports) when privilege discovery completes):

```
reports\Contoso\Contoso_2026-08-18.csv
reports\Contoso\Contoso_2026-08-18_ActionList.csv
reports\Contoso\Contoso_2026-08-18_MfaSatisfied.csv
reports\Contoso\Contoso_2026-08-18_MfaNeedsSetup.csv
```

| File | What it is |
|---|---|
| `<tenant>_<date>.csv` | The full assessment: one risk-ranked row per exposed user, highest risk first |
| `..._ActionList.csv` | The work list: affected users only, what they have, what to do, in plain language — no IDs. Attach it to a ticket ([sample](examples/Example-ActionList.csv)) |
| `..._MfaSatisfied.csv` / `..._MfaNeedsSetup.csv` | Every enabled user, split by whether they hold an MFA method that survives the retirement — see [Who has MFA beyond SMS and voice](#who-has-mfa-beyond-sms-and-voice) |

All of them open straight into Excel. Values that would otherwise be read as formulas are neutralized on the way out, so a display name beginning `=` cannot execute when somebody opens the file.

The folder name comes from `-CustomerName` when you pass it, the domain of the account you signed in with if you don't, and the tenant's GUID as a last resort. Running five clients back to back produces five folders you can tell apart at a glance, not five files distinguishable only by a timestamp. A re-run the same day overwrites that day's files; different days sit side by side. The date is the operator's local date, so an evening correction run west of UTC replaces that morning's files rather than landing under tomorrow's date. Pass `-CustomerName "Contoso Manufacturing"` when the sign-in domain does not read as the client's name:

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -CustomerName "Contoso Manufacturing"
```

Use `-OutputPath` if you want the files somewhere else entirely; everything else is named from it.

Two optional extras: `-HtmlReport` adds a self-contained HTML report to hand a client directly ([sample](examples/Example-Report.html)), and `-ExportTickets` adds a CSV shaped for bulk PSA import ([sample](examples/Example-Tickets.csv)). Neither is needed for the normal run, and nothing is created in any external system by any of it — every output is a file on disk.

### Signing in

For a single customer, **omit `-TenantId` and just sign in.** The run reports whichever tenant you authenticated to, so it cannot be wrong about which customer it assessed.

`-TenantId` exists for the case where a leftover Graph session from a previous customer would otherwise be reused silently — so pass it whenever you work across several tenants in one sitting. It takes a **tenant GUID or a verified domain**, not the account you sign in with:

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.org                # verified domain
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com    # or the initial domain
```

Passing a sign-in name — `-TenantId administrator@contoso.org` — is the obvious thing to try and the parameter takes it: the domain is used as the tenant and the run says so. Anything that is neither a GUID nor a domain is rejected before the sign-in prompt rather than after it.

**Passwords are not a parameter, and will not be.** Interactive sign-in for one-off runs; certificate-based app-only for anything scheduled or estate-wide ([below](#unattended-authentication)). Both work with MFA and Conditional Access, which a password in a script does not.

---

## Usage

```powershell
# Standard run against a named tenant
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com

# Full inventory including users with no exposure, to a specific path
.\Get-EntraSmsVoiceMigrationImpact.ps1 -IncludeUnaffected -OutputPath C:\Reports\Contoso-Entra-Migration.csv

# Verbose run with objects returned to the pipeline for further analysis
$rows = .\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com -PassThru -Verbose
$rows | Where-Object Risk -eq 'Critical' | Format-Table DisplayName, UserPrincipalName, PhoneMethodsRegistered
```

**Always pass `-TenantId` when working across multiple tenants.** It is what prevents the script from silently reusing a Graph session left over from a previous tenant and reporting the wrong customer's data.

### Tenant Profiles

A Tenant Profile saves everything needed to assess one tenant, so switching clients is one name:

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantProfile fabrikam -HtmlReport
```

It is a PowerShell data file, `profiles\<name>.profile.psd1`, one per tenant. Start from [examples/Example.profile.psd1](examples/Example.profile.psd1), which explains every key:

| Key | Required | Meaning |
|---|---|---|
| `SchemaVersion` | yes | Always `1`. |
| `TenantId` | yes | Tenant GUID or verified domain. Not a sign-in name, and not `common`/`organizations`: a Tenant Profile names exactly one tenant. |
| `CustomerName` | yes | The Customer. Several tenants of one Customer share it. |
| `ClientId`, `CertificateThumbprint` | no | App-only sign-in. Leave both out to sign in interactively. |
| `ExcludeUpnPattern` | no | Regexes for service and shared accounts. See [Service accounts](#service-accounts-and-shared-mailboxes). |
| `TicketHistoryPath` | no | Where this tenant's ticket history lives. |

**No secrets, enforced.** Any key not in that table stops the run, so a client secret pasted into a Tenant Profile is refused rather than left on disk. The error names the key, never the value. A thumbprint is not a secret: it names a certificate in your store and is useless without its private key. Tenant Profiles are read with `Import-PowerShellDataFile`, so they can hold data only and cannot run code.

**Never committed.** `.gitignore` excludes `profiles/` and `*.profile.psd1`; only the fictional example is tracked, and a test fails if a real one ever is. Tenant Profiles are read from `-TenantProfileRoot`, then `$env:ENTRA_SMSVOICE_PROFILE_ROOT`, then `profiles\` beside the scripts, so an MSP can keep them on a protected share. That folder is restricted to you when read, and you are warned if other users can still read it.

**Who wins.** On a single run, a parameter you type overrides the Tenant Profile for that run, and `-Verbose` names each override. In a sweep, each Tenant Profile's own values win, and the sweep-wide `-ClientId`, `-CertificateThumbprint` and `-ExcludeUpnPattern` only fill in what a Tenant Profile leaves out. `-ClientId` and `-CertificateThumbprint` are one credential and are filled as a pair: a Tenant Profile that sets either one never borrows the other from the sweep.

**Where output goes.** A run from a Tenant Profile files its output under the **Tenant Profile name** — `reports\<Tenant Profile name>\` for a single run, `<ReportRoot>\<Tenant Profile name>\` in a sweep — because a Customer with two tenants would otherwise have them overwrite each other. See [ADR 0002](docs/adr/0002-profile-sweep-folders-by-profile-name.md). If you move a client from `tenants.csv` to a Tenant Profile, set the Tenant Profile's `TicketHistoryPath` to the client's existing history file, or the first Tenant Profile run will raise its tickets again.

```powershell
# Sweep every Tenant Profile, or a chosen few
.\Invoke-EntraSmsVoiceSweep.ps1 -AllTenantProfiles -ReportRoot D:\ClientEvidence\EntraMigration
.\Invoke-EntraSmsVoiceSweep.ps1 -TenantProfile contoso-prod, fabrikam -ReportRoot D:\ClientEvidence\EntraMigration

# Compare a tenant's two newest exports without finding the files
.\Compare-EntraSmsVoiceAssessment.ps1 -TenantProfile fabrikam
.\Compare-EntraSmsVoiceAssessment.ps1 -TenantProfile fabrikam -ReportRoot D:\ClientEvidence\EntraMigration
```

Every Tenant Profile in a sweep is validated, and two Tenant Profiles naming the same tenant are refused, before any tenant is contacted. That includes one tenant written as a domain in one Tenant Profile and as its GUID in another: the sweep looks up the GUID behind each domain through Entra ID's public OpenID configuration (an anonymous request to `login.microsoftonline.com`, no credentials, no Graph). If a lookup fails, the sweep warns and compares that Tenant Profile as written. `-SkipTenantLookup` turns the lookup off. The sweep summary records which Tenant Profile produced each row in a `TenantProfile` column (the name only).

### Multi-tenant sweep (MSP scale)

`Invoke-EntraSmsVoiceSweep.ps1` runs the assessment across many tenants, writes one CSV per tenant, and produces a cross-tenant triage summary. A single tenant failing does not end the sweep.

```powershell
# Interactive, a handful of tenants (one sign-in prompt per tenant)
.\Invoke-EntraSmsVoiceSweep.ps1 -TenantId contoso.onmicrosoft.com, fabrikam.onmicrosoft.com `
    -ReportRoot D:\ClientEvidence\EntraMigration

# Unattended across the full estate
.\Invoke-EntraSmsVoiceSweep.ps1 -TenantListPath .\tenants.csv `
    -ReportRoot D:\ClientEvidence\EntraMigration `
    -ClientId 11111111-1111-1111-1111-111111111111 `
    -CertificateThumbprint A1B2C3D4E5F60718293A4B5C6D7E8F9012345678
```

The tenant list is a CSV with a `TenantId` column and an optional `CustomerName` column used to name the output folder. See [examples/tenants.sample.csv](examples/tenants.sample.csv).

Results sort failures first, then tenants whose result is a lower bound and shows nothing, then by how many users are blocked at the retirement, then by risk band. The estate triage order is the read order.

> [!IMPORTANT]
> `AssessmentConfidence` says whether a tenant's zeroes can be read as "nothing found". `Complete` means the authentication methods policy is fully migrated, so the modern policy read is the whole answer. `LowerBound` means it is not, and the legacy per-user MFA service settings and legacy SSPR methods pages still govern that tenant — both can hand out SMS and voice through settings no API exposes. A `LowerBound` tenant reporting zero has been partially measured, not measured clean, so those tenants are lifted above the genuinely clean ones and named on the console rather than left at the bottom of the file where the usual "open the non-zero rows" habit skips them.

> [!NOTE]
> `AssessmentTimeUtc` records when each tenant was actually assessed, which is not the same as when the summary file was written. `-Resume` copies a tenant that already succeeded straight into the next summary without reassessing it, so a row can be weeks old in a file dated today. The estate roll-up reads this column and names anything older than a fortnight in a band above the table; a row from a summary written before the column existed is reported as undated rather than assumed current.

#### Sweep summary columns

One row per tenant in `SweepSummary_<timestamp>.csv`. This is the file the [estate roll-up](#estate-roll-up) reads.

| Column | Meaning |
|---|---|
| `Customer` | The label from `-CustomerName` or the tenant list, sanitized for use as a folder name. What `-Resume` matches on, except in a Tenant Profile sweep. |
| `TenantProfile` | The Tenant Profile name that produced the row, blank outside a Tenant Profile sweep. Its name only, never its path or contents. What `-Resume` matches on in a Tenant Profile sweep. |
| `TenantId` | Tenant GUID Graph reported, which is not always the verified domain you supplied |
| `Status` | `Success` or `Failed`. A failed tenant has an `Error` and empty counts — it is not a tenant with no findings. |
| `AssessmentConfidence` | `Complete`, `LowerBound`, or `NotAssessed`. See the note above; a `LowerBound` zero is *not measured*, not *clean*. |
| `RegistrationCampaignState` | The passkey registration campaign setting |
| `PolicyMigrationState` | Authentication methods policy migration state. Anything but `migrationComplete` makes the row `LowerBound`. |
| `SmsPolicyState` / `VoicePolicyState` | Whether each method is enabled in the modern policy |
| `EnabledUsersAssessed` | Enabled users the assessment covered |
| `MigrationCandidates` | Users in policy scope or with a phone method registered |
| `Critical` / `High` / `Moderate` / `Low` | Risk-band counts. Together they equal `MigrationCandidates`. |
| `BlockedAtRetirement` | **Users stopped at sign-in when the retirement reaches them.** The column the estate is ranked on. |
| `BlockedAdminsAtRetirement` | How many of those hold a privileged role |
| `BlockedFromFeb1` / `BlockedFromJul1` | `BlockedAtRetirement` split by the date that applies: 2027-07-01 for active Global Administrators, 2027-02-01 for everyone else. Blank when that tenant's Global Administrator read was incomplete. See [Two retirement dates](#two-retirement-dates). |
| `GlobalAdminDateComplete` | Whether the split above could be determined |
| `ExternalPhoneOnly` | External users whose only MFA method is a phone. Not in `BlockedAtRetirement`: they cannot register a passkey in the tenant yet. Shown beside the stranded count in the estate report. See [External users are a separate group](#external-users-are-a-separate-group). |
| `PasswordlessCapableInScope` | In-scope users who already hold a surviving method |
| `UsersWithPasskey` / `UsersWithoutPasskey` | Passkey adoption in that tenant, counted over every enabled user rather than over migration candidates, so the figures compare tenant to tenant. See [Who has a passkey](#who-has-a-passkey). |
| `UsersWithSurvivingMfa` / `UsersWithoutSurvivingMfa` | Users in that tenant who do, and do not, hold an MFA method beyond SMS and voice, over every enabled user. See [Who has MFA beyond SMS and voice](#who-has-mfa-beyond-sms-and-voice). |
| `NoPasskeyNonprivileged` | Rows in that tenant's `_NoPasskey_Nonprivileged.csv`: known, enabled, in-scope nonprivileged users without a registered passkey. The wider rollout figure. Not everyone without a passkey: privileged users, external users, users missing from the registration report and pattern-excluded users are outside it. |
| `CampaignCandidates` | How many users that tenant's registration campaign would target: a phone method registered and no passkey. Narrower than `UsersWithoutPasskey`, so it sizes the actual work. See [The no-passkey exports](#the-no-passkey-exports). |
| `NoPasskeyPrivilegedOmitted` / `CampaignPrivilegedOmitted` | Privileged users held back from each of those two lists, to be worked by hand. They differ: a privileged user with no phone method is held back from the no-passkey list but was never a campaign candidate. See [Privileged accounts are held back, on purpose](#privileged-accounts-are-held-back-on-purpose). |
| `NoPasskeyExternalOmitted` / `CampaignExternalOmitted` | External users held back from each of those two lists, because they cannot register a passkey in the tenant. A privileged external user is counted as privileged only. Blank, not zero, when privilege discovery was incomplete. See [External users are a separate group](#external-users-are-a-separate-group). |
| `CampaignGroupImportCount` / `CampaignGroupUnlicensedOmitted` / `CampaignGroupLicenseUnknownOmitted` | Users in that tenant's `_CampaignGroup_Import.csv`, and the two counts left off it: no license, and license state not returned. Blank, not zero, when the file was withheld. |
| `PrivilegeDiscoveryComplete` | Whether privileged-account discovery read everything it needs. When it is false, neither targeting list nor the import file was written, and the no-passkey, campaign and import counts on this row are blank, not zero. Check it before trusting any of them. Blank, rather than false, for a `Failed` tenant or a row carried forward from a summary that predates the column. |
| `PrivilegeDiscoveryGaps` | Why discovery is incomplete: each privilege read that failed, with the likely missing consent or role where the error shows one, and each returned record that could not be attributed to a user. Blank when discovery completed. |
| `CaRegistrationBlockingEnabled` | Enabled Conditional Access policies that block the Register security information page, outright or under a condition. Above zero, some users on the no-passkey list may never be shown the nudge. Blank when CA could not be read. |
| `CaPhoneNotPasskeyStrengthEnabled` | Enabled CA policies requiring a strength that accepts SMS/voice but not a passkey, where the strength is mandatory. Users they cover stay blocked after registering a passkey. A policy that offers the strength beside another control under "require one of the selected controls" is not counted, because that control satisfies it alone; the console lists those apart. Blank when CA or the strengths could not be read. |
| `OldestReportRowUtc` | Age of the oldest registration-report row behind the figures |
| `AssessmentTimeUtc` | When this tenant was actually assessed. Differs from the file's timestamp for rows `-Resume` carried forward. |
| `ReportPath` | Where that tenant's per-user export was written |
| `Error` | Why a `Failed` tenant failed, verbatim |

**Point `-ReportRoot` at your protected client documentation store, never at a git working directory.**

#### Running tenants concurrently

`-ThrottleLimit` assesses up to 16 tenants at once. On a large estate this is the difference between a sweep you start and watch and a sweep you start and come back to.

```powershell
.\Invoke-EntraSmsVoiceSweep.ps1 -TenantListPath .\tenants.csv `
    -ReportRoot D:\ClientEvidence\EntraMigration `
    -ClientId 11111111-1111-1111-1111-111111111111 `
    -CertificateThumbprint A1B2C3D4E5F60718293A4B5C6D7E8F9012345678 `
    -ThrottleLimit 6
```

Each concurrent tenant runs in **its own pwsh process**, not a runspace. `Microsoft.Graph.Authentication` holds the signed-in context in process-wide state, so concurrent connections inside one process can serve one customer's token to another customer's report. That is the exact failure this project exists to prevent, so the isolation boundary is a process.

Two consequences worth knowing:

- **App-only authentication is required.** Interactive sign-in cannot be driven concurrently, and the script refuses rather than half-working.
- **Graph throttling is per-tenant**, so concurrency across different tenants does not compound it. Concurrency will not make a single large tenant faster.

#### Resuming an interrupted sweep

A ninety-tenant sweep that dies at tenant sixty should not restart at tenant one.

```powershell
.\Invoke-EntraSmsVoiceSweep.ps1 -TenantListPath .\tenants.csv `
    -ReportRoot D:\ClientEvidence\EntraMigration `
    -ClientId 11111111-1111-1111-1111-111111111111 `
    -CertificateThumbprint A1B2C3D4E5F60718293A4B5C6D7E8F9012345678 `
    -ThrottleLimit 6 -Resume
```

`-Resume` reads the most recent `SweepSummary_*.csv` under `-ReportRoot` and skips every tenant already recorded as `Success`. Skipped tenants are **carried into the new summary** rather than dropped, so the summary still describes the whole tenant list and a second resume does not redo the first run's work.

Matching is on the customer label rather than the tenant ID, because a successful row records the tenant GUID Graph reported, which will not equal the verified domain you supplied.

Every row is written against one fixed column list, whichever run produced it. `Export-Csv` takes its header from the first object it receives, so a carried-forward row from an older build sorting to the top would otherwise drop the newer columns from every row in the file — and since that truncated file then becomes the newest summary, the next resume would read the short schema and truncate again. Columns a row does not carry are written empty, which reads correctly as "this tenant was never assessed on that field".

### Tracking progress between runs

The first assessment answers "who is exposed." Every run after it answers "did the campaign move anybody," and that question is unreadable from a 400-row CSV where 380 rows are identical to last month's.

```powershell
.\Compare-EntraSmsVoiceAssessment.ps1 `
    -BaselinePath .\Contoso-2026-09.csv `
    -CurrentPath  .\Contoso-2026-10.csv
```

Every user is classified by direction of travel, and the report sorts regressions first, because a user who went backwards is the only category that means something is actively wrong.

| Movement | Meaning |
|---|---|
| `Regressed` | Risk band worsened. Lost a passwordless method, or newly resolved into policy scope. |
| `New` | Appeared in this run. New account, newly in scope, or newly present in the registration report. |
| `Improved` | Risk band improved. Usually the remediation completing. |
| `Resolved` | No longer a migration candidate at all. Also what a disabled or deleted account looks like, so it is reported rather than assumed to be good news. |
| `Filtered` | `-ExcludeUpnPattern` differed between the two runs, so the user is `Excluded` on one side and a real band on the other. The filter changed, not the account. Never counted as progress in either direction. |
| `Unchanged` | No movement. Excluded unless you pass `-IncludeUnchanged`. |

The console summary reports `LeftActionableBands` and `EnteredActionableBands`. The first is the number worth putting in a client status update; the second is usually new starters or a group membership change. `Filtered` rows are left out of both, so adding an exclusion pattern between runs cannot manufacture progress.

Users are matched on object ID, so a rename does not read as a new account. Where only the UPN matched, the row records `MatchedOn = UserPrincipalName` so you can tell the difference.

This script touches no tenant and needs no Graph permissions or connectivity. It compares two files.

```powershell
# Who went backwards since the last run, worst first
$changes = .\Compare-EntraSmsVoiceAssessment.ps1 -BaselinePath .\a.csv -CurrentPath .\b.csv -PassThru
$changes | Where-Object Movement -eq 'Regressed' | Format-Table DisplayName, BaselineRisk, CurrentRisk, Note
```

### Unattended authentication

App-only runs need the same six Graph permissions granted as **application** permissions with admin consent in each tenant, and a certificate registered on the app registration. Without `RoleManagement.Read.Directory` and `PrivilegedEligibilitySchedule.Read.AzureADGroup`, privileged-account discovery cannot complete and every tenant's targeting exports are withheld.

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 `
    -TenantId 00000000-0000-0000-0000-000000000000 `
    -ClientId 11111111-1111-1111-1111-111111111111 `
    -CertificateThumbprint A1B2C3D4E5F60718293A4B5C6D7E8F9012345678 `
    -OutputPath D:\ClientEvidence\contoso.csv
```

Client secrets are deliberately not supported. A secret that can read identity posture across an entire customer estate should not exist as a script parameter.

When `-TenantId` is supplied as a GUID, the script verifies the established Graph context matches it and aborts rather than writing a mislabeled report.

### Client-ready HTML report

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com `
    -CustomerName "Contoso Manufacturing" -HtmlReport
```

`-HtmlReport` writes a self-contained HTML file beside the CSVs. Skip it unless you want something to hand a client directly; the spreadsheets carry the same findings. No CDN, no external assets, no JavaScript, so it survives being emailed, archived, or opened offline years later.

It is designed as a document rather than a dashboard, because it gets printed:

- **An executive summary in prose**, generated from the same numbers as the cards. A report that shows only counts leaves the reader to do the interpretation, and the interpretation is what they are paying for. It refuses to describe a zero-candidate tenant as finished unless the legacy per-user MFA state was actually read.
- **Findings split into one table per band.** A technician works Critical to completion before touching High, and the band boundary is where that decision gets made.
- **A next step under every row.** The diagnosis and the action sit together, so the report can be worked from directly rather than being a list you then have to interpret.
- **A countdown to both deadlines**, computed when the report is generated.
- **The resolved policy scope with group names**, so the targeting is auditable rather than a list of GUIDs.
- **A scope-and-method section** stating what was and was not assessed, so the deliverable stands up in a client conversation without this README open beside it.
- Only Critical, High, and Moderate findings are tabled, so the accounts that matter are not buried under the ones that do not.

Printing to PDF produces a clean document: column headers repeat across pages, bands and cards do not straddle page breaks, and page margins are set.

All user-supplied strings are HTML-encoded before rendering. Directory display names are attacker-influenceable in tenants that permit self-service profile edits or B2B invites, and an unencoded display name containing markup would execute in the browser of whoever you emailed the report to.

See [examples/Example-Report.html](examples/Example-Report.html) for a rendered sample built entirely from fictional data.

### The action list

The action list is written on every run. It contains just the Critical, High, and Moderate users, and does two jobs:

- **The file you attach to a ticket you raised yourself.** Seven columns, in plain language rather than Graph's enum spellings, and no object IDs: `Priority`, `User`, `SignIn`, `LastSignIn`, `Has`, `Problem`, `DoThis`. `Has` reads `Phone + Authenticator` instead of `mobilePhone; microsoftAuthenticatorPush`. `Priority` sorts the queue: `1 - Lockout` (stops working 2027-02-01) ahead of `2 - Admin`, `3 - Migrate`, and `4 - Likely leaver` (stale or never signed in — check before chasing). Everything a technician needs to work the queue top-down, and none of the diagnostic columns that make the full export wide.
- **The membership list** for the migration security group Microsoft's guidance tells you to create as step one, ready for bulk import on `SignIn` (the user's sign-in name/UPN).

See [examples/Example-ActionList.csv](examples/Example-ActionList.csv). The [SMS/voice no-passkey export](#the-no-passkey-exports) is written beside it whenever privilege discovery completes, and answers a different question: not who needs work now, but who the registration campaign should target.

Producing the list is read-only. Creating and populating the group stays a deliberate manual action, because that is a write and this tool does not write.

**If you raise tickets yourself, this is the file you want, and you can skip `-ExportTickets` entirely.** Nothing is created in any external system by either switch — every output is a file on disk.

### The no-passkey exports

Three files, written beside the assessment CSV on every run where privilege discovery completes. If any role or PIM read is refused, none is written and their summary counts are blank rather than zero:

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -CustomerName 'Contoso' -OutputPath C:\Reports\Contoso.csv
# -> C:\Reports\Contoso_NoPasskey_Nonprivileged.csv    known, enabled, in-scope nonprivileged users without a registered passkey
# -> C:\Reports\Contoso_SmsVoiceUsers_NoPasskey.csv     the subset who also hold a phone method
# -> C:\Reports\Contoso_CampaignGroup_Import.csv       the licensed users from the first file, ready to upload into a group
```

| File | Answers |
|---|---|
| `_NoPasskey_Nonprivileged.csv` | **The actionable size of the passkey rollout.** Known, enabled, in-scope nonprivileged users without a registered passkey. It is **not** everyone without a passkey: users with unknown registration status (`UsersMissingFromReport`), privileged users and external users (the omitted counts) and users excluded by `-ExcludeUpnPattern` are outside it, and each stays visible in the assessment CSV and the summary. |
| `_SmsVoiceUsers_NoPasskey.csv` | **Who the registration campaign should target first.** The subset of the above who also hold a retiring SMS or voice method. |
| `_CampaignGroup_Import.csv` | **The campaign group, ready to upload.** The licensed users from `_NoPasskey_Nonprivileged.csv`, as object IDs under the one header line Entra's [Import members](https://learn.microsoft.com/entra/identity/users/groups-bulk-import-members) template uses. Upload it as-is: Group > Members > Bulk operations > Import members. Users with no license (shared mailboxes, room and service accounts) are left off and counted in `CampaignGroupUnlicensedOmitted`; users whose license state Graph did not return are left off and counted in `CampaignGroupLicenseUnknownOmitted`. To leave out other users too, use `-ExcludeUpnPattern`, which removes them from all three files. |

The second is a **strict subset** of the first. A user with no phone number and no passkey is in the first file and not the second, and still needs a passkey — so never read the SMS/voice file as the whole no-passkey population.

**Read what these files are carefully, because both names invite two wrong readings:**

| They mean | They do not mean |
|---|---|
| A method is **registered** against the user | That the user has signed in with it recently. The registration report carries no usage data, and nothing in this tool reads sign-in method. |
| No **passkey** is registered | That the user has no surviving MFA method, or that they will be stopped at sign-in on 2027-02-01. Check `OtherSurvivingMfaMethods`: a user on Microsoft Authenticator is perfectly safe and still belongs on these lists. |

That second row is the point. `BlockedAtRetirement` can be zero across the whole tenant while these files have hundreds of names on them.

**Selection rules**, in order:

| Rule | Detail |
|---|---|
| Enabled | Every row is an enabled user already: the assessment reads `accountEnabled` and assesses enabled users only, so these files inherit that rather than re-testing it. |
| Has a registration-report row | A user with no row has an **unknown** passkey state, not an absent one, so they are left off and stay counted in `UsersMissingFromReport`. |
| Holds no passkey | No registered method in `$passkeyMethods`. See [Who has a passkey](#who-has-a-passkey) for which spellings count and which passwordless methods deliberately do not. |
| Holds a phone method | SMS/voice file only. At least one method in `$phoneMethods`, both enum generations, matched case-insensitively. |
| Not excluded by pattern | A user matched by `-ExcludeUpnPattern` keeps its `Excluded` row in the assessment CSV as a record of what the pattern removed, and appears in no count and no campaign. |
| **Not privileged** | See below. |

Guests are **included**, and named by `UserType`. A guest with a phone number is targeted by the retirement exactly like a member; whether your campaign should reach them is your call to make from the file.

**Columns:** `TenantId`, `Risk`, `DisplayName`, `UserPrincipalName`, `UserType`, `PhoneMethodsRegistered`, `OtherSurvivingMfaMethods`, `AllMethodsRegistered`, `UserId`. Both files share the schema.

`TenantId` is on them so an estate's worth can be concatenated and still say which customer each name came from; the assessment CSV omits it because it is only ever read inside its own per-tenant folder. Ordered worst band first, then UPN, then `UserId` as an explicit final tie-breaker, so two runs over an unchanged tenant produce identically ordered files. A tenant with no candidates still gets a CSV with these headers rather than an empty file.

See [examples/Example-NoPasskeyNonprivileged.csv](examples/Example-NoPasskeyNonprivileged.csv) and [examples/Example-SmsVoiceNoPasskey.csv](examples/Example-SmsVoiceNoPasskey.csv).

> [!IMPORTANT]
> Producing these lists is read-only. **Creating the security group, adding the members, enabling authentication methods, and configuring the registration campaign all stay manual.** This tool makes no write of any kind to a tenant.

#### Privileged accounts are held back, on purpose

Both files are **nonprivileged users only**. A user holding any Microsoft Entra directory role is omitted and counted separately, because privileged remediation is a hand-worked track: an administrator does not belong in a bulk registration campaign.

A user the registration report itself marks as an admin (`isAdmin`) whom role discovery did not find is held back too, with `PrivilegeSource` = `Admin per registration report`: the two reads disagreeing means one of them is wrong, and the safe reading keeps an administrator out of a bulk campaign.

One further group is held back **as a conservative campaign exclusion, not as a role holder**: standing owners of a group that itself holds an active or PIM-eligible directory role. An owner can manage that group's membership, which is a short path to the role, so for this first campaign those accounts go to the hand-worked track too. Their `PrivilegeSource` reads `RoleHoldingGroupOwner`, never a role name. Owners of groups that hold no role are not read and stay on the lists.

> [!WARNING]
> **Omitted is not safe, and not low risk.** A privileged account without a passkey is the most exposed row in the tenant. Omission defers it to a separate workflow; it does not excuse it. Work those by hand from the assessment CSV, where `PrivilegeSource` names why each was held back.

Privileged accounts stay **visible** in the tenant-wide assessment CSV and in every tenant-wide figure, so the overall passkey picture is still accurate.

Detection is by role assignment only — never from a naming pattern, a job title, or an `admin` substring in a UPN. A break-glass account called `svc-monitor` is privileged; a shared mailbox called `admin-reception` is not.

| Coverage | Source |
|---|---|
| ✅ Active role assigned directly to a user | `/roleManagement/directory/roleAssignments` |
| ✅ Active role assigned to a role-assignable group, expanded transitively to its enabled members | the same, plus `transitiveMembers` |
| ✅ PIM-eligible directory role held directly by a user. In a tenant without Entra ID P2 or Governance, Graph refuses this read with `AadPremiumLicenseRequired`; that is read as "no eligible roles", because Microsoft removes eligible role assignments when the license lapses ([Microsoft Entra licensing](https://learn.microsoft.com/entra/fundamentals/licensing#microsoft-entra-privileged-identity-management)), and the console says so | `/roleManagement/directory/roleEligibilityScheduleInstances` |
| ✅ **Standing owner of a group holding an active or PIM-eligible role** — conservative exclusion, recorded as `RoleHoldingGroupOwner` | `/groups/{id}/owners`, read only for those groups; covered by `GroupMember.Read.All`, already requested |
| ✅ **PIM for Groups**: a user eligible to become a member *or owner* of any group found holding a role (eligible owners are held back on the conservative reading) | `/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances`, read per role-holding group; needs `PrivilegedEligibilitySchedule.Read.AzureADGroup` and, for role-assignable groups, a Global Reader or Privileged Role Administrator sign-in |

Still outside this definition, and said so on the console: privilege granted by anything other than a Microsoft Entra directory role, such as Azure RBAC or app roles. The PIM for Groups and owner reads are only made when a group actually holds a role, so a tenant with only directly assigned roles never depends on them. **If any of these reads is refused or incomplete, nobody is assumed nonprivileged: the actionable exports are withheld.**

**If privilege discovery does not complete, neither targeting export is written.** One policy, applied in one place:

- The assessment CSV, action list, ticket queue and HTML report are still written — they describe the tenant and claim no safe targeting population.
- Any file of either targeting name from an **earlier** run is deleted **before this run writes anything**, on every run. If it cannot be deleted (open in Excel, say), the run stops at that point having written nothing, rather than leave a stale list beside today's fresh assessment.
- `CampaignCandidates`, `NoPasskeyNonprivileged` and the omitted counts read **blank, not zero** — a zero would look like a measured result.
- Every assessment row reads `PrivilegeSource` = `(not determined)` rather than blank, so no row asserts a user is unprivileged.
- The console and the summary name the failing read and the consent to grant.

For a whole estate, the sweep summary carries `NoPasskeyNonprivileged`, `CampaignCandidates`, both omitted counts, the three campaign group import counts, and `PrivilegeDiscoveryComplete` per tenant — so a tenant whose detection failed is visibly different from one with nothing to do.

### Ticket queue for your PSA

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com `
    -CustomerName "Contoso Manufacturing" -ExportTickets
```

`-ExportTickets` writes a flat CSV shaped for PSA import. Columns: `Priority`, `Summary`, `Company`, `ContactName`, `ContactEmail`, `UserId`, `Risk`, `Category`, `DueDate`, `Status`, `Source`, `Description`. Generic on purpose, since ConnectWise, Autotask, Halo, and Freshservice each name these differently; map them at import rather than baking one vendor's schema into the tool.

Ticket volume is managed deliberately:

| Risk | Ticketing |
|---|---|
| Critical | One ticket per user, always. Privileged accounts are never batched. |
| High | One ticket per user until Critical plus High individual tickets together reach `-MaxIndividualTickets` (default 50), then a single campaign ticket for the remainder. |
| Moderate | One investigation ticket for the whole population. The finding is about tenant configuration, not any individual. |
| Low / Informational | No ticket. |

A tenant with `All users` targeting can produce hundreds of High findings. Ticketing each one creates a backlog nobody works, so the overflow becomes a campaign ticket that points at the action list CSV.

Each `Description` is self-contained: the user, their registered methods, why the ticket exists, a **Next step** line, and numbered remediation steps. A tech can work it without opening the report.

That `Next step` line is the same string as the `NextStep` CSV column and the next step shown under the user's row in the HTML report. All three come from one function, so a change to the guidance lands everywhere at once rather than leaving the ticket queue saying something the report does not.

Every remediation sequence registers the new method before removing the phone method, because doing it in the other order creates the lockout you are trying to prevent. That ordering is enforced by a test across every risk band, not just written down.

Due dates target 2026-09-01 while that date is still ahead, then 2027-02-01. A run after 2027-02-01 has no deadline left to work to, so its tickets are due the day they are raised, and their wording describes the retirement as past. Dates are taken from the assessment's own time, not the moment the file is written.

See [examples/Example-Tickets.csv](examples/Example-Tickets.csv) for a sample built from fictional data. Test your import mapping against it before running against a real tenant.

**Note on multiline descriptions.** Ticket bodies contain embedded newlines inside quoted CSV fields. This is valid RFC 4180 and handled by every PSA tested, but some older importers reject it. Check against the sample first.

### Re-running without duplicating tickets

A monthly re-run must not raise a second ticket for everyone who has not remediated yet. It does not: the run records which users it ticketed, and a later run only raises a ticket for a user who is **new**, or whose risk band **got worse**.

Somebody who was High last month and is High today is already in somebody's queue, so raising it again adds no information — just a ticket a technician has to close.

```
Ticket queue (3 tickets): D:\ClientEvidence\contoso_Tickets.csv
  14 user(s) already ticketed by an earlier run and not raised again. History: D:\ClientEvidence\contoso_TicketHistory.json
```

The history file holds object IDs and risk bands only, no names and no UPNs, so it can sit wherever is convenient without carrying identifying data.

**One thing to get right.** The history defaults to a file beside the ticket CSV. If you write to dated output folders, which the [playbook](docs/Operations-Playbook.md) recommends, each run lands somewhere new and finds no history, so every run looks like a first run. Point `-TicketHistoryPath` at a stable path per customer:

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com `
    -OutputPath "D:\ClientEvidence\Contoso\$(Get-Date -f yyyy-MM-dd)\contoso.csv" `
    -ExportTickets -TicketHistoryPath 'D:\ClientEvidence\Contoso\TicketHistory.json'
```

The sweep does this for you: history lives in the per-tenant folder rather than the dated run folder, so a repeat sweep across the estate is already deduplicated.

`-IgnoreTicketHistory` raises tickets for everyone regardless, for rebuilding a queue that was lost. `TicketsSuppressedAsAlreadyRaised` in the summary tells you how many were held back, so a near-empty queue reads as "already ticketed" rather than "assessment found nothing".

---

## Parameter reference

### `Get-EntraSmsVoiceMigrationImpact.ps1`

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-TenantProfile` | string | none | A [Tenant Profile](#tenant-profiles) name. Supplies `-TenantId`, `-CustomerName`, `-ClientId`, `-CertificateThumbprint`, `-ExcludeUpnPattern` and `-TicketHistoryPath`; any of those typed explicitly overrides it. Tab-completes. |
| `-TenantProfilePath` | string | none | A Tenant Profile file by path, instead of `-TenantProfile`. |
| `-TenantProfileRoot` | string | `$env:ENTRA_SMSVOICE_PROFILE_ROOT`, then `profiles\` | Folder that holds Tenant Profiles. |
| `-TenantId` | string | current Graph context | Tenant GUID or verified domain — **not** a sign-in name, though a UPN is accepted and its domain used. Omit it to sign in interactively. Forces re-auth if it does not match the live session. Mandatory for app-only. |
| `-ClientId` | string | none | App registration ID for unattended app-only auth, validated as a GUID. Requires `-CertificateThumbprint`. |
| `-CertificateThumbprint` | string | none | Certificate thumbprint for app-only auth. |
| `-OutputPath` | string | timestamped CSV beside the script, with `-CustomerName` folded in | Destination CSV path. The report and action list are named from it. Parent directory is created if missing. |
| `-IncludeUnaffected` | switch | off | Include every enabled user, not just migration candidates. |
| `-ExportFixScript` | switch | off | Also writes a `..._Remediation.ps1` of commands for you to review and run yourself. The assessment still writes nothing to any tenant, and the generated file refuses to run until you read it. See [Fixing what it finds](#fixing-what-it-finds). |
| `-SkipLegacyPerUserMfa` | switch | off | **Skips** the legacy per-user MFA read, which every run otherwise performs. Only worth setting to avoid the beta endpoint entirely; it costs you the assessment's one real blind spot. See [Legacy per-user MFA](#legacy-per-user-mfa). |
| `-ExcludeUpnPattern` | string[] | none | Regex patterns matched against the UPN. Matching users are marked `Excluded` and left out of every count and work queue. See [Service accounts](#service-accounts-and-shared-mailboxes). |
| `-HtmlReport` | switch | off | Also write a self-contained HTML client report beside the CSVs. |
| `-CustomerName` | string | sign-in domain | The client's name. Sets the output folder name, the heading on the HTML report, and the `Company` field on every exported ticket, so five clients assessed back to back produce five folders you can tell apart. |
| `-ExportTickets` | switch | off | Also write a PSA-importable ticket queue. |
| `-MaxIndividualTickets` | int | 50 | Cap on individual tickets before High findings batch into a campaign ticket. |
| `-TicketHistoryPath` | string | beside the ticket CSV | Users already ticketed, so a re-run does not raise duplicates. See [Re-running without duplicating tickets](#re-running-without-duplicating-tickets). |
| `-IgnoreTicketHistory` | switch | off | Ticket every actionable user regardless of previous runs. |
| `-SkipAclHardening` | switch | off | Skip restricting output file permissions. Without it, a run that cannot make a report file owner-only (for example, a filesystem that ignores permissions) stops before writing that file. |
| `-PassThru` | switch | off | Emit per-user objects to the pipeline in addition to the summary. |

### `Invoke-EntraSmsVoiceSweep.ps1`

Accepts and passes through `-IncludeUnaffected`, `-SkipLegacyPerUserMfa`, `-ExcludeUpnPattern`, `-HtmlReport`, `-ExportTickets`, `-MaxIndividualTickets`, and `-SkipAclHardening`. Its own parameters:

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-TenantId` | string[] | none | One or more tenants. Accepts pipeline input. Mutually exclusive with `-TenantListPath`. |
| `-TenantListPath` | string | none | CSV with a `TenantId` column and optional `CustomerName`. |
| `-TenantProfile` | string[] | none | Sweep these [Tenant Profiles](#tenant-profiles). Each Tenant Profile's own values win over the sweep-wide ones. |
| `-AllTenantProfiles` | switch | off | Sweep every Tenant Profile in the Tenant Profile folder. |
| `-TenantProfileRoot` | string | `$env:ENTRA_SMSVOICE_PROFILE_ROOT`, then `profiles\` | Folder that holds Tenant Profiles. |
| `-ReportRoot` | string | **required** | Output root. One subfolder per tenant. Point at your protected client documentation store. |
| `-ClientId` / `-CertificateThumbprint` | string | none | App-only auth. Both or neither. |
| `-AssessmentScriptPath` | string | same directory | Path to the assessment script. |
| `-ThrottleLimit` | int | 1 | Tenants assessed concurrently, 1 to 16. Above 1 requires app-only auth. |
| `-Resume` | switch | off | Skip tenants already recorded as `Success` in the newest sweep summary under `-ReportRoot`. |
| `-SkipTenantLookup` | switch | off | Tenant Profile sweeps: don't look up the tenant GUID behind domain-form `TenantId`s, for example offline. A domain and a GUID naming the same tenant then aren't caught before connecting. |

### `Compare-EntraSmsVoiceAssessment.ps1`

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-BaselinePath` | string | **required** unless `-TenantProfile` or `-TenantProfilePath` | The earlier assessment CSV. |
| `-CurrentPath` | string | **required** unless `-TenantProfile` or `-TenantProfilePath` | The later assessment CSV. |
| `-TenantProfile` | string | none | Compare this Tenant Profile's two newest exports instead of naming files. |
| `-TenantProfilePath` | string | none | Full path to a Tenant Profile file, instead of a name. |
| `-TenantProfileRoot` | string | `$env:ENTRA_SMSVOICE_PROFILE_ROOT`, then `profiles\` | Folder that holds Tenant Profiles. |
| `-ReportRoot` | string | `reports\` beside the scripts | With `-TenantProfile` or `-TenantProfilePath`: where the exports are. Pass the sweep's `-ReportRoot` for sweep exports. |
| `-OutputPath` | string | timestamped CSV beside `-CurrentPath` | Destination for the change report. |
| `-IncludeUnchanged` | switch | off | Include users whose band did not move. |
| `-SkipAclHardening` | switch | off | Skip restricting output file permissions. |
| `-PassThru` | switch | off | Emit per-user change objects to the pipeline. |

---

## Output reference

### Console summary

| Field | Meaning |
|---|---|
| `TenantId` | Tenant the assessment actually ran against |
| `DirectoryUsersReturned` / `EnabledUsersAssessed` / `UsersSkippedNotEnabled` | The assessment's own arithmetic. The last two must sum to the first — that is what makes a silently dropped user visible instead of invisible. |
| `RegistrationCampaignState` | `enabled`, `disabled`, `default (Microsoft managed)`, or `unknown` when the policy read returned no state |
| `SmsPolicyState` / `VoicePolicyState` | AMP state of each method — what users are leaving |
| `PasskeyPolicyState` / `AuthenticatorPolicyState` | AMP state of `fido2` and `microsoftAuthenticator` — what users are supposed to arrive at. See [Can they actually move?](#can-they-actually-move) |
| `UsersInPasskeyScope` / `UsersInAuthenticatorScope` | Enabled users resolved into each destination method's scope |
| `BlockedOutsidePasskeyScope` / `BlockedOutsideAuthenticatorScope` | Blocked users outside each destination's scope |
| `BlockedWithNoDestination` | **Blocked users in scope for neither.** No campaign, nudge, or ticket can move these people until the policy changes. |
| `SmsPolicyInclude` / `SmsPolicyExclude` | Resolved include and exclude targets, with transitive member counts |
| `InSmsPolicyScope` / `InVoicePolicyScope` | Enabled users resolved into each method's scope |
| `UnresolvedPolicyTargets` | **Above zero means the two counts above are a floor, not a total.** The policy targets somebody this run could not resolve to users, so the tenant is at least as exposed as reported. Empty on a clean run. |
| `LegacyPerUserMfaChecked` | True unless `-SkipLegacyPerUserMfa` was set. False means that exposure is unassessed, whatever else the report says. |
| `LegacyPerUserMfaInForce` | Users `enabled` or `enforced` in legacy per-user MFA. In scope for the retirement whatever the modern policy says. |
| `LegacyPerUserMfaUnreadable` | Users whose state Graph would not return. Marked `(unreadable)`, never assumed clean. |
| `MigrationCandidates` | Users in policy scope **or** with a phone method registered |
| `Critical` / `High` / `Moderate` / `Low` | Risk-band counts across migration candidates |
| `PasswordlessCapableInScope` | In-scope users who already have a surviving method |
| `UsersWithPasskey` / `UsersWithoutPasskey` | Passkey adoption across every enabled user, not just migration candidates. With `UsersMissingFromReport` they sum to `EnabledUsersAssessed`. See [Who has a passkey](#who-has-a-passkey). |
| `UsersWithSurvivingMfa` / `UsersWithoutSurvivingMfa` | Users who do, and do not, hold an MFA method beyond SMS and voice, across every enabled user. With `UsersMissingFromReport` they sum to `EnabledUsersAssessed`. See [Who has MFA beyond SMS and voice](#who-has-mfa-beyond-sms-and-voice). |
| `CampaignCandidates` | Rows in `_SmsVoiceUsers_NoPasskey.csv`: a phone method registered, no passkey, not excluded. Always equal to the row count of the file `CampaignCandidateListPath` names. See [The no-passkey exports](#the-no-passkey-exports). |
| `NoPasskeyExternalOmitted` / `CampaignExternalOmitted` | External users held out of `_NoPasskey_Nonprivileged.csv` and `_SmsVoiceUsers_NoPasskey.csv`. `null`, not 0, when privilege discovery was incomplete. |
| `BlockedAtRetirement` | **Users stopped at sign-in when the retirement reaches them.** A phone is their only method that satisfies MFA. The number to drive to zero. External users are not in it; they are `ExternalPhoneOnly`. |
| `BlockedAdminsAtRetirement` | How many of those hold a privileged role |
| `BlockedFromFeb1` / `BlockedFromJul1` | `BlockedAtRetirement` split by date: 2027-07-01 is active Global Administrators. They sum to it. Both `null`, not 0, when the Global Administrator read was incomplete. |
| `ExternalPhoneOnly` | External users whose only MFA method is a phone, counted over the same migration candidates as `BlockedAtRetirement` and never in it. Does not depend on the Global Administrator read. See [External users are a separate group](#external-users-are-a-separate-group). |
| `GlobalAdminDateComplete` / `GlobalAdminDateGaps` | Whether active Global Administrators could be determined, and if not, which read failed |
| `UnrecognizedMethods` | Any registered method name this tool does not classify. Treated as not surviving, so affected users read as more exposed. |
| `StaleAccountsInActionList` / `NeverSignedInInActionList` | How much of the work queue is probably not a person. Check these against your leaver process before anybody starts chasing names. |
| `UsersMissingFromReport` | Enabled users with no row in the registration report (see Limitations) |
| `OldestReportRowUtc` | Age of the oldest registration-report row; the honest confidence marker for the run |

### CSV fields

| Column | Type | Description |
|---|---|---|
| `Risk` | string | Critical, High, Moderate, Low, or Informational. See [docs/Risk-Classification.md](docs/Risk-Classification.md). |
| `Reason` | string | Plain-language justification for the risk band. |
| `NextStep` | string | What to do about this user, specific to what they have registered. Same wording as the HTML report and the ticket queue, so the three cannot disagree. Every sequence registers the surviving method before removing the phone method. |
| `BlockedAtRetirement` | bool | **The stopped-at-sign-in flag.** A phone method is registered and nothing else the user holds both survives the retirement and satisfies MFA. These are the accounts stopped at sign-in on their `RetirementDate`. See [Who actually gets stopped](#who-actually-gets-stopped). |
| `RetirementDate` | date | The date Microsoft's blocking prompt applies to this user: `2027-07-01` for an active Global Administrator or an external user, `2027-02-01` for everyone else. On every row, so a sort by it is a work order. See [Two retirement dates](#two-retirement-dates). |
| `ExternalUser` | bool | The user's credentials are homed outside this tenant (a `federated` identity or any `externalUserState`), whatever `userType` says. A row with `BlockedAtRetirement` and `ExternalUser` both true is in the summary's `ExternalPhoneOnly`, not `BlockedAtRetirement`. See [External users are a separate group](#external-users-are-a-separate-group). |
| `DisplayName` | string | Directory display name. |
| `UserPrincipalName` | string | UPN. |
| `UserType` | string | `Member` or `Guest`. |
| `IsAdmin` | bool | Reported by the registration report as holding a privileged role. |
| `InSmsPolicyScope` | bool | Resolved into the SMS method's AMP scope after exclusions. |
| `InVoicePolicyScope` | bool | Resolved into the voice method's AMP scope after exclusions. |
| `DaysSinceLastSignIn` | int or marker | Whole days since the last successful sign-in. `(none recorded)` means never, or not since April 2020 — Microsoft keeps no history before then. `(not available)` means the tenant is not licensed to report sign-in activity (Entra ID P1/P2). **A name on a work queue that has not signed in for a year is a deprovisioning ticket, not a passkey one.** |
| `PerUserMfaState` | string | `disabled`, `enabled`, or `enforced` from legacy per-user MFA; `(not checked)` if `-SkipLegacyPerUserMfa` was set; `(unreadable)` if Graph would not answer. Always written, so the column never appears and disappears between runs. |
| `PhoneMethodsRegistered` | string | Semicolon-delimited subset of the retiring methods: `mobilePhone`, `alternateMobilePhone`, `officePhone`, `smsSignIn`, plus the older enum spellings `sms`, `mobileSMS`, `mobileCall`, and `alternateMobileCall`. Both generations are matched, because which one a tenant's report returns is not something to discover on the day. |
| `AllMethodsRegistered` | string | Every method reported for the user, or `(no row in registration report)` when the report had no data for them. |
| `SurvivingMfaMethods` | string | Semicolon-delimited subset of `AllMethodsRegistered` that keeps working after the retirement and satisfies MFA on its own, or **blank when the user holds none**. Passkeys appear here too. See [Who has MFA beyond SMS and voice](#who-has-mfa-beyond-sms-and-voice). |
| `PasskeyMethods` | string | Semicolon-delimited subset of `AllMethodsRegistered` that are passkeys, or **blank when the user holds none**. Sort or filter on this column to split the tenant into has-a-passkey and needs-one. Narrower than `IsPasswordlessCapable` on purpose — see [Who has a passkey](#who-has-a-passkey). |
| `PreferredMethod` | string | What the sign-in prompt defaults to today — a different question from what is merely registered. `(no row in registration report)` mirrors `AllMethodsRegistered`; `None set` means nothing in the classic second-factor list applies (a passkey-only user, typically). See [below](#preferred-method-vs-registered-methods). |
| `IsPasswordlessCapable` | bool | Reports a passwordless method. This is the mitigating control. |
| `UserId` | guid | Object ID. Kept last because it is a join key, not something you read. |

Eighteen columns, sorted highest risk first, then admins ahead of standard users, then display name.

The registration report also returns `isMfaCapable`, `isMfaRegistered`, and a per-row timestamp. None of them changed what anybody did with the file, so they are not written. Evidence age is still reported once, as `OldestReportRowUtc` in the summary, and a user with no report row is called out in `AllMethodsRegistered` and `PreferredMethod` rather than needing a column of its own.

### Who has MFA beyond SMS and voice

`SurvivingMfaMethods` lists, per user, the registered methods that keep working after the retirement and satisfy MFA on their own. **Blank means none**: the user has only a phone, or no MFA method at all. Filter it non-blank for who already has something else; filter it blank for who to contact.

| Counted | Not counted |
|---|---|
| Microsoft Authenticator (push, passwordless), OATH codes (software and hardware), passkeys and FIDO2 keys, Windows Hello for Business, the macOS Platform Credential, certificates, an external MFA provider (`externalAuthMethod`) | SMS and voice (the methods being retired); email, security questions, a Temporary Access Pass and app passwords, which survive but do not satisfy MFA alone; any method name the tool does not recognize, so an unknown spelling never makes a user look covered |

The summary counts both sides over every enabled user: `UsersWithSurvivingMfa + UsersWithoutSurvivingMfa + UsersMissingFromReport = EnabledUsersAssessed`, printed on the console under **MFA beyond SMS and voice** and shown in the HTML report as the "MFA beyond SMS/voice" and "No MFA beyond SMS/voice" cards. `UsersWithoutSurvivingMfa` is wider than `BlockedAtRetirement`: it also holds users with no MFA method at all, and external and pattern-excluded users. For who to act on first, use the action list.

The counts always cover the whole tenant; the assessment CSV carries every user only with `-IncludeUnaffected`. As with passkeys, this is registration, not use.

Every run also writes the two sides as their own files, from every enabled user, so the list of who to contact needs no filtering and no extra switch. Both are built by the function that produces the two counts, so each count is its file's row count:

| File | Who is on it | Columns worth knowing |
|---|---|---|
| `<stem>_MfaSatisfied.csv` ([sample](examples/Example-MfaSatisfied.csv)) | Users holding at least one counted method | `SurvivingMfaMethods`, `PasskeyMethods` (a user here may still need a passkey), `PhoneMethodsRegistered` (a phone that can be removed once the other method is confirmed) |
| `<stem>_MfaNeedsSetup.csv` ([sample](examples/Example-MfaNeedsSetup.csv)) | Users holding none | `Gap`: SMS or voice is their only MFA method (with their retirement date), no MFA method registered, or no method that satisfies MFA on its own. `RegisterThis`: a passkey or Microsoft Authenticator; a FIDO2 key or platform passkey set up with the user directly for a privileged account; for an external user, Authenticator or another surviving method in this tenant, or home-tenant MFA trust, because [a passkey cannot be registered for external users in the resource tenant](https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues) |

Users with no row in the registration report are in **neither** file — their methods are unknown, not missing — and the console prints how many to check by hand. `NeedsSetup` names who cannot satisfy MFA, so treat both files as targeting lists: attach them to the ticket or a secure share, not an email. Neither says a user is ready: nothing in a run verifies that a method is used.

### Who has a passkey

`BlockedAtRetirement` answers "can this user still sign in after the retirement." Driving it to zero does not need passkeys at all — Microsoft Authenticator satisfies it. Passkey adoption is the separate, longer piece of work, and `PasskeyMethods` is the column for it: **blank means no passkey**, so sorting on it splits the tenant in two.

Run it with `-IncludeUnaffected` to get the whole tenant. Without that switch the export only carries migration candidates, so users who are already off phone methods entirely are absent — fine for a lockout queue, wrong for a rollout roster:

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -IncludeUnaffected -OutputPath C:\Reports\Contoso-Passkeys.csv
```

**`PasskeyMethods` is deliberately narrower than `IsPasswordlessCapable`.** Microsoft defines `isPasswordlessCapable` as covering FIDO2, Windows Hello for Business **and** Microsoft Authenticator passwordless phone sign-in together. Two of those three are not passkeys, so reading that flag as a passkey roster marks a rollout finished when it is not — an Entra-joined estate on Windows Hello reads as fully adopted while nobody has registered a passkey. The column counts only what Microsoft documents as a passkey:

| Counted as a passkey | What it is |
|---|---|
| `passKeyDeviceBound` | A device-bound passkey |
| `passKeyDeviceBoundAuthenticator` | A passkey in Microsoft Authenticator |
| `passKeyDeviceBoundWindowsHello` | A passkey registered through Windows Hello |
| `passKeySynced` | A synced passkey (iCloud Keychain, Google Password Manager) |
| `fido2SecurityKey`, `fido` | A FIDO2 security key, which Microsoft documents as a device-bound passkey stored on a physical authenticator |

| Not counted | Why |
|---|---|
| `windowsHelloForBusiness` | Passwordless and phishing-resistant, but Graph carries a separate `passKeyDeviceBoundWindowsHello` value for Hello registered *as* a passkey. Folding plain Hello in would report a passkey the user never registered. |
| `microsoftAuthenticatorPasswordless` | Passwordless phone sign-in. Predates passkeys and is not FIDO2. |
| `macOsSecureEnclaveKey` | The macOS Platform Credential. Hardware-backed, but Microsoft does not document it as a passkey type. |

Those users show blank in `PasskeyMethods` while still naming their method in `AllMethodsRegistered`, so "no passkey" never reads as "no protection".

A user with no row in the registration report is counted in neither figure. Their passkey state is unknown, not absent, and counting them as needing one would overstate the work by exactly the number of people nobody can assess. `UsersMissingFromReport` reports them, and the identity `UsersWithPasskey + UsersWithoutPasskey + UsersMissingFromReport = EnabledUsersAssessed` holds on every run.

**Where the answer appears.** One run gives the adoption figure three ways, all from the same rows:

| Output | What it gives you |
|---|---|
| Assessment CSV, `PasskeyMethods` | Per user. With `-IncludeUnaffected`, the whole enabled tenant; filter blank for who still needs one. `AllMethodsRegistered` beside it is the full method list, Windows Hello and Authenticator included. |
| Summary and `-HtmlReport` | `UsersWithPasskey` and `UsersWithoutPasskey`, shown in the HTML as the "Hold a passkey" and "No passkey" cards. |
| `<stem>_NoPasskey_Nonprivileged.csv` | The campaign list: known, enabled, in-scope nonprivileged users without a passkey. Privileged and external accounts are held out of it but still appear in the assessment CSV. See [The no-passkey exports](#the-no-passkey-exports). |

**Registered is not used.** Every figure here comes from registration. Nothing in a run reads which method a user signed in with, whether the passkey policy covers them, or whether a sign-in succeeded, so a populated `PasskeyMethods` is not evidence of adoption in use. The Authentication methods **Activity** blade's Usage tab answers that question.

**Licensing.** The registration data is the same source as that Activity blade, which Microsoft lists as requiring Microsoft Entra ID P1 or P2 ([Authentication Methods Activity: permissions and licenses](https://learn.microsoft.com/entra/identity/authentication/howto-authentication-methods-activity#permissions-and-licenses)). The assessment has no fallback for that read: if Graph refuses it, the run stops there rather than writing a roster with everyone missing.

### Preferred method vs. registered methods

`BlockedAtRetirement` answers "does this user have anything left to sign in with." It does not answer a different question a real tenant surfaced: a user can hold Microsoft Authenticator, so they are not blocked, and still be shown a text message every time they sign in, because Entra decides the default sign-in prompt from one of two unrelated fields:

- **System-preferred MFA is on** (`isSystemPreferredAuthenticationMethodEnabled`): Entra recalculates the strongest registered method live. This cannot get stuck on SMS once a better method exists.
- **System-preferred MFA is off**: the user's own choice, made once and never revisited. Somebody who registered Authenticator last year can still default to SMS today, and nothing prompts them to change it before the method disappears on 2027-02-01.

`PreferredMethod` reads whichever of the two applies. `UsersDefaultingToPhonePrompt` in the summary counts everyone whose default is SMS or voice **and** who is not already caught by `BlockedAtRetirement` — the population that will not be locked out, but will hit a confusing, unexplained sign-in prompt on the retirement date instead. Have them set a different default in **Security Info** before then.

---

## Risk classifications

Summarized here; full logic and remediation guidance in [docs/Risk-Classification.md](docs/Risk-Classification.md).

| Band | Condition |
|---|---|
| **Critical** | Privileged user, in policy scope, phone method registered, not passwordless-capable |
| **High** | In policy scope with a registered phone method and no passwordless method, or in policy scope and not passwordless-capable |
| **Moderate** | Phone method registered, no passwordless method, but outside resolved modern policy scope — usually legacy per-user MFA exposure |
| **Low** | Exposed to the change but already passwordless-capable |
| **Informational** | No resolved exposure |
| **Excluded** | Not a risk level. The user matched `-ExcludeUpnPattern` and was left out of every count. |

---

## The window

`Show-EntraSmsVoiceSweepGui.ps1` is a Windows window over the sweep, for the one thing the command line is worst at: entering a dozen tenants and their customer names without hand-editing a CSV, then watching a long run and finding the output afterwards.

```powershell
.\Show-EntraSmsVoiceSweepGui.ps1
```

If you have [Tenant Profiles](#tenant-profiles), the window opens on a checklist of them: tick the tenants, choose an output folder, press **Run sweep**. The list shows Tenant Profile name, customer and tenant only — never the client ID or thumbprint, since this window gets screen-shared. Pass `-TenantProfileRoot` to point it at a different Tenant Profile folder. Otherwise, or on the **Tenant list** tab:

Type the tenants into the grid, choose an output folder, press **Run sweep**. Each tenant gets its own folder named from its customer name:

```
D:\ClientEvidence\Contoso Manufacturing\EntraSmsVoiceMigrationImpact_20260821_143000.csv
D:\ClientEvidence\Contoso Manufacturing\..._ActionList.csv
D:\ClientEvidence\Fabrikam Legal\...
D:\ClientEvidence\SweepSummary_20260821_143000.csv
D:\ClientEvidence\EstateReadiness_20260821_143512.html
```

It contains **no assessment logic.** Every tenant is assessed by the same script the command line calls, with the same arguments, so the window cannot report something the command line would not. What it adds:

- **Validation before anything connects.** A typo in row nine of a ninety-tenant list is a message while you are still looking at the grid, not an error forty minutes in after eight customers have been assessed. It checks tenant identifiers, customer names that cannot be folder names, and two customers whose names would collide into one output folder.
- **The equivalent command line, printed before the run starts.** Copy it out and schedule it. A window whose actions cannot be reproduced on the command line is a window you cannot automate, and an estate sweep is exactly the thing worth running nightly.
- **Live progress**, rather than a frozen window for forty minutes.
- **Import and save the tenant list**, so an estate is typed once.

> [!NOTE]
> Windows only — it is built on WPF. Everything it does is available on any platform through `Invoke-EntraSmsVoiceSweep.ps1 -TenantListPath <csv> -ReportRoot <folder>`, and on Linux or macOS the script says so rather than failing with a type-load error.

Parallel runs and unattended runs need app-only authentication, exactly as they do on the command line: fill in both the client ID and the certificate thumbprint, or neither.

---

## Estate roll-up

Ninety per-tenant reports do not answer the question that decides the week: across all of them, which results can I believe, and who do I work first.

```powershell
.\New-EntraSmsVoiceEstateReport.ps1 -ReportRoot D:\ClientEvidence\EntraMigration
```

Reads the newest `SweepSummary_*.csv` and writes one self-contained HTML page ([sample](examples/Example-EstateReport.html)). No Graph calls, no permissions, no network — it is safe to run on a machine that has never connected to a tenant.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-ReportRoot` | string | — | The sweep's output root. The newest `SweepSummary_*.csv` beneath it is used. One of `-ReportRoot` or `-SummaryPath` is required. |
| `-SummaryPath` | string | — | A specific `SweepSummary_*.csv`, for rolling up an older sweep or one kept elsewhere. |
| `-OutputPath` | string | beside the summary | Where to write the HTML. Defaults to `EstateReadiness_<timestamp>.html` next to the summary it was built from. |
| `-Title` | string | `Managed estate` | The heading on the page, for an MSP that wants its own name on it. |
| `-SkipAclHardening` | switch | off | Leave the file's permissions alone. See [Security](#security). |
| `-PassThru` | switch | off | Also return the roll-up object, for scripting against the numbers without parsing HTML. |

Customers are ranked the way the estate should be worked, which is **not** by finding count:

1. **Tenants that did not report**, named with their error. A tenant with no data is not a tenant with no findings.
2. **Tenants that reported nothing on a result that cannot be trusted.** Their policy migration is incomplete, so the legacy per-user MFA and SSPR pages still govern them and this assessment cannot read either. A zero there means *not measured*. Left at the bottom of a spreadsheet these get skipped, because they look exactly like a genuinely clean tenant.
3. **Then by how many users are stranded** at the retirement, then by risk band.

The first two get their own callout bands above the table, because their rows look unremarkable and a reader scanning for large numbers misses them. A third band names any tenant whose figures are more than fourteen days old — rows that `-Resume` carried forward from an earlier sweep, or that predate the `AssessmentTimeUtc` column and so cannot be dated. Their numbers describe the tenant as it was, not as it is.

> [!IMPORTANT]
> This page names every customer in the estate alongside how many of their privileged accounts are about to lose MFA. It is the single highest-value file this project produces and the least suitable for sending anywhere. `.gitignore` covers `EstateReadiness_*.html`, but that is a safety net, not a control.

---

## AI client narrative

The assessment produces numbers. A client wants three sentences and a list of what to do. `New-EntraSmsVoiceAiNarrative.ps1` asks Claude to draft that from one assessment's summary, using your own Claude API key.

```powershell
# See exactly what would be sent, without sending it (no key needed)
$summary = .\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantProfile Contoso
$summary | .\New-EntraSmsVoiceAiNarrative.ps1 -ShowPayload

# Once per workstation: store the key, encrypted, in the default SecretManagement vault
Install-Module Microsoft.PowerShell.SecretManagement, Microsoft.PowerShell.SecretStore -Scope CurrentUser
Register-SecretVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore -DefaultVault
Set-Secret -Name EP_ANTHROPIC_API_KEY -Secret (Read-Host -AsSecureString 'Claude API key')

# Draft the summary; the stored key is found without any key parameter
$summary | .\New-EntraSmsVoiceAiNarrative.ps1 -OutputPath .\reports\Contoso\Narrative.html
```

The key is looked up in this order: the secret named by `-ApiKeyName`, the `EP_ANTHROPIC_API_KEY` environment variable (for a one-off key in this session), then a secret named `EP_ANTHROPIC_API_KEY` in the default vault. A locked vault counts as no stored key; `Unlock-SecretStore` opens it for the session.

This is the one script in the project that sends anything to a third party, and it does so only when you run it. Nothing else calls it, and it never contacts Microsoft Graph.

**What leaves the workstation** is a fixed list of counts, yes/no flags, policy state words (`enabled`, `migrationInProgress`) and two dates cut to the day, copied field by field from the summary. Names never go: not users, groups, Conditional Access policies, authentication strengths, domains, file paths or the tenant ID. A field added to the summary later stays home until somebody adds it to the list on purpose, and a value that is not what its field promises (text in a count, a sentence in a state) goes as `null`. `-ShowPayload` prints the request body, so you can show a client what was shared.

**What comes back** is checked before it is used. A reply that was refused, cut off, or missing a field fails the run and writes nothing. Every next step must name the figure it acts on, and the page prints that figure from the tool's own numbers rather than from the model's prose. Everything the model wrote is HTML-encoded. The page opens with *AI-drafted from aggregate counts. Review before sending.*, because it is: the model knows only the counts, and the rules it is given (null is not assessed, registered is not used, no "ready" or "compliant") are instructions, not guarantees.

**The counts are checked against each other first.** Several summary figures must agree by construction: the passkey split sums to the enabled users, the no-passkey list falls short of everyone without a passkey only by the pattern-excluded users, and the group-import file's licensed, unlicensed and unknown counts sum to that list. The script checks these in code before sending; a failure is a console warning and a row in a section at the top of the page marked *For the technician, not for the client*, where the model's own notes on anything that looks inconsistent also go. The model is told to keep failed figures out of the client text. Delete that section before the page goes to a client. The campaign step is sized by `CampaignGroupImportCount`, the licensed users the campaign reaches, with the unlicensed and unknown-license counts named beside it.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-InputObject` | object | pipeline | The assessment summary. Per-user rows from `-PassThru` can come along; they are ignored. |
| `-OutputPath` | string | — | The HTML file to write. Required unless `-ShowPayload`. |
| `-ApiKeyName` | string | — | A [SecretManagement](https://learn.microsoft.com/powershell/utility-modules/secretmanagement/overview) secret holding the key. Without it the key comes from `EP_ANTHROPIC_API_KEY`, then from a default-vault secret of that name. |
| `-ShowPayload` | switch | off | Print the request body and send nothing. |
| `-Now` | datetime | today | The date the draft is written as of. |
| `-SkipAclHardening` | switch | off | Leave the file's permissions alone. See [Security](#security). |
| `-PassThru` | switch | off | Also return the parsed narrative. |

The key is read under the name `EP_ANTHROPIC_API_KEY`, as a variable or a vault secret, and never under the generic `ANTHROPIC_API_KEY`, so a key exported for another tool is not used, or billed, here. It is never written to the console, a file or an error message. API usage is billed to the key's Anthropic account.

---

## Can they actually move?

Every instruction this tool produces ends in some form of "register a passkey or Microsoft Authenticator". That is only actionable if the method is **enabled** in the Authentication Methods Policy **and** the user is **inside its scope**. Microsoft states the prerequisite directly: before running a registration campaign, ensure Passkey (FIDO2) is enabled and that your SMS and voice users are included in a passkey-enabled policy.

A tenant that skipped it produces the worst outcome available here — not a missed finding, but a correct one nobody can act on. The work queue is right, the tickets go out, the emails land, and every user who follows the instruction hits a policy that will not let them register. That burns a technician's week before anyone works out why.

So the assessment reads both destinations as well as both sources:

| Reported | What it tells you |
|---|---|
| `PasskeyPolicyState`, `AuthenticatorPolicyState` | Whether the destination is enabled at all |
| `UsersInPasskeyScope`, `UsersInAuthenticatorScope` | How many enabled users each destination actually covers |
| `BlockedWithNoDestination` | Blocked users in scope for neither. **Read this before sending anybody a ticket.** |

Three outcomes, each stated on the console next to the lockout count rather than left in the summary file:

- **Neither method enabled.** There is nowhere to go. Fix the policy before the campaign; the queue is unactionable until you do.
- **Enabled, but blocked users are outside the scope.** Common when passkeys were switched on for a pilot group and never widened. Widen the scope, then run the campaign.
- **Every blocked user is in scope.** The campaign can reach all of them, and the numbers below are a work queue rather than a policy problem.

This is read from the policy rather than inferred from what users have registered, because a user with nothing registered looks identical whether the method was available to them or not.

---

## Who actually gets stopped

If the question is "will any of my users turn up on a Monday and be unable to work", the risk bands are not the answer. `BlockedAtRetirement` is.

Microsoft's blocking prompt on 2027-02-01 applies to users whose **only available MFA method is SMS or voice**. That is narrower than the risk bands, which measure whether a user holds a *passwordless* method. Microsoft Authenticator push is not passwordless and is also not being retired, so somebody holding it is `High` and is not stopped.

Stopped is not locked out, and the tool never says it is. Microsoft's [retirement FAQ](https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-faq) answers "Are customers going to get locked out?" with no: these users meet a passkey registration prompt they cannot skip, and get in by completing it. The work this count measures is the users who cannot complete it on the spot, and the help-desk time that costs on the day.

### Two retirement dates

The same [FAQ](https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-faq) gives two groups until **2027-07-01**: Global Administrators while the role is active, and external users. Everyone else is on 2027-02-01, including a Global Administrator who is only PIM-eligible and has not activated, and an internal guest. Each row's `RetirementDate` says which applies, and the summary splits `BlockedAtRetirement` into `BlockedFromFeb1` and `BlockedFromJul1`.

- **Active Global Administrator** means the role is in force when the assessment runs: a standing assignment, direct or through a role-assignable group, or a PIM activation running at that moment (`/roleManagement/directory/roleAssignmentScheduleInstances`, under the `RoleManagement.Read.Directory` already requested). A Global Administrator who activates only now and then is on 2027-02-01 on a run made between activations. That is the earlier date, so the safe one.
- **External** is decided by how the user signs in, not by `userType`, because Microsoft [states the two are independent](https://learn.microsoft.com/entra/external-id/user-properties): a user with a `federated` sign-in identity (another Entra organization, a Microsoft account, Google, email one-time passcode, a SAML provider), or with any `externalUserState`, which also catches an invitation not yet redeemed. A B2B member is external; an internal guest is not.
- **When the Global Administrator read fails**, every internal user is shown on 2027-02-01 and both split counts are `null`. A deadline shown too early costs a technician time; one shown too late costs a user their sign-in.

### External users are a separate group

An external user whose only MFA method is a phone is not counted in `BlockedAtRetirement`. That number's fix is a passkey, and passkey registration [isn't supported for external users in the resource tenant](https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues); Microsoft's [FAQ](https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement-faq) planned passkey support for B2B guests and members for Q1 2027 as of December 2026; check the known-issues page before relying on either. They are counted as `ExternalPhoneOnly` instead, over the same candidates, and their row still reads `BlockedAtRetirement` true with `ExternalUser` true, so the CSV carries both facts.

The advice for them is a different method, before 2027-07-01: Microsoft Authenticator or another surviving method registered in this tenant, or, if their home organization uses Microsoft Entra, [trusting MFA from their home tenant](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration#to-change-inbound-trust-settings-for-mfa-and-device-claims) in cross-tenant access settings. The console, HTML report, action list and tickets (heading *EXTERNAL USER WITH ONLY A PHONE FOR MFA*, due 2027-07-01) name them apart. Microsoft does not document what its blocking prompt does for an external user who cannot register a passkey, and the tool does not guess.

External users are held out of `_NoPasskey_Nonprivileged.csv`, `_SmsVoiceUsers_NoPasskey.csv` and `_CampaignGroup_Import.csv`, and counted per file as `NoPasskeyExternalOmitted` and `CampaignExternalOmitted`; the console prints both. A user who is both privileged and external is counted as privileged only, so nobody is in two omitted counts. `Get-EntraPasskeyCampaignAudience.ps1` applies the same rule and lists them on its excluded file with the reason `External`.

The two populations cut across each other. From the sample data:

| User | Band | Registered | Stopped on 2027-02-01 |
|---|---|---|---|
| Marcus Whitfield | High | `mobilePhone` | **Yes** |
| Tobias Lindqvist | High | `softwareOneTimePasscode` | No |
| Rosalind Achebe | Moderate | `officePhone`, `email` | **Yes** |
| Emeka Osondu | Low | `mobilePhone`, `windowsHelloForBusiness` | No |

A `Moderate` user can be stopped while a `High` user is not. Sorting your work by risk band alone will leave people stopped at sign-in, which is why `BlockedAtRetirement` leads the console summary, gets its own band at the top of the HTML report, and sorts first inside each band of the action list.

**Read the bands as "how much migration work", and this number as "who stops working".** Drive it to zero before the date; the bands tell you how much campaign effort stands between here and that.

Two honest caveats:

- `email` and `securityQuestion` satisfy self-service password reset, not MFA, so they do not count as surviving. A temporary access pass expires by design and does not count either.
- A method this tool does not recognize is treated as **not** surviving, so an unfamiliar name makes a user look more exposed rather than less. Any such names are listed in `UnrecognizedMethods` in the summary. Over-warning costs a review; under-warning costs somebody their morning.

---

## Coverage: who this actually finds

The claim is "every user in the tenant who is exposed." Here is exactly what that means, so you can defend it in a client conversation.

**Included.** Every enabled user object returned by `/users`, members and guests, with full pagination. Every user resolved into SMS or voice policy scope, including through nested groups, with exclusions applied afterwards as an override. Every user with a phone-based method in the registration report, whether or not they resolve into modern policy scope.

**A user cannot be silently missed on the registration side.** If a user has no row in the registration report, the registration-derived fields default to `False`, which means `IsPasswordlessCapable` is `False`, which means an in-scope user lands in `High` rather than being quietly dropped. The failure mode is a false positive, not a false negative. Those rows read `(no row in registration report)` in `AllMethodsRegistered`, and `UsersMissingFromReport` counts them, so you can tell the difference between "nothing registered" and "no data".

**Pagination failures are not silent either.** A throttled request retries with backoff, and an unrecoverable one throws. There is no code path that returns a short list and reports it as complete.

**Not included, by design or by data source:**

| Population | Why | What to do |
|---|---|---|
| Disabled users | `userRegistrationDetails` does not return them | Re-run after any bulk re-enablement |
| Users enabled for SMS/voice only via legacy per-user MFA | Read on every run, from a beta endpoint | Covered by default. `-SkipLegacyPerUserMfa` turns it off, and then the `Moderate` band surfaces the symptom with nothing to confirm it. |
| Effective Conditional Access outcome | Not read | Policy scope is not the same as being challenged at sign-in |
| Non-human accounts | Shared mailboxes, sync accounts, and service accounts appear as ordinary users | Filter by your naming convention with `-ExcludeUpnPattern`, or drop them from the action list after review |

That last one matters operationally. A tenant with `All users` targeting will surface shared mailbox and service account objects as migration candidates. They are technically in scope but nobody signs into them interactively, so review before they become tickets.

---

## Legacy per-user MFA

The one exposure this assessment can otherwise miss entirely.

Legacy per-user MFA is a separate enforcement layer that predates the Authentication Methods Policy and is not replaced by it. A user `enabled` or `enforced` there is in scope for the SMS and voice retirement whatever the modern policy says — and the modern registration campaign does not reach them, so a passkey push aimed at that user lands nowhere and the run after this one reports them unchanged.

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com
```

Every run reads this state by default. Opting out with `-SkipLegacyPerUserMfa` leaves those users surfacing as `Moderate` with an instruction to go and check a portal by hand. Across an estate that is one manual check per tenant that does not happen, and a tenant still running on legacy per-user MFA assesses as unremarkable.

**It needs no extra access.** The state is readable at `GET /beta/users/{id}/authentication/requirements` with `Policy.Read.All`, which every run already requests, and Global Reader is a supported role. The only reason to skip it is to avoid the beta endpoint entirely, not permission. The cost is one batched Graph call per twenty users.

What the check changes:

| | With `-SkipLegacyPerUserMfa` | Default run |
|---|---|---|
| `PerUserMfaState` | `(not checked)` on every row | `disabled`, `enabled`, `enforced`, or `(unreadable)` |
| A user held in legacy MFA | `Moderate`, "go and check a portal" | The band their real exposure earns, up to `Critical`, with a next step that starts by converting them to the modern policy |
| A `Moderate` user who is genuinely clear | Indistinguishable from the above | Confirmed stale registration, no portal visit |
| Summary | — | `LegacyPerUserMfaChecked`, `LegacyPerUserMfaInForce`, `LegacyPerUserMfaUnreadable` |

**Not knowing never looks like knowing.** A denied read, a request Graph left unanswered, and a `200` with no state in the body all land as `(unreadable)`, counted in `LegacyPerUserMfaUnreadable`. None of them is ever treated as "no legacy MFA," because that reading is indistinguishable from a genuine all-clear, and it is exactly the one that leaves somebody locked out with a clean report on file. A throttled request inside a batch returns `200` at the envelope level, so nothing above the per-request loop would retry it on its own; the script retries it across rounds instead of giving up.

A non-zero `LegacyPerUserMfaInForce` is also an MFA enforcement finding in its own right: per-user MFA sitting underneath a Conditional Access policy has its own trusted-IP bypass and its own remembered-device setting, neither of which Conditional Access knows about. See [docs/MFA-Enforcement.md](docs/MFA-Enforcement.md).

---

## Service accounts and shared mailboxes

A tenant targeting `All users` surfaces every shared mailbox, sync account, and service account as a migration candidate. They are technically in scope, nobody signs into them interactively, and ticketing them wastes a technician's afternoon.

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.onmicrosoft.com `
    -ExcludeUpnPattern '^svc-', '^shared-', '^noreply@'
```

Patterns are regular expressions matched case-insensitively against the UPN. Anchor them yourself: `^svc-` catches `svc-backup@contoso.com` and leaves `marc.svc-jones@contoso.com` alone, while `svc-` catches both. An invalid pattern fails at parameter binding, before the tenant is contacted.

**Matching users are marked, not deleted.** Their row stays in the assessment CSV with `Risk = Excluded`, and they are left out of every count, the action list, the tickets, and the report. That distinction matters: a filter that silently removes people from a security assessment is how a real account disappears behind a careless pattern, and nothing about the output would look unusual. The summary reports `UsersExcludedByPattern` and the patterns used, and the console says how many were removed.

Check that number on the first run for a new customer. If it is larger than the count of non-human accounts you expect, the pattern is too broad.

The sweep accepts the same parameter, since one naming convention usually covers a whole estate.

---

## Fixing what it finds

The assessment writes nothing to any tenant, and that does not change. What `-ExportFixScript` adds is a **file**:

```powershell
.\Get-EntraSmsVoiceMigrationImpact.ps1 -TenantId contoso.org -ExportFixScript
```

You get `..._Remediation.ps1` beside the CSVs: one commented block per actionable user, with the exact Graph calls. Nothing in it has run, and it opens with a `throw` so running it unread does nothing at all. Every command that would change the tenant is commented out.

**The central remediation cannot be automated, by anyone.** No Graph call registers a passkey on somebody's behalf; registration requires the user present with their device. That is the point of a passkey. What the script automates is the supporting cast, and the order is the whole value:

1. **Issue a Temporary Access Pass.** This is what lets somebody register a passkey *without* the phone they are about to lose. Skip it and you strand exactly the people you were trying to help.
2. **The user registers.** A human step. The script says so and stops.
3. **Verify the new method exists.**
4. **Only then remove the phone method.** This line is commented out and it is last, because removing a phone before a replacement is confirmed working is precisely the lockout this whole tool exists to prevent.

The commands need `UserAuthenticationMethod.ReadWrite.All` and `Policy.ReadWrite.AuthenticationMethod` — write permissions, well beyond the read-only set the assessment ran with. That escalation is yours to make deliberately.

---

## Passkey registration campaign

The assessment tells you who is exposed; the campaign gets people registered. Two scripts, one tenant at a time:

```powershell
# 1. Read-only: active members (enabled, licensed, signed in within 30 days), break-glass and named service accounts out
./Get-EntraPasskeyCampaignAudience.ps1 -TenantId contoso-example.com -BreakGlassUpn bg01@contoso-example.com -ExcludeUpnPattern '^svc-'

# 2. Preview the group and campaign change (read-only sign-in, saves the plan as JSON)
./Set-EntraPasskeyCampaign.ps1 -TenantId <tenant GUID> -AudiencePath <audience CSV> -BreakGlassUpn bg01@contoso-example.com

# 3. Apply it, confirming each change
./Set-EntraPasskeyCampaign.ps1 -TenantId <tenant GUID> -AudiencePath <audience CSV> -BreakGlassUpn bg01@contoso-example.com -Apply
```

`Set-EntraPasskeyCampaign.ps1` is the only script here that changes a tenant ([ADR 0003](docs/adr/0003-passkey-campaign-writes.md)): it creates or reuses a security group, adds members (never removes), and sets the registration campaign to passkeys for that group with break-glass accounts excluded. It skips the campaign step when the passkey (FIDO2) policy would make the nudge a no-op, and it does not change passkey profiles, Conditional Access, or the SMS and voice methods. The full runbook, including the synced versus device-bound decision and why SMS still works until Conditional Access requires a phishing-resistant strength, is [docs/Passkey-Campaign.md](docs/Passkey-Campaign.md).

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `...is not digitally signed. You cannot run this script on the current system.` | The repo was downloaded as a zip, so the files carry the Mark of the Web and the execution policy refuses them. Step-by-step fix in [Installation](#cannot-be-loaded--is-not-digitally-signed): `Get-ChildItem -Recurse \| Unblock-File`, then confirm the policy is `RemoteSigned`. |
| `Microsoft.Graph.Authentication is required but is not installed.` | Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`. |
| Sign-in succeeds but results are for the wrong tenant | A cached Graph session was reused. Run `Disconnect-MgGraph`, then re-run with an explicit `-TenantId`. |
| `Insufficient privileges to complete the operation` on the reports endpoint | `AuditLog.Read.All` was not consented. Have an admin consent to all six delegated scopes. |
| `No enabled users were returned` | The signed-in account lacks `User.Read.All`, or is signed in to a tenant with no enabled users. |
| Run is slow or intermittently errors on large tenants | Graph throttling. The script retries HTTP 429/503/504 with exponential backoff up to five attempts. Use `-Verbose` to confirm retries are happening rather than a hard failure. |
| `UsersMissingFromReport` is unexpectedly high | Report latency, or recently created users. Re-run after 24 to 48 hours before acting on the delta. |
| Empty CSV, zero migration candidates | Both SMS and voice are already disabled in AMP and no phone methods are registered. Verify against the portal, and check legacy per-user MFA settings separately. |
| Every user is `Moderate` | SMS and voice are disabled in AMP but phone numbers remain registered. This is the legacy per-user MFA pattern. |

---

## Known limitations

These are properties of the data sources, not defects. Read them before presenting results to a client.

- **Disabled users are excluded.** `userRegistrationDetails` does not return disabled users. The script reads `accountEnabled` separately and assesses enabled users only. Disabled accounts that get re-enabled after the assessment are not represented.
- **Reporting latency.** The registration report is not real-time. `OldestReportRowUtc` in the summary is the age of the oldest row behind the assessment, so the confidence in a run is visible. Do not treat a run as a live directory query.
- **SMS and voice are not separately registered.** Entra stores a phone number with a type, not an "SMS registration" and a "voice registration." `mobilePhone` can satisfy both; `officePhone` is voice-only. There is no clean per-user SMS-versus-voice split available, so the script reports phone-method capability and leaves policy scope to distinguish intent.
- **Legacy per-user MFA is read from a beta endpoint.** Users enabled for SMS or voice through legacy per-user MFA service settings are in scope for the retirement, and that state has no Graph v1.0 equivalent — it exists only at `/beta/users/{id}/authentication/requirements`. Every run reads it, using the `Policy.Read.All` the script already requests. `-SkipLegacyPerUserMfa` opts out, and then `PerUserMfaState` reads `(not checked)` on every row and that exposure is unassessed.
- **Conditional Access is not evaluated.** A user may be in AMP scope but never challenged, or may be blocked by a Conditional Access grant this script does not read. Policy scope is not the same as effective sign-in behavior, and it is not the same as MFA being enforced at all — see [docs/MFA-Enforcement.md](docs/MFA-Enforcement.md) for the ten common reasons a tenant with a Require-MFA policy is not actually requiring MFA.
- **Guest and B2B readiness.** Guests are assessed, but passkey support for B2B and internal guest users is on a separate Microsoft timeline. Treat guest findings as requiring independent validation.
- **Nested groups are resolved transitively; dynamic groups are point-in-time.** A dynamic group's membership can change between the assessment and the 2027-02-01 retirement.

---

## Contributing

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -SkipPublisherCheck
Install-Module PSScriptAnalyzer -Scope CurrentUser

./tools/Invoke-Checks.ps1   # module check, analyzer, full suite
git config core.hooksPath .githooks   # optional: run it before every push
```

CI runs the same script on Linux and Windows on every push and pull request, and fails on any finding.

The suite covers the risk model, AMP include/exclude resolution against a mocked Graph, both output-sanitization controls, the executive summary arithmetic, and the generated report's security properties. It also covers the repository's own structure: broken relative documentation links, `.gitignore` negations that no longer match where a file lives, and anything export-shaped committed outside `examples/` all fail the build. That last group is the defect class that shipped in 1.0.0 and was invisible to human review.

The assessment is a script rather than a module, so the tests parse it and lift out individual function definitions by name instead of dot-sourcing it, which would execute the Execution section and reach for Graph. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Security

This tool processes identity-security metadata. See [SECURITY.md](SECURITY.md).

**Never commit a real exported CSV, even to a private repository.** Exports contain UPNs, administrative status, registered authentication methods, and identity-security posture. The script belongs in source control; live tenant evidence belongs in your protected client documentation system. The `.gitignore` blocks the default output pattern, but the `.gitignore` is a safety net, not a control.

---

## Related resources

- [Passkeys by default and retirement of Microsoft-provided SMS and voice authentication](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement)
- [FAQ for Microsoft-provided SMS and voice retirement](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement-faq)
- [Choose a telephony provider for SMS and voice authentication](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-phone-providers)
- [Microsoft's SMS/voice usage analyzer (official)](https://github.com/microsoft/entra-sms-voice-usage-analyzer)
- [Graph API: list userRegistrationDetails](https://learn.microsoft.com/en-us/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0)
- [Authentication methods activity](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity)

Microsoft's timeline and where SMS and voice hide in a tenant: [docs/Microsoft-Migration-Background.md](docs/Microsoft-Migration-Background.md).

Control-framework mapping (NIST CSF 2.0, SP 800-53, SP 800-63B, CIS v8): [docs/Risk-Classification.md](docs/Risk-Classification.md#framework-mapping).

Running this at estate scale: [docs/Operations-Playbook.md](docs/Operations-Playbook.md).

---

## License

MIT. See [LICENSE](LICENSE).

Not affiliated with or endorsed by Microsoft.
