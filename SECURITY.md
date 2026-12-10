# Security Policy

## What this tool does and does not do

`Get-EntraSmsVoiceMigrationImpact.ps1` performs **HTTP GET requests only** against Microsoft Graph. It does not create, update, or delete any object. It does not modify users, groups, authentication methods, the Authentication Methods Policy, the registration campaign, or any other tenant setting.

Every run writes two spreadsheets: the full assessment CSV at the path you specify, and an action list CSV beside it. When privilege discovery completes, two no-passkey export CSVs are written beside them as well. `-HtmlReport`, `-ExportTickets`, and `-ExportFixScript` add further files in the same folder. All of them are written locally. Nothing is uploaded anywhere.

The generated remediation script is the one output that contains write commands. It is written to disk for you to read and run yourself; this tool never executes it.

`Set-EntraPasskeyCampaign.ps1` is the one script in the repository that writes to a tenant, and only with `-Apply`: it creates or reuses a security group, adds members to it, and sets the registration campaign in the authentication methods policy. Without `-Apply` it signs in with read scopes only and writes nothing but a local plan file. See [ADR 0003](docs/adr/0003-passkey-campaign-writes.md) and [docs/Passkey-Campaign.md](docs/Passkey-Campaign.md). `Get-EntraPasskeyCampaignAudience.ps1`, which produces its input, is read-only; its two CSVs name every active user and every excluded account with the reason, and are handled like any other export.

Every Graph endpoint the script contacts is declared against a single `$script:GraphBase` constant, so the network surface is auditable by reading the script. If you are running this in a client tenant for the first time, read it before you run it. That is the intended workflow.

## Data sensitivity

**This tool processes identity-security metadata.** The output is not a benign user list.

A generated CSV contains, per user:

- User principal names and display names
- Object IDs
- Administrative status (`IsAdmin`)
- Every registered authentication method
- Whether the user is passwordless-capable
- The method their sign-in prompt defaults to today
- Legacy per-user MFA state
- Days since their last successful sign-in
- A risk band that explicitly identifies which accounts are weakest

Taken together, this is a targeting list. It tells a reader exactly which privileged accounts rely on phone-based authentication and lack a phishing-resistant method. In the hands of an attacker running a SIM-swap or MFA-fatigue campaign (MITRE ATT&CK `T1451`, `T1621`, `T1111`), it removes the reconnaissance step entirely.

Handle it accordingly:

- **Never commit a real export to version control**, including a private repository. Private repositories change visibility, get forked, get transferred, and get accessed by collaborators who were never scoped to that client.
- Store exports in your protected client documentation system with the same controls you apply to a penetration test report.
- Apply a retention period. Stale identity posture data has no operational value and unbounded downside.
- Encrypt at rest and in transit when sharing with a client. Do not email the raw CSV.
- Redact or aggregate before putting findings in a slide deck, ticket, or chat message.

The repository `.gitignore` blocks the default output filename pattern, `*.tenant.csv`, and `/reports/`. **This is a safety net, not a control.** An export written to a path outside those patterns will not be caught.

## Controls built into the code

These are implemented, not aspirational. Verify them by reading the script. **Proven by** names the test that fails if the control breaks; **Not tested** means the claim rests on reading the code alone, and is a gap to close.

| Control | Where | Why | Proven by |
|---|---|---|---|
| Every Graph call is a read, except in the campaign script | `Invoke-GraphGet`, plus `Invoke-GraphBatch` for the legacy per-user MFA read | No create, update, or delete path exists outside `Set-EntraPasskeyCampaign.ps1`, whose `Invoke-GraphPost` and `Invoke-GraphPatch` are the only other non-GET calls and are allowed in that file alone. The one non-GET verb is the `POST /$batch` envelope JSON batching requires, and every request inside it is a GET. No Graph SDK write cmdlet (`New-Mg`, `Update-Mg`, `Remove-Mg`, ...) is called, and every request's method is a literal, never a variable. | `tests/ReadOnlyGraph.Tests.ps1` |
| Campaign writes only on `-Apply`, each confirmed | `Set-EntraPasskeyCampaign.ps1` | A preview signs in without write scopes and sends only GET. Every call to a write function sits inside a `$PSCmdlet.ShouldProcess` guard after the `-Apply` check, with `ConfirmImpact = 'High'`. The tenant must be a GUID matching the session. Members are only added, never removed, and the campaign is read back after the change and reported as verified only if it shows the group and every break-glass exclusion. | `tests/PasskeyCampaign.Tests.ps1`, `tests/ReadOnlyGraph.Tests.ps1` |
| Break-glass accounts kept out of the campaign | `Get-EntraPasskeyCampaignAudience.ps1`, `Set-EntraPasskeyCampaign.ps1` | Named break-glass UPNs are resolved to object IDs, and one that does not resolve stops the run rather than leaving the real account in. They are excluded from the audience, refused as group members, and added to the campaign's exclude targets. The campaign script will not run without them unless `-NoBreakGlassAccount` states there are none. | `tests/CampaignAudience.Tests.ps1`, `tests/PasskeyCampaign.Tests.ps1` |
| The AI narrative sends counts, never names | `New-EntraSmsVoiceAiNarrative.ps1`: `New-NarrativePayload`, `Invoke-ClaudeMessage` | The one outbound request that is not Graph, made only when an operator runs this script. The payload is built by copying a fixed allowlist of counts, booleans, one-word policy states and day-precision dates, so a field added to the summary later is excluded by default; a value that does not fit its field's kind is sent as null. The endpoint is a constant with no override. The key comes from `-ApiKeyName` (SecretManagement), `EP_ANTHROPIC_API_KEY`, or a default-vault secret of that name, never a parameter value, and a failed request is reported by status code only so the key cannot surface in an error. The model's reply is schema-checked and HTML-encoded, and a refusal or truncated reply writes nothing. The consistency checks it runs before sending (`Get-NarrativeDataCheck`) read only the allowlisted figures, so their text carries numbers and field names. | `tests/AiNarrative.Tests.ps1`, `tests/ReadOnlyGraph.Tests.ps1` |
| CSV formula injection guard | `Protect-CsvInjection`, applied at `Export-AssessmentCsv`; identical copies in the sweep summary and the comparison script | A display name of `=cmd\|'/c calc'!A1` or `=HYPERLINK(...)` executes when the report is opened in Excel and can exfiltrate adjacent rows. Display names are attacker-influenceable in tenants permitting self-service profile edits or B2B invites, and this report is specifically a file a manager opens in Excel. A value is prefixed with `'` when it starts with `=`, `+`, `-`, `@`, tab, CR or LF, or when such a trigger, or its full-width form (`＝ ＋ － ＠`), follows leading whitespace or control characters. Confirmed against LibreOffice 24.2, which evaluates an unpadded `=`. The padded and full-width cases are precautionary: LibreOffice left them as text and Excel was not tested. Export-Csv quotes every field, so embedded commas, quotes and line breaks stay inside one cell. The GUI applies the same rule to the tenant list by refusing such names. | `tests/Sanitization.Tests.ps1` |
| HTML output encoding | `ConvertTo-SafeHtml`, applied to every interpolated value | Same untrusted-input problem, different sink. An unencoded display name containing markup is stored XSS in the browser of whoever you emailed the report to. | `tests/Sanitization.Tests.ps1`, `tests/HtmlReport.Tests.ps1` |
| Content Security Policy on the report | `<meta http-equiv="Content-Security-Policy">` | Defense in depth. Even with an encoding bug, nothing can execute or make an outbound request. `referrer` is also suppressed. | `tests/HtmlReport.Tests.ps1` |
| Output permission restriction | `Protect-OutputFile`, on by default on every platform | A new file otherwise takes its permissions from where it lands. On Windows that means inheriting the parent directory ACL, which on a shared reports folder can mean everyone reads your list of weak privileged accounts; on Linux and macOS it means whatever the umask allows, which on most distributions leaves it world-readable. Windows files are restricted to the owner and local Administrators; Linux and macOS files are set to `0600`. Folders the run creates for its output (each missing level of `-OutputPath`, the ticket history and fix-script folders) are created owner-only through `New-ProtectedDirectory` — `0700` on Linux and macOS from the moment they exist; a folder that already exists is the operator's and is left unchanged, unless it is a symbolic link or owned by another account, which is refused. Each temporary file is re-checked as a plain, private file owned by the operator immediately before it is renamed into place, so one swapped for a link is refused with nothing written. If a report file cannot be restricted (for example, a filesystem that ignores permissions), the run stops before writing that file; `-SkipAclHardening` is the explicit opt-out and leaves permissions as the location gives them. CI runs the suite on both Linux and Windows. | `tests/OutputHardening.Tests.ps1` |
| Parallel handoff isolation | `Invoke-EntraSmsVoiceSweep.ps1`, `New-PrivateHandoffDirectory` | A concurrent sweep hands each child process its parameters through a folder in the temp location. It holds no user rows, but it names every customer being assessed, where their evidence is being written, and which app registration and certificate thumbprint read their tenant. The folder has a random name and is always created new: an earlier build named it from the start time and reused an existing folder of that name, so a local user who pre-created it received every child's parameters and could repoint the operator's certificate at another tenant. Anything already at the path, a planted symlink included, is refused. On Linux and macOS it is created owner-only (`0700`) in the same call, whatever `-SkipAclHardening` says; on Windows it is restricted to the owner and Administrators. Unless `-SkipAclHardening` is given, the restriction is verified before any parameter is written, or the sweep stops. It is removed when the sweep ends. | `tests/HandoffDirectory.Tests.ps1`, `tests/OutputHardening.Tests.ps1` |
| Console output neutralization | `ConvertTo-ConsoleSafeText`, identical in the assessment and the sweep | Tenant Profile names, customer labels and display names are typed by somebody else. Control characters, line and paragraph separators and bidirectional overrides are replaced with U+FFFD before reaching the console, so a name cannot forge a summary line or reverse the text around it. | `tests/Sanitization.Tests.ps1` |
| Path traversal guard | `Invoke-EntraSmsVoiceSweep.ps1` label sanitization | Tenant list CSVs are often generated from a PSA export, so labels are untrusted. Path characters are replaced, leading and trailing dots stripped, and only the leaf retained, so a label cannot write outside `-ReportRoot`. | `tests/OutputNaming.Tests.ps1`, `tests/SweepGui.Tests.ps1` |
| URI escaping on identifiers | `Get-GroupDisplayName` | Values come from Graph, but a URI is never built from an unescaped identifier regardless of how trustworthy the source looks today. | `tests/UriEscaping.Tests.ps1` |
| Certificate-only app auth | `AppOnly` parameter set | Client secrets are unsupported. A secret that reads identity posture across an entire customer estate should not exist as a script parameter. | `tests/CertificateOnlyAuth.Tests.ps1` |
| Tenant mismatch abort | `Connect-AssessmentGraph` | If `-TenantId` is a GUID and the established context does not match, the run stops rather than writing one customer's data into another customer's file. | `tests/TenantMismatch.Tests.ps1` |
| Single export choke point | `Export-AssessmentCsv` | Injection guard and ACL hardening cannot be forgotten on a future export because there is only one place a CSV is written. | `tests/OutputHardening.Tests.ps1`, `tests/CampaignCandidates.Tests.ps1` |
| Private, all-or-nothing writes | `Write-ProtectedFile` | Every CSV, the HTML report, the ticket history and the remediation script are written in this order: create an empty temporary file beside the target (`0600` at creation on Linux and macOS); restrict it and **verify** the restriction (owner and Administrators only on Windows, `0600` elsewhere), stopping with nothing written if it does not hold; write and close; then rename over the target, which keeps the temporary file's permissions. No report byte is written before the file is private, and a run stopped mid-write leaves no truncated file under the real name. The sweep summary, the comparison CSV and the estate HTML go through identical copies, and the sweep creates `-ReportRoot` through `New-ProtectedDirectory`. A test fails the build if any report write in those four scripts bypasses it, or if a copy drifts. Owner-only holds per platform as described, and not under `-SkipAclHardening`. | `tests/OutputHardening.Tests.ps1`, `tests/EndToEnd.Tests.ps1` |
| Inert text in the remediation script | `ConvertTo-InertScriptText` inside `New-RemediationScript` | The generated script is the one output you are told to edit and run, with write permissions, and it carries display names, UPNs and ids from the tenant plus the customer label from a PSA export. Every such value has control characters and Unicode line separators flattened and `#>` broken up, so it cannot end the comment it sits in. User ids are also escaped with PowerShell's own single-quote escaper, which covers curly quotes, so uncommenting a Graph line runs only that Graph call. | `tests/RemediationScript.Tests.ps1` |

## Least privilege

The script requests six delegated, read-only Graph scopes:

`Policy.Read.All`, `AuditLog.Read.All`, `User.Read.All`, `GroupMember.Read.All`, `RoleManagement.Read.Directory`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`

Recommended Entra role for the operator: **Global Reader**. Security Reader works for every read except one: when a group holds a directory role, Microsoft requires Global Reader (or Privileged Role Administrator) to read that group's PIM for Groups eligibility, and without it the no-passkey exports are withheld. Do not run this as Global Administrator. There is no capability in the script that requires it, and doing so needlessly places a privileged session on the workstation performing the assessment.

Legacy per-user MFA state is read on every run. It is the one value that comes from a beta Graph endpoint, and it needs no permission beyond the `Policy.Read.All` already listed above. `-SkipLegacyPerUserMfa` opts out of the beta surface entirely, at the cost of leaving that exposure unmeasured.

## Credentials

The scripts never handle, store, or log secrets. Authentication is delegated entirely to `Connect-MgGraph` and the Microsoft identity platform. No client secret, token, password or private key is read from or written to disk by any script; app-only runs use a certificate from the operator's certificate store, referenced by thumbprint.

Two identifiers do touch disk. Tenant Profiles (`profiles/*.profile.psd1`) may hold a tenant ID, application (client) ID and certificate thumbprint; `.gitignore` keeps them out of the repository, and only the fictional `examples/Example.profile.psd1` is tracked. A concurrent sweep also writes those identifiers into each child's parameters in its private handoff folder, removed when the sweep ends (see the handoff row above). Treat both as configuration, not secrets, and do not commit them.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |

## Reporting a vulnerability

If you find a security issue in this script, particularly anything that could cause an unintended write to a tenant, an unintended broadening of requested scopes, or leakage of tenant data:

Open a **private security advisory** through the repository's Security tab rather than a public issue. Include the script version, PowerShell version, `Microsoft.Graph.Authentication` module version, and reproduction steps.

Please do not include real tenant data, UPNs, tenant IDs, or tokens in a report. Redact or synthesise.

Expect an initial response within seven days.

## Third-party dependencies

One: `Microsoft.Graph.Authentication`, published by Microsoft. Keep it current. Verify the publisher when installing from a machine that has non-default PSRepository entries registered.

Optional, for `New-EntraSmsVoiceAiNarrative.ps1` only: the Claude API (`api.anthropic.com`), which receives the aggregate counts described above under your own API key and account, and `Microsoft.PowerShell.SecretManagement` if you keep that key in a vault.
