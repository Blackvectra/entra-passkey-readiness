# Passkey registration campaign runbook

From "who is active in this tenant" to "they are being nudged to register a passkey", for one tenant at a time. Two scripts:

| Script | Writes to the tenant? | Does |
|---|---|---|
| `Get-EntraPasskeyCampaignAudience.ps1` | No | Lists active users, and everyone left out with the reason. |
| `Set-EntraPasskeyCampaign.ps1` | Only with `-Apply` | Puts the audience in a security group and targets the registration campaign at it. |

Both need only `Microsoft.Graph.Authentication`; every call goes through `Invoke-MgGraphRequest`, so a broken `Microsoft.Graph.Reports` or a missing Beta module does not matter. Neither touches a tenant until you run it.

## Before you start: decisions that are yours

1. **Synced or device-bound passkeys.** The nudge asks users to register whatever their passkey profile allows. A synced passkey (iCloud Keychain, Google Password Manager) is easiest to adopt and survives a lost phone; a device-bound one (Microsoft Authenticator, a security key, Windows) stays on one device and can be attested. Set the profile in **Entra ID > Authentication methods > Passkey (FIDO2)** before applying. The campaign script reports every profile and which one applies to the campaign group, but never changes them.
2. **Self-service setup must be on.** Microsoft lists "Passkey (FIDO2) enabled" and "Allow self-service setup" as prerequisites, and the users must be in scope for the method ([Run a registration campaign](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign#prerequisites)). The script checks both and skips the campaign step if either is missing.
3. **Which accounts are break-glass.** They are excluded from the audience and from the campaign. Have their UPNs ready.

## 1. Find the active users (read-only)

```powershell
./Get-EntraPasskeyCampaignAudience.ps1 -TenantId contoso-example.com `
    -BreakGlassUpn bg01@contoso-example.com, bg02@contoso-example.com `
    -ExcludeUpnPattern '^svc-', '^scan' `
    -ExcludeUpn frontdesk@contoso-example.com
```

Active means: member (not guest), not external, enabled, licensed, a **successful** sign-in in the last 30 days (`-ActiveWithinDays`), and not excluded by name, pattern or break-glass. Scopes: `User.Read.All`, `AuditLog.Read.All`. Sign-in activity needs Entra ID P1 or P2; without it the run stops, because it cannot tell active from idle.

It writes, under `reports\<label>\`:

- `<label>_<date>_CampaignAudience.csv`: the audience, with `PasskeyMethods` and `PhoneMethods` from the registration report so you can see who already has a passkey and who still holds a phone.
- `<label>_<date>_CampaignAudience_Excluded.csv`: everyone else, with every reason that applied.

Audience plus excluded equals every account read. Review before moving on:

- **Shared mailboxes** are normally disabled and unlicensed, so they drop out. One that is enabled, licensed and signing in looks like a person to Graph; add it to `-ExcludeUpn`.
- **Service accounts** have no Graph marker. `InteractiveSignInInWindow = No` flags audience accounts with no interactive sign-in attempt in the window. The nudge only appears during an interactive MFA sign-in, so those are either service accounts to exclude or people who will not see the nudge.
- **External users are left out**, B2B members as well as guests, with the reason `External (cannot register a passkey in this tenant)`: passkey registration [isn't supported for external users in the resource tenant](https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkeys-fido2#known-issues). External is decided as the assessment decides it, from a `federated` sign-in identity or any `externalUserState`, read in the same users request. A user whose identities do not come back stays in: a nudge an external user cannot complete costs nothing, an internal user dropped from the campaign misses it. Give external users Microsoft Authenticator or another surviving method instead.
- **Admins stay in.** A passkey is what you want an admin to register, so `IsAdmin` is shown, not used to exclude.

## 2. Preview the change (read-only)

```powershell
./Set-EntraPasskeyCampaign.ps1 -TenantId <tenant GUID> `
    -AudiencePath .\reports\contoso-example.com\contoso-example.com_2026-12-10_CampaignAudience.csv `
    -BreakGlassUpn bg01@contoso-example.com, bg02@contoso-example.com
```

The preview signs in with `Policy.Read.All`, `User.Read.All` and `GroupMember.Read.All` only. It prints and saves `<label>_<time>_CampaignPlan.json` beside the audience:

- the group to create (default name `Passkey Registration Campaign`) or reuse, and how many members to add;
- the campaign before and after: state `enabled`, method passkey (`fido2`), snooze, include and exclude targets;
- the passkey (FIDO2) policy: whether it covers the group, the passkey profiles, and any blocker.

Read the notes. The campaign is **one tenant-wide setting that targets one method**. If it already includes All users for Microsoft Authenticator (a Microsoft managed campaign often does), keeping that target moves it to passkeys for everyone. Pass `-ReplaceIncludeTargets` to make the campaign group the only target instead; that narrows a campaign that was tenant-wide, and the preview says so.

## 3. Apply

Same command plus `-Apply`. It signs in again with `Group.ReadWrite.All` and `Policy.ReadWrite.AuthenticationMethod` added, and asks you to confirm each change. Roles: Groups Administrator (or User Administrator) and Authentication Policy Administrator.

1. Creates the group (cloud security group, assigned membership), or reuses it. An existing group that is dynamic, synced from AD, role-assignable or mail-enabled is refused.
2. Adds the missing members in batches of 20. It never removes anyone; members not in the audience are listed in the plan. When an add fails, the group is read again before anyone is recorded as failed, because a timed-out add may have been applied and Graph refuses to add an existing member a second time.
3. Patches the registration campaign, then reads it back and reports `CampaignVerified`.

If the passkey policy blocks the nudge (for example it targets a specific group, not All users, so a brand-new group is not yet in scope), steps 1 and 2 run and step 3 is skipped with the reason. Add the group to the passkey policy with the profile you chose and rerun; every step is idempotent. The same skip applies when the campaign's own exclude targets already hold the campaign group: exclusions override inclusions, so the nudge would reach nobody. The script keeps existing exclusions rather than removing one somebody added, so remove it in the portal and rerun.

`<label>_<time>_CampaignChange.json` records what was done, including `CampaignBefore`: the previous campaign settings, which is what to restore in the portal (or PATCH back) to roll back.

## 4. Watch it work

- Users are nudged after their next **interactive** sign-in that completes MFA. Silent token refreshes do not show it, nor does a sign-in where a Conditional Access policy blocks security-info registration from that location ([FAQ](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign#frequently-asked-questions)).
- A user who already has a passkey can still be nudged on a platform where it does not count (an unrestricted, synced-only or device-bound-only profile is evaluated per OS and browser).
- Rerun step 1 weekly and compare `AudienceWithPasskey`, or run the assessment and `Compare-EntraSmsVoiceAssessment.ps1`.

## What the campaign does not do

Registering a passkey does not stop anyone signing in with SMS. Two separate changes, both deliberately outside these scripts, do that:

1. **Conditional Access requiring a phishing-resistant authentication strength** for the campaign group, piloted first. Until then the phone is still a working second factor, and so is still the thing a SIM swap or a fatigue attack goes after.
2. **Turning off SMS and voice** in the authentication methods policy for users who have registered, once the assessment shows `BlockedAtRetirement` at zero for them.

Microsoft retires Microsoft-provided SMS and voice on 2027-02-01 regardless; see [Microsoft Migration Background](Microsoft-Migration-Background.md).
