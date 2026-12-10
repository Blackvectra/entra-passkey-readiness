# One script may write: the passkey registration campaign

The assessment's promise is that it only reads, and that stays true for every script that existed before this one. Operators also need to act on what it finds: put the active users of a tenant into a group and point the Microsoft Entra registration campaign at that group, so they are nudged to register a passkey. Doing that by hand in the portal for each tenant is slow and easy to get wrong (a break-glass account left in scope, the campaign narrowed from All users by accident).

`Set-EntraPasskeyCampaign.ps1` is therefore the single, named exception. It writes exactly three things: a security group, that group's members (additions only), and the registration campaign settings in the authentication methods policy.

## Rules the exception keeps

- **Preview is the default.** Without `-Apply` it signs in with read scopes only, so a preview cannot write even if the code were wrong. It saves the plan as JSON for a change record.
- **Every write is behind `-Apply` and `ShouldProcess`**, with `ConfirmImpact = 'High'`, so each change is confirmed unless the operator passes `-Confirm:$false`.
- **The writes live in two functions** (`Invoke-GraphPost`, `Invoke-GraphPatch`) in that one file. `tests/ReadOnlyGraph.Tests.ps1` still fails on a non-GET verb anywhere else; `tests/PasskeyCampaign.Tests.ps1` fails on a call to either function outside a ShouldProcess guard.
- **It never removes anything**: no member removal, no method deletion, no change to the passkey (FIDO2) policy, Conditional Access, or the SMS and voice methods. Those are decisions about people and sign-in paths, and stay manual.
- **The tenant must be a GUID** and the signed-in session must match it.
- **Break-glass accounts must be named** (or their absence stated with `-NoBreakGlassAccount`), are excluded from the campaign by user target, and stop the run if they appear in the audience.

The audience itself comes from `Get-EntraPasskeyCampaignAudience.ps1`, which is read-only like everything else.

## Consequences

The README, CONTRIBUTING and SECURITY no longer say "every script only reads"; they say every script but this one does, and name it. A future write needs its own ADR rather than a line added to this script.
