# Entra SMS/Voice Passkey Readiness

Read-only assessment of how Microsoft's SMS/voice MFA retirement affects the users in an MSP's client tenants.

## Language

**Customer**:
The client organization an assessment is delivered to. A Customer may own more than one tenant.
_Avoid_: Client account, company

**Tenant**:
One Microsoft Entra ID directory, identified by its tenant ID or a verified domain. It is the unit that gets assessed.
_Avoid_: Customer (when you mean the directory), org

**Tenant Profile**:
The saved, non-secret settings needed to assess one Tenant: which Tenant, which Customer it belongs to, how to sign in to it, and who to leave out. Each Tenant has exactly one Tenant Profile.
_Avoid_: Profile (on its own), config, customer profile, connection

**Sweep**:
One run that assesses several Tenants in turn and writes a single summary across them.
_Avoid_: Batch, bulk run

**Operator**:
A person who runs Assessments on a Customer's behalf: an MSP or NextLayerSec technician. An Operator can see every Customer they serve.
_Avoid_: Admin, technician (in writing), user

**Customer Viewer**:
A person on a Customer's own staff who can see the results for that Customer's Tenants and nothing else, and cannot start an Assessment.
_Avoid_: Client, client user, customer admin, user

**Assessment**:
One read-only run against one **Tenant**, recorded as a per-user export and a summary at the time it ran. A **Sweep** produces one Assessment per Tenant.
_Avoid_: Scan, audit, report (when you mean the run)

**Baseline**:
The earlier of two **Assessments** of the same **Tenant**, against which a later Assessment is compared.
_Avoid_: Before, previous run, snapshot

**Movement**:
How one user's risk band changed between a **Baseline** and a later **Assessment**: regressed, new, improved, resolved, unchanged, or filtered out of the comparison.
_Avoid_: Diff, delta, change (on its own)

**Assessment Narrative**:
A client-facing summary of one **Assessment**, drafted from its summary counts and never from per-user rows.
_Avoid_: Narrative (on its own), AI summary, report

**Progress Narrative**:
A client-facing summary of the **Movement** between a **Baseline** and a later **Assessment**, drafted from counts only.
_Avoid_: Comparison narrative, change report, narrative (on its own)
