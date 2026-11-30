# Threat model
Assets: audit ledger, activity data, credentials in transit, tenant isolation.
Actors: app service accounts, human users (SSO), platform operators, DB superuser.
Controls: SSO JWT (fail-closed), scope enforcement, RLS + trigger, redaction,
scoped exports, legal holds, hash-chain checkpoints, tenant header injection.
Explicit NON-goals: DB-superuser tamper-proofing (documented; use signed
checkpoints + off-site archives for escalation), PII collection minimization is
policy + redaction backstop, alert payloads carry counts not contents.
Residual risks: JWKS cache window (10m) vs revocation; cursor paging info leak
none (scoped); CSV export macro injection (guarded by quoting+prefix).
