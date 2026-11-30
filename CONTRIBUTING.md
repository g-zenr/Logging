# Contributing
- Read AGENTS.md first; follow the task loop (discover → test → implement → verify → document).
- Never commit secrets; run gitleaks config before push.
- Migrations: add new `migrations/NNNN_*.sql` (up+down); test on disposable PG.
- Every behavior change ships with tests + docs + CHANGELOG entry.
- Do not touch `../SSO`; treat it as read-only.
- Compose project name is `logging`; never stop/remove SSO containers or volumes.
