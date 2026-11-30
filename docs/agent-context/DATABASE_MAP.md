# Database map
Schema `logging` only. Tables: applications, services, audit/activity/security/
business/log tables, delivery_jobs, dead_letters, idempotency_keys,
retention_policies, legal_holds, export_jobs, integrity_checkpoints,
archive_manifests. Indexes: (org,app,env,occurred_at) on every event table +
resource/correlation/trace helpers. Roles: logging_migrator (DDL),
logging_api/logging_worker (DML, no BYPASSRLS), logging_reader. RLS policies on
5 event tables; audit append-only trigger. Migrations: goose 0001..0005
(namespaces, events, delivery, rls, integrity). Remote Supabase: NOT touched
(no credentials); local disposable PG verified.
