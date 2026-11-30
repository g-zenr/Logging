# ADR 0001 — Modular monolith with separate API/worker entry points
Date: 2026-12-01. Status: accepted.
Context: single ecosystem service, small team, Postgres-centric durability.
Decision: one Go module, chi gateway + background worker sharing domain packages.
No NATS/Kafka/Redis/K8s as mandatory deps; PG transactional outbox instead.
Consequences: simpler ops; horizontal scale via more worker/API replicas later
(documented extension point); fair per-app scheduling prevents starvation.
