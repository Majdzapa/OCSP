# Incert OCSP Responder — Operations & Deployment Runbook

**Version:** 1.0  
**Date:** 2026-12-28  
**Audience:** DevOps Engineers, SREs, PKI Operators

---

## 1. Starting with MariaDB 10.11 vs PostgreSQL 16

### MariaDB 10.11 (Default)
```bash
docker compose up --build -d
```
Flyway resolves `classpath:db/migration/{vendor}` -> `db/migration/mariadb/` (`V1__baseline_schema.sql`, `V2__seed_data.sql`).

### PostgreSQL 16
```bash
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up --build -d
```
Flyway resolves `classpath:db/migration/{vendor}` -> `db/migration/postgresql/`.

> **Fresh Schema Reset:** If switching from an older pre-consolidation volume, wipe the DB volume cleanly: `docker compose down -v`.

---

## 2. Utimaco CryptoServer R3 Setup (Docker & Native Windows)

### Option A — Docker (Linux `.so`)
1. Place `libcs_pkcs11_R3.so`, `cs_pkcs11_R3.cfg`, and (optionally) `libpkcs11wrapper.so` in `ocsp-responder/src/main/resources/utimaco/`.
2. Configure `cs_pkcs11_R3.cfg`:
   - Local Docker Desktop reaching Windows/Mac host port `3001`: `Device = 3001@host.docker.internal`
   - Kubernetes / remote HSM appliance: `Device = 3001@hsm2` (or `3001@<hsm-ip>`)
3. Start:
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.postgres.yml -f docker-compose.utimaco.yml up --build -d
   ```
   *(If not using a custom `libpkcs11wrapper.so`, set `HSM_DEFAULT_WRAPPER_PATH=` blank to use built-in `ipkcs11wrapper`.)*
4. In **OCSP Console → HSM Devices & Slots**, register provider `libraryPath = /opt/utimaco/libcs_pkcs11_R3.so`, discover slots, add device, and **Activate** with the token PIN.

### Option B — Native Windows (`local` profile, `.dll`)
1. Set `Device = 3001@127.0.0.1` in `ocsp-responder\src\main\resources\utimaco\cs_pkcs11_R3.cfg`.
2. Start PostgreSQL & RabbitMQ in Docker:
   ```powershell
   docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d postgres rabbitmq
   ```
3. Launch `ocsp-responder`:
   ```powershell
   $env:CS_PKCS11_R3_CFG = "$PWD\ocsp-responder\src\main\resources\utimaco\cs_pkcs11_R3.cfg"
   mvn -f ocsp-responder\pom.xml spring-boot:run -Dspring-boot.run.profiles=local
   ```
   *(Or run `.\scripts\start-postgres-utimaco.ps1 -Local`.)*

---

## 3. Pattern 2 HSM Activation After Node Restart
All HSM devices start `LOCKED` (`GET /ocsp/health` returns `503 SERVICE_UNAVAILABLE`).
1. Sign into **OCSP Console** as `ROLE_ADMIN`.
2. Navigate to **HSM & Signing → HSM Devices & Slots**.
3. Click **Activate** on each required HSM device and enter its User PIN.
4. Verify `GET /ocsp/health` returns `200 READY` (`X-OCSP-Ready: true`).

---

## 4. Responder Inbox, DLQ & Automatic Reconciliation Troubleshooting
- **Auto-Replay:** `OutboxReconciliationService` automatically publishes `REPLAY_EVENTS` over RabbitMQ (15s cooldown) when an `OutboxManifestEvent` shows missing/failed events or status mismatches (`ocsp.rabbitmq.auto-replay-enabled=true`).
- **Manual Audit & Replay:** Open **Monitoring → Responder Inbox** (`InboxAuditPage`) or call:
  - `GET /api/v1/admin/reconciliation/verify`
  - `POST /api/v1/admin/reconciliation/replay`
- **Dead-Letter Queue:** Inspect `ocsp.certificate.status.dlq` in RabbitMQ Management UI (`http://localhost:15672`) for poison-pill payloads.

---

## 5. Production Hardening Checklist (`SPRING_PROFILES_ACTIVE=prod`)
- `security.port-isolation.enabled=true` (`:8080` `/ocsp/**` only; `:9090`/`:8089` admin/console).
- `springdoc.api-docs.enabled=false` & `springdoc.swagger-ui.enabled=false`.
- Replace all default secrets (enforced at boot by `ProductionSecretsValidator`).
- Configure canonical HTTPS `KC_HOSTNAME` + Split-Horizon DNS for Keycloak OIDC (`KEYCLOAK` mode).

