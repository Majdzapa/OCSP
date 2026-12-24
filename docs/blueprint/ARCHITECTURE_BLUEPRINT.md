# Incert OCSP Responder — Architecture Blueprint

## 1. Business Context & Purpose
Incert OCSP Responder is an **RFC 6960 Validation Authority** that provides real-time, cryptographically signed X.509 certificate revocation status (`GOOD`, `REVOKED`, `UNKNOWN`) to relying parties without caching responses or exposing CA private keys.

```mermaid
flowchart LR
  KMS["Upstream KMS / CA"] -->|"AMQP 1.2 / mTLS (Status + Manifest)"| RMQ["RabbitMQ"]
  RMQ -->|"Transactional Inbox"| RESP["ocsp-responder (Spring Boot 4 / Java 25)"]
  RESP <-->|"JDBC (ddl-auto: validate)"| DB[("MariaDB 10.11 / PostgreSQL 16")]
  RESP <-->|"PKCS#11 (libsofthsm2.so)"| HSM1["HSM 1 (ocsp-hsm)"]
  RESP <-->|"PKCS#11 (p11-kit-client.so)"| HSM2["HSM 2 (ocsp-hsm-2)"]
  RP["Relying Parties (HTTP POST/GET)"] -->|"Port 8080 (/ocsp/**)"| RESP
  ADMIN["Admin Console (ocsp-console)"] -->|"Port 8089 (/api/v1/admin/**)"| RESP
  RESP -->|"OTLP HTTP :4318"| OTEL["OTel Collector -> Jaeger & Prometheus"]
```

---

## 2. Modular Domain Architecture (ArchUnit-Enforced)
All domain packages live under `lu.incert.ocsp.*` and are verified by `ArchitectureBoundaryTest`:

| Module | Responsibility | Key Components |
| :--- | :--- | :--- |
| **`responder`** | RFC 6960 DER parsing, critical-extension & nonce validation, response assembly, `/ocsp/health` readiness gate | `OcspResponderController`, `OcspResponderService` |
| **`status`** | Live DB lookups (`SHA-1` & `SHA-256` `CertID`s) and idempotent sequence-ordered status writes | `CertificateStatusService`, `RevocationStatusRepository`, `RevocationStatus` |
| **`signing`** | Multi-HSM PKCS#11 engine (`ipkcs11wrapper`), Pattern 2 runtime PIN activation, CA-scoped signer matching (`CaSignerMatcher`), CSR/cert lifecycle | `PkcsProviders`, `Pkcs11ModuleRegistry`, `MultiProviderOcspSigner`, `CryptoDeviceService`, `OcspSignerManagementService` |
| **`rabbitmq`** | Durable AMQP status ingestion, transactional `inbox_event`, DLQ, and cluster-shared `reconciliation_manifest_state` | `CertificateStatusConsumerService`, `OutboxReconciliationService`, `ReconciliationManifestState` |
| **`auth`** | Dual-mode authentication (`SELF_MANAGEMENT` JWT/mTLS vs `KEYCLOAK` OIDC + `409` local mutation guardrail), RBAC (`OcspPermissionEvaluator`) | `SecurityConfig`, `UserManagementController`, `ClientCertificateAuthFilter` |
| **`client`** | Embedded RFC 6960 OCSP tester supporting Single & Same-CA Multi-CertID batch requests (up to 10) | `OcspClientController`, `OcspClientService` |
| **`trust`** | Hot-reloadable Trusted CA store (`trusted_cas`) for TLS & mTLS | `TrustedCaService`, `HotReloadableTrustManager` |
| **`shared`** | Port isolation filter, correlation-ID MDC filter, serial canonicalization (`CanonicalizeSerialHexUseCase`) | `PortIsolationFilter`, `CorrelationIdFilter` |

---

## 3. Multi-HSM & Key Security Architecture
- **One or Many HSMs Simultaneously:** `PkcsProviders` + `DatabaseCryptoProviderLoader` register any number of `crypto_providers` and `crypto_devices`. `Pkcs11ModuleRegistry` reference-counts `C_Initialize(CKF_OS_LOCKING_OK)` / `C_Finalize` per shared library path.
- **Docker Dual-HSM Topology:**
  - **HSM 1 (`ocsp-hsm`):** Local SoftHSM2 tokens (`ocsp-signing`, `ocsp-signing-2`) via `/usr/lib/softhsm/libsofthsm2.so`.
  - **HSM 2 (`ocsp-hsm-2`):** Completely isolated token store (`ocsp-signing-hsm2`) exposed via `p11-kit server` (`/run/p11-kit/pkcs11`) and loaded in `ocsp-responder` via `/usr/lib/pkcs11/p11-kit-client.so` (allowlisted by `LibraryPathAllowlist`).
- **Pattern 2 Runtime Activation:** Zero HSM PINs are stored in DB, env vars, or logs. Operators unlock devices in memory via `POST /api/v1/admin/crypto-devices/{deviceId}/activate`; `char[]` PIN buffers are zeroed immediately after `C_Login`.
- **Multi-HSM Readiness Gate (`GET /ocsp/health`):** Reports `200 READY` whenever at least one registered HSM device is `ACTIVE` with a valid non-expired signing certificate, and `503 SERVICE_UNAVAILABLE` when all HSMs are `LOCKED`.

---

## 4. Dual-Database Architecture (MariaDB & PostgreSQL)
- **Single Artifact, Vendor Auto-Resolution:** `spring.flyway.locations: classpath:db/migration/{vendor}` resolves automatically to `mysql/` (MariaDB) or `postgresql/` (PostgreSQL) from `spring.datasource.url`, with Hibernate auto-detecting `MariaDBDialect` or `PostgreSQLDialect`.
- **Clean Baselines:** `V1__baseline_schema.sql` + `V2__seed_data.sql` (17 tables, zero `ALTER TABLE` statements) for fresh deployments on either engine (`docker-compose.yml` for MariaDB; `docker-compose.postgres.yml` + `postgres` profile for PostgreSQL 16).
- **Zero Response Caching:** Every OCSP request queries `revocation_status` directly (indexed on SHA-1 `uq_cert_id` and SHA-256 `idx_revocation_status_sha256_cert_id`).

---

## 5. Security & Agentless Observability
- **Hardened Production Defaults (`application-prod.yml`):** `spring.profiles.active` defaults to `prod` (`security.port-isolation.enabled=true`, `app.security.tls.enabled=true`, Swagger/OpenAPI disabled, `OTEL_TRACES_SAMPLER_PROBABILITY=0.1`).
- **Agentless OpenTelemetry:** Native `spring-boot-starter-opentelemetry` + `micrometer-tracing-bridge-otel` + `ObservationRegistry` (no `-javaagent` bytecode instrumentation on Java 25 / PKCS#11 JNI), propagating W3C `traceparent` + `X-Correlation-Id` across HTTP and RabbitMQ.

