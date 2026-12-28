# Incert OCSP Responder — Commercial & Technical Architecture Reference and Audit Report

**Version:** 3.0 (Detailed Commercial, Technical & Compliance Edition)  
**Date:** 2026-12-28  
**Branch / Baseline:** `ocsp-responder` (`2.0.0-SNAPSHOT`, Java 25 / Spring Boot 4.0.0), `ocsp-console` (`1.0.0`, React 18 / Mantine 7), MariaDB 10.11 & PostgreSQL 16, Multi-HSM (SoftHSM2, `p11-kit`, Utimaco R3)

---

## PART I — COMMERCIAL SOLUTION BRIEF & BUSINESS VALUE

### 1. Executive Summary
**Incert OCSP Responder** is an enterprise **RFC 6960 Validation Authority (VA)** designed for Public Key Infrastructure (PKI) operators, Trust Service Providers (TSPs), financial institutions, and government agencies that require **instantaneous, cryptographically signed X.509 certificate revocation status** (`GOOD`, `REVOKED`, `UNKNOWN`) without exposing their Issuing Certificate Authorities (CAs) or Key Management Systems (KMS) to public traffic.

### 2. Business Problems Solved & Key Differentiators
| Business Challenge | Incert OCSP Responder Solution | Commercial & Operational Value |
| :--- | :--- | :--- |
| **Stale CRL / Cached OCSP Windows** | **Zero-Cache Live Lookup** against indexed `revocation_status` (SHA-1 & SHA-256 `CertID`s) | Revocations and unrevocations (`CERTIFICATE_HOLD` release) take effect immediately on the next query. |
| **CA / KMS Exposure Risk** | **Event-Driven Isolation** via RabbitMQ AMQPS (`:5671` strict mTLS) + Transactional Inbox | Public OCSP traffic never reaches the KMS/CA; zero synchronous runtime dependency on KMS availability. |
| **HSM Key & PIN Custody** | **Multi-HSM PKCS#11 (`CKA_EXTRACTABLE=false`) + Pattern 2 Runtime PIN** | Private keys never leave the HSM; zero PINs stored in DB, env vars, or disk; `char[]` PIN wiped immediately after `C_Login`. |
| **Vendor Lock-In (DB & HSM)** | **Dual-Database (MariaDB 10.11 & PostgreSQL 16)** + **Vendor-Neutral PKCS#11** (SoftHSM2, `p11-kit`, Utimaco R3) | Deploy one artifact on client-preferred RDBMS and HSM hardware with zero code changes. |
| **Silent Sync Drift** | **Cluster-Shared Manifest + Automatic RabbitMQ `REPLAY_EVENTS`** (15s cooldown) | Self-healing synchronization between KMS Outbox and Responder Inbox without manual intervention or REST polling. |
| **Operational Visibility** | **Modern React 18 / Mantine 7 Console (Light/Dark)** + **Agentless OpenTelemetry** | Real-time KPIs, signer lifecycle, batch OCSP tester, Jaeger traces, and Prometheus metrics with zero `-javaagent` overhead. |

---

## PART II — DETAILED SYSTEM, LOGICAL & DEPLOYMENT ARCHITECTURE

### 3. Architectural Style & Module Boundaries (`ArchitectureBoundaryTest`)
Incert OCSP Responder is an **ArchUnit-enforced Modular Monolith** (`lu.incert.ocsp.*`) combining **Hexagonal Architecture (Ports & Adapters)** inside the cryptographic `signing` module with clean domain slices.

**Enforced ArchUnit Rules (`ArchitectureBoundaryTest.java`):**
1. `coreDomainsMustNotDependOnAuth`: `status`, `responder`, `signing`, `rabbitmq`, `client` cannot depend on `auth`.
2. `coreDomainsMustNotDependOnRabbitMq`: `status`, `responder`, `signing`, `auth`, `client` cannot depend on `rabbitmq`.
3. `sharedMustNotDependOnFeatureDomains`: `shared` cannot depend on any feature domain.
4. `domainSlicesMustBeFreeOfCycles`: All domain slices are strictly acyclic.

| Module | Layer / Role | Primary Classes & Interfaces |
| :--- | :--- | :--- |
| **`responder`** | RFC 6960 Protocol Engine | `OcspResponderController`, `OcspResponderService`, `OcspResponderProperties` |
| **`status`** | Live Revocation Persistence | `CertificateStatusService`, `RevocationStatusRepository`, `RevocationStatus`, `CertCheckController`, `RevocationFeedController` |
| **`signing`** | Hexagonal PKCS#11 & Signer Lifecycle | Ports: `CryptoProviderPort`, `ActivatableCryptoProvider`, `Pkcs11LibraryPort`; Adapters: `Pkcs11jCryptoProviderAdapter`, `XiPkiPkcs11Library`; Engine: `Pkcs11ModuleRegistry`, `Pkcs11Engine`, `Pkcs11Provider`, `KeyPairStrategies`, `SignatureStrategies`; Routing: `MultiProviderOcspSigner`, `CaSignerMatcher`; Services: `CryptoDeviceService`, `OcspSignerManagementService`, `SigningCertificateService`, `SigningCertificateValidityService` |
| **`rabbitmq`** | Transactional Inbox & Auto-Replay | `RabbitMqConfig`, `CertificateStatusListener`, `CertificateStatusConsumerService`, `InboxFailureRecorder`, `OutboxReconciliationService`, `ClusterControlBroadcaster`, `InboxAdminController` |
| **`auth`** | Dual-Mode Identity & RBAC | `SecurityConfig`, `AuthenticationMode`, `KeycloakJwtAuthenticationConverter`, `LocalJwtTokenService`, `ClientCertificateAuthFilter`, `OcspPermissionEvaluator`, `AuthController`, `UserManagementController` |
| **`trust`** | Hot-Reload mTLS Truststore | `TrustedCaService`, `HotReloadableTrustManager`, `TomcatNativeMtlsConfig`, `TrustedCaController` |
| **`client`** | Embedded RFC 6960 Tester | `OcspClientController` (SSRF-guarded), `OcspClientService`, `HttpClientConfig` |
| **`dashboard` / `schedule`** | Telemetry & Validity Cron | `AdminDashboardController`, `ScheduledJobsConfig` |
| **`shared`** | Cross-Cutting Kernel | `PortIsolationFilter`, `CorrelationIdFilter`, `EndpointObservationInterceptor`, `GlobalExceptionHandler`, `ManagementPortConnectorConfig`, `ProductionSecretsValidator`, `SpaWebMvcConfig` |

### 4. Deployment, Dual-Database & CI/CD Architecture
- **Network & Port Isolation:**
  - **Public Data Plane (`:8080`):** Serves `/ocsp/**` and `/ocsp/health` only (`PortIsolationFilter` blocks `/console/**`, `/api/v1/admin/**`, and `/swagger-ui/**` when `security.port-isolation.enabled=true` in `prod`).
  - **Private Admin Control Plane (`:8089` / `:9090` / mTLS `:8443`):** Serves `/console/**`, `/api/v1/admin/**`, `/api/v1/auth/**`, `/api/v1/client/**`, and `/actuator/**`.
- **Container Hardening:** `ocsp-responder/Dockerfile` uses `eclipse-temurin:25-jre-jammy` running as non-root `ocsp` (`uid=10001`, `gid=10001`); `hsm/Dockerfile` runs SoftHSM2 / `p11-kit` as the matching `10001:10001` user with `chmod 750` (zero `chmod 777`).
- **Dual-Database Flyway (`{vendor}`):** `spring.flyway.locations: classpath:db/migration/{vendor}` auto-resolves to `db/migration/mariadb/` (MariaDB 10.11) or `db/migration/postgresql/` (PostgreSQL 16 via `docker-compose.postgres.yml` + `postgres` profile) across **17 clean baseline tables** (`V1__baseline_schema.sql`, `V2__seed_data.sql`).
- **Multi-HSM Topology:** Supports simultaneous SoftHSM2 (`ocsp-hsm`), socket-isolated `p11-kit` (`ocsp-hsm-2` via `/run/p11-kit/pkcs11`), and **Utimaco CryptoServer R3** (`docker-compose.utimaco.yml` mounting `resources/utimaco` to `/opt/utimaco`, or native Windows `local` profile loading `cs_pkcs11_R3.dll`).
- **Agentless OpenTelemetry:** `spring-boot-starter-opentelemetry` + `micrometer-tracing-bridge-otel` exports OTLP HTTP `:4318` to `otel-collector` -> Jaeger (`:16686`) + `spanmetrics` -> Prometheus (`:9091`), plus `/actuator/prometheus`.
- **GitLab CI/CD (`.gitlab-ci.yml`):** Automated `build` (`ocsp-console` + `ocsp-responder` + `docker-build`), `sbom` (CycloneDX + container SBOM), `test` (unit/ArchUnit + OWASP Dependency-Check + SonarQube + container scanning), and `deploy` (Kubernetes).

---

## PART III — DETAILED END-TO-END WORKFLOWS

### 5.1 Workflow 1 — Authentication, OIDC PKCE, Local JWT & mTLS
1. **Mode Discovery:** `ocsp-console` calls `GET /api/v1/auth/config` to determine `authMode` (`KEYCLOAK` or `SELF_MANAGEMENT`), `tlsEnabled`, and `clientCertAuthEnabled`.
2. **`KEYCLOAK` Mode (OAuth 2.0 Authorization Code + PKCE `S256`):**
   - `LoginPage.js` generates random `code_verifier` (32B) and `state` (16B) via WebCrypto, stores them in `sessionStorage`, computes `S256` `code_challenge`, and redirects to Keycloak `/protocol/openid-connect/auth?response_type=code&code_challenge=...&code_challenge_method=S256&state=...`.
   - On callback (`?code=...&state=...`), verifies `state`, exchanges `code` + `code_verifier` at `/token`, strips the query string, and authenticates with `POST /api/v1/auth/login`.
   - Backend `SecurityConfig.jwtDecoder()` verifies JWKS signature, `exp`, `nbf`, canonical `iss`, and `aud = ocsp-responder`. `KeycloakJwtAuthenticationConverter` scopes `resource_access` to `keycloak.client-id` and maps exact groups (`/ocsp-administrators`, `/ocsp-agents`, `/ocsp-operators`, `/ocsp-auditors`). Local user CRUD mutations return `409 Conflict`.
3. **`SELF_MANAGEMENT` Mode:** `POST /api/v1/auth/login` verifies BCrypt password against `users` and issues an HS256 JWT (`LocalJwtTokenService` verifies signature, `exp`, `nbf`, `iss`).
4. **Client X.509 mTLS (Orthogonal):** When `security.tls.client-cert-auth-enabled=true`, `TomcatNativeMtlsConfig` validates client certificates against `HotReloadableTrustManager` (`trusted_cas`, zero-restart reload); `ClientCertificateAuthFilter` authenticates the certificate fingerprint against `user_certificates`.

### 5.2 Workflow 2 — HSM Provider, Crypto Device & Pattern 2 Runtime Activation
1. **Register Provider (`POST /api/v1/admin/crypto-providers`):** Validates `libraryPath` and optional `libraryWrapperPath` against `LibraryPathAllowlist` (`hsm.allowed-library-dirs`), preventing arbitrary `dlopen` RCE and path traversal.
2. **Discover Slots (`GET /api/v1/admin/crypto-providers/{id}/slots`):** `Pkcs11Engine.discoverSlots()` enumerates slots via `C_GetSlotList(true)` and `C_GetTokenInfo` without requiring a PIN.
3. **Register Device (`POST /api/v1/admin/crypto-devices`):** Persists `crypto_devices` (`device_id`, `token_label`, `slot_list_index`, `pool_size`, `prehash_in_jvm`) in `LOCKED` state.
4. **Pattern 2 Runtime Activation (`POST /api/v1/admin/crypto-devices/{deviceId}/activate`):** Admin submits `char[]` PIN -> `Pkcs11jCryptoProviderAdapter.activate(pin)` acquires ref-counted module via `Pkcs11ModuleRegistry`, performs `C_Login`, and wipes `char[]` PIN in `finally`. Deactivation (`THIS_NODE` or `ALL_NODES` via `ocsp.cluster.control`) or `CKR_USER_NOT_LOGGED_IN` transitions back to `LOCKED`.

### 5.3 Workflow 3 — OCSP Signer, Non-Extractable Keygen, CSR & Atomic Rollover
1. **Create Signer (`POST /api/v1/admin/signers`):** Defines `code`, `subjectDn`, `keyAlgorithm` (`RSA`/`EC`), `signatureAlgorithm`, and ordered HA `ocsp_signer_tokens`.
2. **Generate Key & CSR (`POST /api/v1/admin/signers/{id}/csr`):** Validates HSM slot mechanisms (`C_GetMechanismList`/`Info`), generates keypair inside HSM (`CKA_EXTRACTABLE=false`), persists `ocsp_keys`, and returns PKCS#10 CSR PEM.
3. **Import & Activate (`POST /api/v1/admin/signers/{id}/cert` & `PUT /activate`):** Validates `id-kp-OCSPSigning` EKU (or CA cert) and key match; `ROLE_ADMIN` activates the signer, enforces single-active-key-per-token, and broadcasts `ACTION_SIGNER_SYNC` over `ocsp.cluster.control`.
4. **Zero-Downtime Rollover & Validity Cron:** `+ Next Key` generates a standby key/CSR under the same signer and switches atomically upon activation. `ScheduledJobsConfig` runs daily at `00:00` (`alertThresholdDays = 3`).

### 5.4 Workflow 4 — RFC 6960 Request Validation & Live Signing Hot Path
1. Relying party sends `POST /ocsp` (`application/ocsp-request`) or `GET /ocsp/{base64}` (standard Base64 with `%2B`/`%2F`/`%3D` via Tomcat `PASS_THROUGH` or Base64URL).
2. `OcspResponderService.doHandle()` enforces `<= 10240` bytes, `1..10` `CertID`s, critical extension rejection (`MALFORMED_REQUEST` for unknown critical request ext or any critical `singleRequestExtensions`), and RFC 8954 Nonce (`1..32B`).
3. Enforces same Issuing CA across all `CertID`s (`UNAUTHORIZED` on mismatch).
4. `CaSignerMatcher.selectBest()` checks `notBefore`/`notAfter`, scores Direct CA (`4`) vs Delegated `id-kp-OCSPSigning` AKI (`3`) / IssuerDN (`1`), and `MultiProviderOcspSigner` fails over across bound HA tokens (`TRY_LATER` if all HSMs are `LOCKED`).
5. `CertificateStatusService.findByCertId()` queries `revocation_status` live (SHA-1 or SHA-256 with SHA-1 fallback), omits `CRLReason` when null/`UNSPECIFIED(0)`, echoes Nonce if present, and signs `BasicOCSPResponse` (`byName` `ResponderID`) inside the HSM.

### 5.5 Workflow 5 — Responder Inbox, DLQ & Automatic RabbitMQ Reconciliation
1. **Ingestion:** `CertificateStatusListener` consumes `CertificateStatusChanged` over AMQPS `:5671` mTLS. `CertificateStatusConsumerService` writes `inbox_event` idempotently (`event_id`) and updates `revocation_status` only when `incoming.sequence >= stored.sequence`.
2. **Failure & DLQ:** Parse/processing failures persist `FAILED` in `REQUIRES_NEW` (`InboxFailureRecorder`) and route to `ocsp.certificate.status.dlq` after 3 retries.
3. **Cluster-Shared Manifest & Auto-Replay:** `OutboxReconciliationService.onOutboxManifest()` persists `OutboxManifestEvent` in `reconciliation_manifest_state` (`id=1`), detects missing event IDs, `FAILED` inbox rows, missing serials, and status mismatches, and **automatically publishes `REPLAY_EVENTS`** over RabbitMQ (15s cooldown via `ocsp.rabbitmq.auto-replay-enabled`).

### 5.6 Workflow 6 — Embedded OCSP Client Tester
- Supports Single and Batch (`1..10` serials) checks via `POST /api/v1/client/check`, validating response signature, CA delegation (`id-kp-OCSPSigning` / `id-pkix-ocsp-nocheck`), Nonce echo, and `[thisUpdate, nextUpdate]` freshness, plus generating equivalent `openssl ocsp` commands.
- **SSRF Protection:** Unauthenticated callers are locked to `defaultResponderUrl`; custom `responderUrl` requires `ROLE_ADMIN` and rejects non-HTTP(S), loopback, link-local (`169.254.x.x`), site-local (RFC 1918), and multicast targets.

---

## PART IV — DATA MODEL & API SUMMARY

- **17 Flyway-Managed Tables (`V1__baseline_schema.sql` in `mariadb/` & `postgresql/`):**
  `revocation_status`, `cert_event_audit`, `ocsp_signing_cert`, `inbox_event`, `reconciliation_manifest_state`, `signing_certificates`, `users`, `roles`, `user_roles`, `identity_outbox`, `user_certificates`, `trusted_cas`, `crypto_providers`, `crypto_devices`, `ocsp_signers`, `ocsp_keys`, `ocsp_signer_tokens`.
- **RBAC Matrix (`OcspPermissionEvaluator`):** `ROLE_ADMIN` (all), `ROLE_AGENT`/`ROLE_OPERATOR` (signer/CSR/import, read feeds), `ROLE_AUDITOR` (read-only).

---

## PART V — COMPREHENSIVE AUDIT REPORT (RFC 6960 & SECURITY)

### 6.1 RFC 6960 / RFC 8954 / RFC 5280 Compliance Summary
- **Implemented (19):** DER request/response, HTTP `POST` & `GET` (Standard Base64 + Base64URL), SHA-1 & SHA-256 `CertID`, Same-CA Multi-`CertID` (`1..10`), `good`/`revoked`/`unknown`, `CRLReason` omission when null/`0`, `thisUpdate`/`nextUpdate`/`producedAt`, RFC 8954 Nonce (`1..32B`), critical extension rejection, Direct & Delegated (`id-kp-OCSPSigning`) signing with `notBefore`/`notAfter` check, error codes (`0, 1, 2, 3, 6`).
- **Partial (1):** `ResponderID` encodes `byName` only (`byKey` toggle not exposed).
- **Not Applicable (2):** `sigRequired(5)` (public responder), `ArchiveCutoff`.
- **Client Confirmation (4):** HTTP Caching headers (`§A.1.1`), Nonce enforcement policy, `nextUpdate` window (`PT24H`), `ResponderID` format (`byName` vs `byKey`).

### 6.2 Security & Container Audit Status
| Finding | Status | Verification |
| :--- | :---: | :--- |
| OAuth 2.0 Implicit Flow -> Authorization Code + PKCE (`S256`) + `state` | **Resolved** | `LoginPage.js`, `realm-export.json` |
| Default `operator` granted `ROLE_ADMIN` in Keycloak | **Resolved** | `realm-export.json` (`ROLE_OPERATOR` only) |
| Missing JWT `iss` & `aud` validation + permissive group/client mapping | **Resolved** | `SecurityConfig.java`, `KeycloakJwtAuthenticationConverterTest` |
| Authenticated SSRF in `POST /api/v1/client/check` | **Resolved** | `OcspClientControllerSecurityTest` + live `HTTP 400` probe |
| Containers running as `root` & `chmod 777` on HSM dirs | **Resolved** | `uid=10001(ocsp)`, `chmod 750`, JRE 25 runtime |
| Missing CSP/Security Headers on embedded SPA & Nginx static assets | **Resolved** | `SecurityConfig.java`, `nginx.conf` + live `GET` header check |
| Jackson parse error disclosure in `400` responses | **Resolved** | `GlobalExceptionHandler.java`, `CorrelationIdFilterAndAdviceTest` |
| `SECURITY_PORT_ISOLATION_ENABLED=false` in local Compose | **Dev Default** | Enabled (`true`) by default in `application-prod.yml` |
| `localStorage` Bearer token custody | **Accepted Risk** | Mitigated with strict CSP; BFF `HttpOnly` cookie recommended as medium-term upgrade |

### 6.3 Open Decisions Requiring Client Confirmation
1. **`CP-01` — HTTP Caching (`§A.1.1`):** Zero-cache live DB vs CDN `Cache-Control`/`Expires`.
2. **`CP-02` — Nonce Policy (`RFC 8954`):** Optional echo vs mandatory Nonce per CA.
3. **`CP-03` — `nextUpdate` Window (`§4.2.2.1`):** Global `PT24H` vs per-CA SLA windows.
4. **`CP-04` — `ResponderID` (`§4.2.1`):** `byName` only vs optional `byKey`.
5. **`CP-05` — Production HSM & PIN Ceremony:** Production HSM appliance/cluster (e.g. Utimaco SecurityServer R3) and multi-node Pattern 2 unlock SOP.

