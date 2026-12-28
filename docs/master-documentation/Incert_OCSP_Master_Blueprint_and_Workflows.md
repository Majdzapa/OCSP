# Incert OCSP Responder — Master Architecture Blueprint, Workflows & RFC 6960 Reference

**Version:** 3.0  
**Date:** 2026-12-28  
**Baseline:** `ocsp-responder` (`2.0.0-SNAPSHOT`, Java 25 / Spring Boot 4.0.0), `ocsp-console` (`1.0.0`, React 18 / Mantine 7), MariaDB 10.11 & PostgreSQL 16, Multi-HSM (SoftHSM2, `p11-kit`, Utimaco R3)

---

## 1. The Big Picture & Business Purpose

**Incert OCSP Responder** is an enterprise **RFC 6960 Validation Authority (VA)** that answers real-time X.509 certificate revocation queries (`GOOD`, `REVOKED`, `UNKNOWN`) for relying parties without exposing the Issuing CA or KMS to public traffic and without caching stale revocation states.

### Core Architectural Pillars
1. **Zero-Cache Live Lookup:** Every `POST /ocsp` and `GET /ocsp/{base64}` query reads live database state (`revocation_status`), reflecting revocations and unrevocations immediately.
2. **Hardware-Backed Signing (Multi-HSM PKCS#11):** Private keys (`CKA_EXTRACTABLE=false`) reside inside PKCS#11 HSMs (SoftHSM2, `p11-kit` remote tokens, or Utimaco CryptoServer R3). Zero private keys or HSM PINs are stored on disk or in the database.
3. **Pattern 2 Runtime PIN Custody:** HSM devices boot `LOCKED`; authorized `ROLE_ADMIN` operators unlock them in memory (`char[]` PIN wiped immediately after `C_Login`).
4. **Event-Driven KMS Isolation & Auto-Healing:** Certificate status events arrive asynchronously from the external KMS over **RabbitMQ AMQPS (`:5671`) with strict mTLS**, recorded via a **Transactional Inbox**, and automatically reconciled against KMS Outbox manifests with **automatic `REPLAY_EVENTS`** over RabbitMQ.
5. **Network & Port Isolation:** In `prod`, `PortIsolationFilter` separates public RFC 6960 traffic (`:8080`) from the administrative control plane (`:8089` / `:9090` / mTLS `:8443`).
6. **Dual-Database & Agentless Observability:** Single Spring Boot artifact supporting both **MariaDB 10.11** and **PostgreSQL 16** (`classpath:db/migration/{vendor}`), instrumented with native agentless OpenTelemetry (`spring-boot-starter-opentelemetry` -> OTel Collector -> Jaeger & Prometheus).

---

## 2. System Architecture & Module Map

| Module (`lu.incert.ocsp.*`) | Architectural Role | Key Classes & Responsibilities |
| :--- | :--- | :--- |
| **`responder`** | RFC 6960 Protocol Engine | `OcspResponderController` (`POST /ocsp`, `GET /ocsp/**`, `GET /ocsp/health`), `OcspResponderService` (DER parsing, critical ext, Nonce, signing) |
| **`status`** | Live Revocation Store | `CertificateStatusService` (SHA-1 & SHA-256 `CertID` lookup, monotonic `sequence` updates), `CertCheckController`, `RevocationFeedController` |
| **`signing`** | Multi-HSM PKCS#11 & Signer Lifecycle | `Pkcs11LibraryPort` (`XiPkiPkcs11Library`), `Pkcs11ModuleRegistry`, `Pkcs11Engine`, `Pkcs11jCryptoProviderAdapter`, `MultiProviderOcspSigner`, `CaSignerMatcher`, `CryptoDeviceController`, `OcspSignerController` |
| **`rabbitmq`** | Transactional Inbox & Auto-Reconciliation | `CertificateStatusConsumerService`, `InboxFailureRecorder` (`REQUIRES_NEW`), `OutboxReconciliationService` (cluster-shared manifest + auto `REPLAY_EVENTS`), `ClusterControlBroadcaster` |
| **`auth`** | Dual-Mode AuthN & RBAC | `SecurityConfig` (3 ordered chains + CSP/security headers), `KeycloakJwtAuthenticationConverter`, `LocalJwtTokenService`, `ClientCertificateAuthFilter`, `OcspPermissionEvaluator` |
| **`trust`** | Hot-Reloadable mTLS Truststore | `TrustedCaService`, `HotReloadableTrustManager`, `TomcatNativeMtlsConfig` (zero-restart SSL reload) |
| **`client`** | Embedded OCSP Tester | `OcspClientController` (`ROLE_ADMIN` + SSRF IP guard), `OcspClientService` (Single & Batch 1–10 CertIDs + `openssl ocsp` generator) |
| **`dashboard` & `schedule`** | KPIs & Validity Cron | `AdminDashboardController`, `ScheduledJobsConfig` (daily signing cert expiry alert `<= 3 days`) |
| **`shared`** | Cross-Cutting Kernel | `PortIsolationFilter`, `CorrelationIdFilter`, `GlobalExceptionHandler`, `ProductionSecretsValidator`, `SpaWebMvcConfig` |

---

## 3. Main Use Cases & Actors

| Actor | Role / Access | Primary Use Cases |
| :--- | :--- | :--- |
| **Relying Party** | Public (`:8080 /ocsp/**`) | Query single or batch (1–10) certificate statuses via `POST` or `GET`; check LB readiness (`GET /ocsp/health`). |
| **PKI Administrator** | `ROLE_ADMIN` (`:8089 /console/**`) | Register HSM providers/devices, unlock/lock HSMs (Pattern 2), activate signers, manage users/mTLS certs, import Trusted CAs, trigger/audit reconciliation. |
| **PKI Agent / Operator** | `ROLE_AGENT` / `ROLE_OPERATOR` | Create signers, generate HSM keys & CSRs, import CA-signed certs (cannot activate), view revocation feed & inbox audit. |
| **Security Auditor** | `ROLE_AUDITOR` | Read-only inspection of dashboard KPIs, revocation feed, inbox audit, signers, and trusted CAs. |
| **External KMS / CA** | RabbitMQ AMQPS `:5671` | Publish `CertificateStatusChanged` events and periodic `OutboxManifestEvent` snapshots; handle `REPLAY_EVENTS`. |

---

## 4. Detailed End-to-End Workflows

### 4.1 Authentication & Authorization Workflow
- **`KEYCLOAK` Mode:** `ocsp-console` uses **OAuth 2.0 Authorization Code + PKCE (`S256`) + `state`**. `SecurityConfig.jwtDecoder()` validates signature (JWKS), `exp`, `nbf`, canonical `iss`, and `aud = ocsp-responder`. `KeycloakJwtAuthenticationConverter` extracts `realm_access.roles`, `resource_access[client-id].roles`, and exact `groups`. Local user CRUD mutations return `409 Conflict` (`UserManagementController`), while mTLS certificate bindings remain active.
- **`SELF_MANAGEMENT` Mode:** `POST /api/v1/auth/login` verifies BCrypt credentials against `users` and issues an HS256 JWT (`LocalJwtTokenService` checks signature, `exp`, `nbf`, `iss`).
- **Client X.509 mTLS (Orthogonal):** When `security.tls.client-cert-auth-enabled=true`, `ClientCertificateAuthFilter` reads `jakarta.servlet.request.X509Certificate` (validated by `HotReloadableTrustManager` against `trusted_cas`) and authenticates against `user_certificates`.

### 4.2 HSM Provider, Crypto Device & Pattern 2 Activation Workflow
1. **Add Provider (`POST /api/v1/admin/crypto-providers`):** Admin registers `code`, `wrapperType` (`PKCS11J`), `libraryPath` (e.g. `/usr/lib/softhsm/libsofthsm2.so`, `/usr/lib/pkcs11/p11-kit-client.so`, `/opt/utimaco/libcs_pkcs11_R3.so`, or `cs_pkcs11_R3.dll`), and optional `libraryWrapperPath`. `LibraryPathAllowlist` blocks unallowlisted paths and traversal (`..`).
2. **Discover Slots (`GET /api/v1/admin/crypto-providers/{id}/slots`):** `Pkcs11Engine.discoverSlots()` calls `C_GetSlotList(true)` and `C_GetTokenInfo` without requiring a PIN.
3. **Register Device (`POST /api/v1/admin/crypto-devices`):** Binds `deviceId` to `tokenLabel` / `slotListIndex` (`crypto_devices`), starting in `LOCKED` state.
4. **Pattern 2 Runtime Activation (`POST /api/v1/admin/crypto-devices/{deviceId}/activate`):** Admin supplies `char[]` PIN -> `Pkcs11jCryptoProviderAdapter` calls `C_Login` -> wipes `char[]` PIN in `finally` -> device transitions to `ACTIVE`. Deactivation (`THIS_NODE` or `ALL_NODES` via `ocsp.cluster.control`) or `CKR_USER_NOT_LOGGED_IN` returns it to `LOCKED`.

### 4.3 Signer Lifecycle, CSR & Zero-Downtime Key Rollover
1. **Create Signer (`POST /api/v1/admin/signers`):** Defines signer `code`, `subjectDn`, `keyAlgorithm` (`RSA`/`EC`), `signatureAlgorithm`, and binds 1..N `ocsp_signer_tokens` (HA failover order).
2. **Generate Key & CSR (`POST /api/v1/admin/signers/{id}/csr`):** Validates slot mechanisms (`C_GetMechanismList`), generates non-extractable HSM keypair (`CKA_EXTRACTABLE=false`), and returns PKCS#10 CSR PEM.
3. **Import & Activate (`POST /api/v1/admin/signers/{id}/cert` & `PUT /activate`):** Validates `id-kp-OCSPSigning` EKU (or CA cert) and compatibility; `ROLE_ADMIN` activates the signer, enforces single-active-key-per-token, and broadcasts `ACTION_SIGNER_SYNC` via `ocsp.cluster.control`.
4. **Atomic Rollover & Expiry Monitoring:** `+ Next Key` generates a standby key/CSR under the same signer and switches atomically upon activation. `ScheduledJobsConfig` checks expiry daily at `00:00` (`alertThresholdDays = 3`).

### 4.4 RFC 6960 OCSP Request Validation & Live Signing
1. Relying party sends `POST /ocsp` (`application/ocsp-request`) or `GET /ocsp/{base64}` (standard Base64 with `%2B`/`%2F`/`%3D` or Base64URL).
2. `OcspResponderService` validates DER size (`<= 10240` bytes), `1..10` `CertID`s, critical extensions (rejects unknown critical request extensions and any critical `singleRequestExtensions`), and RFC 8954 Nonce (`1..32` octets).
3. Enforces same Issuing CA across all `CertID`s in a batch (`UNAUTHORIZED` on mismatch).
4. `CaSignerMatcher.selectBest()` selects an active, non-expired (`notBefore <= now <= notAfter`) HSM signer; `MultiProviderOcspSigner` fails over across bound HA tokens if needed (`TRY_LATER` if all HSMs are `LOCKED`).
5. `CertificateStatusService.findByCertId()` queries `revocation_status` live (native SHA-1 or SHA-256 with SHA-1 fallback), omits `CRLReason` when null/UNSPECIFIED, echoes Nonce if sent, and signs `BasicOCSPResponse` (`byName` `ResponderID`) inside the HSM.

### 4.5 Responder Inbox & Automatic RabbitMQ Reconciliation
1. **Ingestion:** `CertificateStatusListener` receives `CertificateStatusChanged` over AMQPS `:5671` (mTLS). `CertificateStatusConsumerService` checks `inbox_event` idempotency (`event_id`) and updates `revocation_status` only when `incoming.sequence >= stored.sequence`.
2. **Failure & DLQ:** Failures persist `FAILED` in `inbox_event` (`InboxFailureRecorder`, `REQUIRES_NEW`) and route to `ocsp.certificate.status.dlq` after 3 retries.
3. **Cluster-Shared Manifest & Auto-Replay:** `OutboxReconciliationService.onOutboxManifest()` persists `OutboxManifestEvent` in `reconciliation_manifest_state` (`id=1`), compares against `inbox_event` and `revocation_status`, and **automatically publishes `REPLAY_EVENTS`** over RabbitMQ (with a 15-second cooldown) whenever missing events, `FAILED` inbox rows, missing serials, or status mismatches are detected.

---

## 5. RFC 6960 Compliance & Client Confirmation Matrix

| RFC Ref | Requirement | Normative | Implementation & Evidence | Status |
| :--- | :--- | :---: | :--- | :--- |
| **§2.1 / §4.1.1** | DER `OCSPRequest` parsing & `CertID` (SHA-1 & SHA-256) | MUST | `OcspResponderService.parseRequest()`, `CertificateStatusService.findByCertId()` | **Implemented** |
| **§4.1.1** | Multi-`CertID` requests | MAY | `1..10` same-CA `CertID`s supported (`OcspResponderService.java:234-266`) | **Implemented** |
| **§4.1.2** | Reject unrecognized critical extensions | MUST | `OcspResponderService.validateCriticalExtensions()` (`MALFORMED_REQUEST`) | **Implemented** |
| **§4.2.1** | `OCSPResponseStatus` (`0,1,2,3,6`) & `CertStatus` (`good`/`revoked`/`unknown`) | MUST | `OcspResponderService.handle()` & `toBcStatus()`; `CRLReason` omitted if null/0 | **Implemented** |
| **§4.2.1** | `ResponderID` (`byName` or `byKey`) | MUST | Uses `new RespID(chain[0].getSubject())` (`byName` only) | **Partial** (`byName` only) |
| **§4.2.2.1** | `thisUpdate`, `nextUpdate`, `producedAt` | MUST/SHOULD | `thisUpdate = producedAt = now`, `nextUpdate = now + PT24H` | **Implemented** |
| **§4.2.2.2** | Authorized Responder (Direct CA / Delegated `id-kp-OCSPSigning`) | MUST | `CaSignerMatcher.selectBest()` checks `notBefore`/`notAfter`, EKU & AKI/DN | **Implemented** |
| **§4.4.1 / RFC 8954** | `Nonce` extension (`1..32` octets) | SHOULD | `validateNonce()` enforces `1..32B` and echoes in `BasicOCSPResponse` | **Implemented** |
| **§A.1 / RFC 4648** | HTTP `POST` & `GET /ocsp/{base64}` | MUST | `OcspResponderController` + `percentDecodePreservingPlus()` + `PASS_THROUGH` | **Implemented** |
| **§A.1.1** | HTTP Caching headers (`Cache-Control` / `Expires`) | SHOULD | Not emitted (zero-cache live DB design) | **Client Confirmation** |

### Open Decisions Requiring Client Confirmation
1. **HTTP Caching Headers (`CP-01`, §A.1.1):** Confirm whether CDN/proxy `Cache-Control` headers are required or zero-cache live freshness takes precedence.
2. **Nonce Enforcement Policy (`CP-02`, RFC 8954):** Confirm whether nonce-less requests remain accepted or must be rejected for specific CAs.
3. **`nextUpdate` Window (`CP-03`, §4.2.2.1):** Confirm SLA validity window (`PT24H` default vs per-CA configuration).
4. **`ResponderID` Format (`CP-04`, §4.2.1):** Confirm whether `byName` is sufficient for all relying parties or `byKey` toggle is needed.
5. **Production HSM & Multi-Node Unlock Runbook (`CP-05`):** Confirm production HSM model (e.g., Utimaco SecurityServer R3) and operational Pattern 2 PIN unlock procedure after node restarts.

