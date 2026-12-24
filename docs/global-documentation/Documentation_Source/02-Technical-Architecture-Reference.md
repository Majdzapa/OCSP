# Incert OCSP Responder — Technical Architecture Reference

**Document Type:** Internal Technical Architecture & Engineering Reference (Audience B)  
**Version:** 2.0  
**Date:** 2026-12-24  
**Target Audience:** Architects, Java/React Engineers, DevOps, Security Engineers

---

## 1. Architecture Philosophy & Principles

Incert OCSP Responder is implemented as an **ArchUnit-enforced Modular Monolith** (`lu.incert.ocsp.*`) combining **Ports & Adapters (Hexagonal)** inside the cryptographic `signing` module with **Layered Domain Slices** across `responder`, `status`, `rabbitmq`, `auth`, `client`, `trust`, `dashboard`, `schedule`, and `shared`.

### Verified Architectural Constraints (`ArchitectureBoundaryTest`)
1. `coreDomainsMustNotDependOnAuth`: `status`, `responder`, `signing`, `rabbitmq`, `client` cannot depend on `auth`.
2. `coreDomainsMustNotDependOnRabbitMq`: `status`, `responder`, `signing`, `auth`, `client` cannot depend on `rabbitmq`.
3. `sharedMustNotDependOnFeatureDomains`: `shared` cannot depend on any feature domain.
4. `domainSlicesMustBeFreeOfCycles`: `lu.incert.ocsp.(*)..` must be acyclic.

---

## 2. Detailed Low-Level Design (LLD) by Module

### 2.1 `responder` — RFC 6960 Protocol Engine
- **`OcspResponderController` (`/ocsp`)**:
  - `POST /ocsp` (`application/ocsp-request` -> `application/ocsp-response`).
  - `GET /ocsp/**`: Extracts tail, preserves literal `+` in `percentDecodePreservingPlus()`, strips `\r`/`\n`, auto-selects `Base64.getUrlDecoder()` vs `Base64.getDecoder()`, rejects `..` with `400`.
  - `GET /ocsp/health`: Returns `OcspReadinessStatus` (`200` or `503`) with `X-OCSP-Node` and `X-OCSP-Ready`.
- **`OcspResponderService`**:
  - `doHandle()`: Enforces `maxRequestBytes` (`10240`), `1..maxCertIds` (`10`), critical extension validation (rejects any critical request extension except `id_pkix_ocsp_nonce` and any critical `singleRequestExtensions`), and RFC 8954 Nonce (`1..32` octets).
  - Enforces single Issuing CA per batch request (`UNAUTHORIZED` on mismatch).
  - Calls `OcspSigner.selectSigner(primaryCertId)`, uses `RespID(chain[0].getSubject())` (by-Name), sets `thisUpdate = producedAt = now`, `nextUpdate = now + nextUpdateWindow` (`PT24H`).
  - Queries `CertificateStatusService.findByCertId(...)` (SHA-1 or SHA-256 with SHA-1 fallback hashes from `CaSignerMatcher`).
  - Omits `CRLReason` when `revocation_reason` is `null` or `UNSPECIFIED(0)` (RFC 5280 §5.3.1).

### 2.2 `status` — Live Revocation Store
- **`RevocationStatus` (`revocation_status`)**: Stores `issuerNameHash` (20B), `issuerKeyHash` (20B), `issuerNameHashSha256` (32B), `issuerKeyHashSha256` (32B), `serialNumber` (canonical minimal two's-complement uppercase hex via `CanonicalizeSerialHexUseCase`), `status` (`GOOD`/`REVOKED`/`UNKNOWN`), `revocationTime`, `revocationReason`, `thisUpdate`, `sourceEventId`, `sequence`.
- **`CertificateStatusService`**:
  - `findByCertId()`: `@Transactional(readOnly = true)`, no serial-only fallback.
  - `applyStatusChange()`: `@Transactional`, monotonic `sequence` guard (`incoming < stored` skipped; identical `sequence + status + reason` skipped as duplicate).

### 2.3 `signing` — Multi-HSM PKCS#11 Ports, Adapters & Routing
- **Ports**: `CryptoProviderPort`, `ActivatableCryptoProvider` (`activate(char[])`, `deactivate()`, `activationState()`), `Pkcs11LibraryPort`.
- **Adapters & Engine**:
  - `XiPkiPkcs11Library`: Wraps `org.xipki.pkcs11.wrapper.PKCS11Module`, caches handles in `MODULE_CACHE`, enforces `LibraryPathAllowlist`.
  - `Pkcs11ModuleRegistry`: Reference-counts `C_Initialize(CKF_OS_LOCKING_OK)` / `C_Finalize()` per canonical library path.
  - `Pkcs11Engine` & `Pkcs11Provider`: Manages `Pkcs11SessionPool`, `Pkcs11ObjectStore`, cached slot mechanisms (`C_GetMechanismList`/`Info`), cached private key handles, and `KeyPairStrategies` (RSA/EC) + `SignatureStrategies` (RSA PKCS#1, RSA-PSS, ECDSA raw-to-DER).
  - `Pkcs11jCryptoProviderAdapter`: Implements Pattern 2 Runtime Activation (starts `LOCKED`, wipes `char[]` PIN in `finally`, transitions to `LOCKED` on `CKR_USER_NOT_LOGGED_IN` without silent re-login).
- **Routing & HA**:
  - `MultiProviderOcspSigner`: Wraps `CaSignerMatcher.selectBest(...)` (checks `notBefore`/`notAfter`, scores Direct CA=`4` vs Delegated `id-kp-OCSPSigning` AKI=`3` / IssuerDN=`1`, `+1` if preferred) and ordered `ocsp_signer_tokens` HA failover (`resolveFailoverProvider`).
  - `OcspSignerManagementService`: Enforces EJBCA single-active-key-per-token invariant and atomic zero-downtime key rollover.

### 2.4 `rabbitmq` — Transactional Inbox, DLQ & Cluster Sync
- **`RabbitMqConfig`**: Declares `incert.certificate.status` (`DirectExchange`), `ocsp.certificate.status` (with DLX `incert.certificate.status.dlx` -> `ocsp.certificate.status.dlq`), `ocsp.reconciliation.manifest`, `kms.reconciliation.request`, and `ocsp.cluster.control` (`FanoutExchange` -> per-node `AnonymousQueue`).
- **`CertificateStatusConsumerService` & `InboxFailureRecorder`**: Records `inbox_event` idempotently by `event_id` in the same `@Transactional` boundary as `revocation_status`; failures persist `FAILED` in `REQUIRES_NEW` before throwing to trigger 3 retries + DLQ routing.
- **`OutboxReconciliationService`**: Persists `OutboxManifestEvent` in `reconciliation_manifest_state` (`id = 1`) for cluster-consistent audit and triggers `REPLAY_EVENTS` over AMQP.
- **`ClusterControlBroadcaster`**: Listens for `ClusterControlBroadcastEvent` (`AFTER_COMMIT`) and fans out `ACTION_TOKEN_DEACTIVATE` / `ACTION_SIGNER_SYNC` across responder nodes.

### 2.5 `auth` & `trust` — Dual-Mode Security & Hot-Reload mTLS
- **`SecurityConfig`**: 3 ordered `SecurityFilterChain` beans (`@Order(1)` `/ocsp/**`, `@Order(2)` `/api/v1/auth/**`, `@Order(3)` `/api/v1/admin/**` + SPA) + `ocspHttpFirewall()` (`allowUrlEncodedSlash`, `allowUrlEncodedPercent`).
- **Modes (`AuthenticationMode`)**:
  - `KEYCLOAK`: Stateless RS256 JWKS validation via `KeycloakJwtAuthenticationConverter`; `UserManagementController` returns `409 Conflict` for local user CRUD mutations while keeping reads and mTLS `user_certificates` bindings active.
  - `SELF_MANAGEMENT`: `LocalJwtTokenService` (HS256 via Nimbus JOSE+JWT) + local `users`/`roles` DB store.
- **mTLS (`ClientCertificateAuthFilter` + `TomcatNativeMtlsConfig` + `HotReloadableTrustManager`)**: When `security.tls.client-cert-auth-enabled=true`, validates client certs against `trusted_cas` and reloads Tomcat `SSLHostConfig` on `TrustedCasReloadedEvent` without restart.
- **RBAC (`OcspPermissionEvaluator`)**: `ROLE_ADMIN` (all), `ROLE_AGENT`/`ROLE_OPERATOR` (signer/CSR/import, read feeds), `ROLE_AUDITOR` (read-only).

### 2.6 `client`, `dashboard`, `schedule`, `shared`
- **`OcspClientService` & `OcspClientController`**: Public tester (`/api/v1/client/check`) with SSRF guard for unauthenticated callers; supports Single and Batch (1–10 serials) checks, signature/delegation/nonce/freshness verification, and `openssl ocsp` command generation.
- **`AdminDashboardController`**: Aggregates DB status counts, Micrometer timers/counters (`avgSigningLatencyMs`, `requestsPerSecond`, `errorRate`), signer expiry, and `OutboxReconciliationService.isLastReconciliationHealthy()`.
- **`shared`**: `PortIsolationFilter`, `CorrelationIdFilter` (MDC + W3C trace tagging), `EndpointObservationInterceptor`, `GlobalExceptionHandler`, `ProductionSecretsValidator`, `SpaWebMvcConfig`.

---

## 3. Frontend Architecture (`ocsp-console`)

- **Stack**: React 18.3.1, Mantine 7.17.8 (`primaryColor: 'indigo'`, `Inter` + `JetBrains Mono`, Light/Dark mode persisted in `localStorage` under `ocsp-color-scheme`), `react-router-dom` 6.27, `axios` 1.7.7, `recharts` 3.10.1, Vite 5.4.8 (`base: '/console/'`).
- **Structure**:
  - `src/api/client.js` & `errorHandler.js`: 3 Axios instances (`/api/v1/admin`, `/api/v1/auth`, `/api/v1/client`), Bearer token interceptor, `401` `ocsp:unauthorized` event broadcast.
  - `src/context/AuthContext.js`: Credential login, Keycloak OIDC Bearer login, mTLS login, role helpers.
  - `src/pages/` (12 pages): `DashboardPage`, `RevocationFeed`, `InboxAuditPage`, `CryptoDevicesPage`, `SignersPage`, `SignerDetailPage`, `SigningCertificatesPage`, `SigningCertValidityPage`, `CertCheckerPage` (Single + Batch 1–10 mode), `TrustedCasPage`, `UserManagementPage`, `LoginPage`.

---

## 4. Infrastructure, Dual-Database & Observability

- **Dual-Database Flyway**: `spring.flyway.locations: classpath:db/migration/{vendor}` auto-resolves `mysql/` (MariaDB 10.11) or `postgresql/` (PostgreSQL 16 via `docker-compose.postgres.yml` + `postgres` profile) across 17 baseline tables (`V1__baseline_schema.sql`, `V2__seed_data.sql`).
- **Dual-HSM Docker Topology**: `ocsp-hsm` (local SoftHSM2 tokens `ocsp-signing`, `ocsp-signing-2`) + `ocsp-hsm-2` (isolated SoftHSM2 token `ocsp-signing-hsm2` over `p11-kit server` Unix socket `/run/p11-kit/pkcs11` loaded by `p11-kit-client.so`).
- **Agentless OpenTelemetry**: `spring-boot-starter-opentelemetry` + `micrometer-tracing-bridge-otel` exports OTLP HTTP `:4318` to `otel-collector` -> Jaeger `:16686` + `spanmetrics` -> Prometheus `:9091` (plus `/actuator/prometheus` scrape).

---

## 5. Non-Functional Requirements, Technical Debt & Evolution Roadmap

- **Confirmed Technical Debt / Operational Constraints**:
  1. `ocsp-hsm` shares `hsm-tokens` volume with `ocsp-responder` for local SoftHSM2 convenience; production deployments should use network-isolated HSMs (e.g., Utimaco `docker-compose.utimaco.yml` or `p11-kit`).
  2. Multi-node `Pattern 2` PIN unlock requires operators to unlock each responder node individually after a restart (intentional security trade-off: no PIN replication).
  3. `keycloak/realm-export.json` uses `start-dev --import-realm` (`sslRequired: NONE`) for local Docker; production requires TLS-fronted Keycloak.
- **Evolution Roadmap**:
  - **Short Term:** Enable `prod` profile (`port-isolation=true`, `tls=true`), configure external TLS termination or Tomcat PKCS#12 keystore, and load-test PostgreSQL vs MariaDB with `ocsp-jmeter-test.jmx`.
  - **Medium Term:** Add optional RFC 5019 HTTP `Cache-Control` / `ETag` support if CDN caching is approved by the client; integrate KMS SHA-256 issuer hash pre-population in RabbitMQ events.
  - **Long Term:** HSM quorum/auto-unseal integration (e.g., KMS-wrapped session secrets or hardware PIN-pad ceremony) if unattended node autoscaling is required.

