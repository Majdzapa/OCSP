# 1. Glossary & Diagram Symbol Legend

## 1.1 Glossary

| Term | Definition in Incert OCSP Codebase |
|---|---|
| **AKI** | Authority Key Identifier (`2.5.29.35`), X.509 extension used by `CaSignerMatcher` to bind a delegated OCSP signing certificate to its issuing CA public key hash (SHA-1). |
| **AMQPS mTLS** | Mutual-TLS authenticated RabbitMQ transport on port `5671` (`rabbitmq/rabbitmq.conf:12-23`, `application.yml:76-80`) using PKCS#12 client keystore and CA truststore. |
| **Best-Match Signer** | Multi-CA routing algorithm implemented in `CaSignerMatcher.selectBest` and `MultiProviderOcspSigner.selectSigner` that scores active signers against each incoming `CertID`. |
| **CertID** | RFC 6960 §4.1.1 certificate identifier tuple: `(hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber)`. |
| **Crypto Device** | Database record (`crypto_devices`) representing an HSM slot/token/partition with zero stored PINs (Pattern 2 runtime activation). |
| **Crypto Provider** | Database record (`crypto_providers`) registering a vendor PKCS#11 native shared library (`libsofthsm2.so`, `p11-kit-client.so`, `libcs_pkcs11_R3.so`) validated by `LibraryPathAllowlist`. |
| **EJBCA Key Binding** | Signer lifecycle model in `ocsp_signers` + `ocsp_keys` allowing multiple staged keys per signer and zero-downtime key rollover (max 1 active key per signer per HSM token). |
| **Inbox Event** | Transactional idempotency and audit record (`inbox_event`) guaranteeing exactly-once application of KMS certificate status events delivered over RabbitMQ. |
| **OCSP Signer** | First-class aggregate (`ocsp_signers`) binding an X.509 subject DN, key/signature policy, ordered HSM tokens (`ocsp_signer_tokens`), and managed HSM keys (`ocsp_keys`). |
| **Pattern 2 Activation** | Zero-PIN-at-rest security model: HSM devices boot `LOCKED`, are unlocked at runtime via transient `POST /activate` PIN (wiped in `finally`), and never persist PINs in DB or env vars. |
| **Pattern A Readiness** | Load-balancer gate (`GET /ocsp/health`) returning `200 OK` only when an active unexpired signing certificate exists and at least one HSM device is `ACTIVE`, else `503 SERVICE_UNAVAILABLE`. |
| **PKCE (`S256`)** | Proof Key for Code Exchange (RFC 7636) enforced by Keycloak client `ocsp-console` and `LoginPage.js` during OAuth 2.0 Authorization Code login. |
| **Port Isolation** | L4 boundary enforced by `PortIsolationFilter` separating public `/ocsp` (`8080`) from Admin API, Console, and Actuator (`9090` in `prod`, `8089` in compose). |
| **Zero-REST Reconciliation** | Event-driven Outbox↔Inbox parity verification (`OutboxReconciliationService`) operating exclusively over RabbitMQ manifests and `REPLAY_EVENTS` commands without calling KMS REST APIs. |

> **Visual Symbol Legend**: All diagrams throughout this blueprint use the 12 standardized custom vector icons shown on **Page 2 (Contents & Symbol Legend)** — Relying Party, OCSP Responder, Multi-HSM, RabbitMQ, KMS / CA, MariaDB / PostgreSQL, Keycloak, OCSP Signer, Key pair in HSM, X.509 Certificate, Admin Console, and Load Balancer.

---

# 2. Project Overview & Global View

## 2.1 Business Purpose & Scope

The **Incert OCSP Validation Authority** (`lu.incert:ocsp-responder`, version `2.0.0-SNAPSHOT`, commit `{{COMMIT_HASH}}`, branch `{{GIT_BRANCH}}`) is an enterprise RFC 6960 / RFC 9654 Online Certificate Status Protocol responder and administration platform. It answers real-time X.509 certificate revocation queries for one or multiple Certificate Authorities (CAs) while isolating private signing keys inside PKCS#11 Hardware Security Modules (SoftHSM2, `p11-kit` remote HSMs, or Utimaco CryptoServer R3).

Key verified capabilities:
- **Real-time RFC 6960 OCSP Signing**: Fresh, non-cached DER `BasicOCSPResponse` generation over HTTP `POST /ocsp` and Appendix A.1.1 `GET /ocsp/{base64-der}` (`OcspResponderController.java:48-169`, `OcspResponderService.java:185-381`).
- **Multi-CA & Multi-HSM Architecture**: Dynamic Best-Match Signer routing across multiple CAs and multiple HSM devices with Pattern 2 zero-PIN runtime unlock and EJBCA-style zero-downtime key rollover (`CaSignerMatcher.java:91-149`, `OcspSignerManagementService.java:58-1503`).
- **Zero-REST Event-Driven Revocation Ingestion**: Transactional RabbitMQ Inbox consumption with monotonic sequence ordering, Dead-Letter Queue (DLQ) isolation, and automatic Outbox↔Inbox manifest reconciliation with cooldown-gated replay (`CertificateStatusConsumerService.java:28-115`, `OutboxReconciliationService.java:41-439`).
- **Dual-Mode Enterprise Security**: Stateless OAuth 2.0/OIDC (`KEYCLOAK` with PKCE `S256`) or `SELF_MANAGEMENT` (BCrypt + HS256 JWT), plus zero-restart hot-reloadable mTLS client-certificate authentication (`SecurityConfig.java:42-244`, `TomcatNativeMtlsConfig.java:40-128`).
- **Dual-Vendor Persistence**: Clean Flyway `{vendor}` migrations supporting both **MariaDB 10.11** and **PostgreSQL 16** (`application.yml:59-64`, `application-postgres.yml`).
- **Unified Console & Observability**: Embedded React 18 / Mantine 7 Administration Console (`/console`, 12 pages, Light/Dark mode) and OpenTelemetry OTLP tracing → Jaeger + Prometheus RED spanmetrics (`observability/otel-collector-config.yaml:1-44`).

## 2.2 Technology Stack (Verified from Source)

| Layer | Technology & Version | Source Evidence |
|---|---|---|
| Runtime & Backend | Java `25`, Spring Boot `4.0.0`, Spring Security, Spring Data JPA | `ocsp-responder/pom.xml:11,25,36-99` |
| Cryptography & HSM | BouncyCastle `1.78.1` (`bcpkix`/`bcprov-jdk18on`), `org.xipki:ipkcs11wrapper:1.0.9` | `ocsp-responder/pom.xml:26,102-118` |
| Persistence & Migrations | MariaDB `10.11` / PostgreSQL `16`, HikariCP, Flyway `{vendor}` | `ocsp-responder/pom.xml:65-95`, `application.yml:45-64` |
| Messaging | RabbitMQ `3.13-management` (AMQPS mTLS `5671`), Spring AMQP | `docker-compose.yml:64-84`, `RabbitMqConfig.java:39-131` |
| Identity Provider | Keycloak `24.0` (`incert` realm, OIDC PKCE `S256`, `aud` mapper) | `docker-compose.yml:276-295`, `keycloak/realm-export.json:1-219` |
| Frontend Console | React `18.3.1`, Mantine `7.17.8`, Vite `5.4.8`, Axios `1.7.7`, Recharts `3.10.1` | `ocsp-console/package.json:1-29` |
| Observability | Micrometer Tracing + OTel OTLP/HTTP, OTel Collector `0.111.0`, Prometheus `2.55.1`, Jaeger `1.62.0` | `ocsp-responder/pom.xml:121-144`, `docker-compose.yml:232-271` |
| Verification | JUnit 5, Mockito, Testcontainers `1.20.3`, ArchUnit `1.5.1`, Node `node:test` | `ocsp-responder/pom.xml:173-208`, `ocsp-console/tests/errorHandler.test.mjs` |

:::landscape
## 2.3 Global System Context Diagram

:::diagram 01-global-system-context | Figure 2.1 — Incert OCSP Validation Authority Global System Context
:::endlandscape

---

# 3. System & Deployment Architecture

## 3.1 Modular Monolith & ArchUnit Boundaries

`ocsp-responder` is structured as a **strictly enforced modular monolith** under `lu.incert.ocsp.*`. Architectural boundaries are verified automatically on every build by `ArchitectureBoundaryTest.java` (4 ArchUnit rules, all passing):
1. **Core domains** (`responder`, `status`, `signing`, `client`, `dashboard`, `schedule`) MUST NOT depend on `auth` or `rabbitmq`.
2. **Shared kernel** (`shared`) MUST NOT depend on any feature domain.
3. **Zero cyclic dependencies** across top-level slices.

Cross-domain coordination uses Spring `ApplicationEvent`s (`SigningConfigurationChangedEvent`, `TrustedCasReloadedEvent`, `ClusterControlBroadcastEvent`) rather than direct service coupling.

:::diagram 02-component-architecture | Figure 3.1 — Backend Modular Monolith, Filter Pipeline & Frontend Architecture

## 3.2 Network Zones, L4 Port Isolation & Trust Boundaries

| Trust Zone | Components & Ports | Security Controls | Source Evidence |
|---|---|---|---|
| **Zone 1 — Public / External** | Relying Parties, Public LB → `ocsp-responder:8080` | `PortIsolationFilter` (`@Order(HIGHEST_PRECEDENCE)`) restricts port `8080` strictly to `/ocsp` and `/ocsp/**` when `security.port-isolation.enabled=true` (default in `prod`), returning `404` for all Admin/Console/Actuator paths and `400` on `..`/`%2e`. LB probes `GET /ocsp/health`. | `PortIsolationFilter.java:33-100`, `application-prod.yml:9-12` |
| **Zone 2 — Internal Admin / VPN** | Operators/Admins/Auditors, Keycloak `:8081` → `ocsp-responder:9090` (`8089` in compose) | Admin port serves `/console/**`, `/api/v1/admin/**`, `/api/v1/auth/**`, `/actuator/**`, and `/ocsp/health`, while blocking `/ocsp` signing (`404`). Optional Tomcat native mTLS connector on `:8443` (`TLSv1.2+TLSv1.3`, `certificateVerification=optional`). | `PortIsolationFilter.java:68-86`, `TomcatNativeMtlsConfig.java:40-128` |
| **Zone 3 — Application Runtime** | `ocsp-responder` container (`eclipse-temurin:25-jre-jammy`) | Non-root `USER 10001:10001` (`ocsp`), `--enable-native-access=ALL-UNNAMED`, `ProductionSecretsValidator` blocks boot on weak/default credentials outside `dev`/`local`/`test`, `LibraryPathAllowlist` prevents arbitrary `dlopen` RCE. | `ocsp-responder/Dockerfile:27-55`, `ProductionSecretsValidator.java:21-81`, `LibraryPathAllowlist.java:18-192` |
| **Zone 4 — Restricted Data, MQ & HSM** | MariaDB `:3307` / PostgreSQL `:5432`, RabbitMQ `:5671` (AMQPS mTLS), `ocsp-hsm` (`chmod 750` UID `10001`), `ocsp-hsm-2` (`p11-kit` Unix socket), Utimaco R3 (`:3001`) | Zero HSM private keys in `/app`, zero HSM PINs in DB/env, AMQPS `verify_peer` + `fail_if_no_peer_cert=true` on `5671`. *(Risk: plaintext AMQP `5672` is still enabled in `rabbitmq/rabbitmq.conf:9`.)* | `docker-compose.yml:40-141`, `hsm/Dockerfile:13-25`, `rabbitmq/rabbitmq.conf:9-23` |
| **Zone 5 — Observability Plane** | OTel Collector `:4317/:4318/:8889`, Prometheus `:9091`, Jaeger `:16686` | Internal Docker network `ocsp-net`; OTLP/HTTP trace export + Prometheus scrape. *(Gap: unauthenticated HTTP/gRPC inside `ocsp-net`.)* | `docker-compose.yml:232-271`, `observability/otel-collector-config.yaml` |

:::landscape
## 3.3 Deployment & Network Zone Topology

:::diagram 03-deployment-network-zones | Figure 3.2 — Deployment Topology, Network Zones & Trust Boundaries
:::endlandscape

## 3.4 End-to-End Data Flow

:::diagram 10-revocation-reconciliation-flow | Figure 3.3 — Revocation Propagation, Idempotent Inbox, Auto-Replay Reconciliation & Immediate OCSP Read

---

# 4. User Architecture & Role-Based Access Control (RBAC)

## 4.1 Actors & Roles

| Actor / Role | Identity Source | Operational Responsibility |
|---|---|---|
| **External OCSP Client / Relying Party** | Anonymous (public `/ocsp`, `/ocsp/health`, `/api/v1/client/**`) | Queries certificate revocation status over RFC 6960 POST/GET; tests verification via public `/console/ocsp-client` (restricted to default responder URL). |
| **`ROLE_AUDITOR`** | Keycloak group `/ocsp-auditors` or local DB `roles` | Read-only oversight of dashboard telemetry, revocation feed, inbox audit log, reconciliation parity, signing certificates/signers, HSM devices, and trusted CAs. |
| **`ROLE_AGENT` / `ROLE_OPERATOR`** | Keycloak groups `/ocsp-agents`, `/ocsp-operators` or local DB | Day-to-day PKI operations: trigger reconciliation replay, create/edit signers, generate HSM CSRs, import CA-signed certificates (stage-only), run validity checks, and create renewal CSRs. Cannot activate/deactivate/delete signers or unlock/lock HSMs. |
| **`ROLE_ADMIN`** | Keycloak group `/ocsp-administrators` or local DB (`AdminUserInitializer`) | Full platform governance: HSM provider/device/slot management, Pattern 2 runtime PIN unlock/lock, signer & key activation/deactivation/deletion, Trusted CA hot-reload, user & mTLS certificate administration, SSRF-guarded custom OCSP client URL testing. |
| **External KMS / Issuing CA** | AMQPS mTLS client certificate (`CN=rabbitmq-client`) | Publishes certificate issuance/revocation/hold events and Outbox manifests over RabbitMQ; signs PKCS#10 CSRs out-of-band. |

## 4.2 Complete 19-Permission × Role Matrix

Authoritatively enforced on the backend via `@EnableMethodSecurity` and `OcspPermissionEvaluator` (`SecurityConfig.java:43,58-63`, `SecurityPermissions.java:10-83`). Frontend role checks (`App.js:74-75`, `SignersPage.js:113-114`) are strictly UX conveniences; authorization is always re-enforced server-side.

| # | Permission (`SecurityPermissions`) | `ROLE_ADMIN` | `ROLE_AGENT` / `ROLE_OPERATOR` | `ROLE_AUDITOR` | Governed Capabilities |
|---|---|---|---|---|---|
| 1 | `DASHBOARD_READ` | Allow | Allow | Allow | Dashboard stats & subsystem health |
| 2 | `REVOCATION_READ` | Allow | Allow | Allow | Paginated revocation feed |
| 3 | `INBOX_READ` | Allow | Allow | Allow | Replicated certs, inbox audit log, stats, reconciliation verify |
| 4 | `INBOX_REPLAY` | Allow | Allow | Deny | Trigger RabbitMQ `REPLAY_EVENTS` command |
| 5 | `CERT_CHECK_READ` | Allow | Allow | Allow | Direct DB status lookup (`/cert-check/{serialHex}`) |
| 6 | `SIGNING_CERT_READ` | Allow | Allow | Allow | Read signers, keys, CSRs (`generateIfMissing=false`), certs, HSM info/capabilities, validity report |
| 7 | `SIGNING_CERT_CREATE_CSR` | Allow | Allow | Deny | Create/edit signers, link/unlink tokens, generate HSM keypair & PKCS#10 CSR |
| 8 | `SIGNING_CERT_IMPORT` | Allow | Allow *(stage only)* | Deny | Import CA-signed cert PEM (`activateImmediately=true` requires `ROLE_ADMIN`) |
| 9 | `SIGNING_CERT_ACTIVATE` | Allow | Deny | Deny | Activate signer, key, or signing certificate for live OCSP signing |
| 10 | `SIGNING_CERT_DEACTIVATE` | Allow | Deny | Deny | Deactivate signer/key/cert (`THIS_NODE` or `ALL_NODES`) |
| 11 | `SIGNING_CERT_DELETE` | Allow | Deny | Deny | Delete inactive signer, key, or signing certificate |
| 12 | `SIGNING_CERT_VALIDITY_CHECK` | Allow | Allow | Deny | Trigger immediate validity check |
| 13 | `SIGNING_CERT_RENEW` | Allow | Allow | Deny | Generate renewal CSR for existing signing certificate |
| 14 | `CRYPTO_DEVICE_READ` | Allow | Allow | Allow | List providers, allowlisted dirs, live slots, devices |
| 15 | `CRYPTO_DEVICE_MANAGE` | Allow | Deny | Deny | CRUD providers/devices, init tokens/Vslots, runtime PIN unlock/lock, sync keys |
| 16 | `TRUSTED_CA_READ` | Allow | Allow | Allow | List mTLS Trusted CAs |
| 17 | `TRUSTED_CA_MANAGE` | Allow | Deny | Deny | Import, toggle, delete Trusted CAs (hot-reloads Tomcat truststore) |
| 18 | `USER_READ` | Allow | Deny | Deny | *(Reserved; user endpoints require `USER_MANAGE`)* |
| 19 | `USER_MANAGE` | Allow | Deny | Deny | User CRUD, password reset, soft-delete/GDPR anonymize, user mTLS cert bindings |

---

# 5. Authentication & Authorization Architecture

## 5.1 Three Ordered Stateless `SecurityFilterChain`s (`SecurityConfig.java:153-244`)

All chains enforce `SessionCreationPolicy.STATELESS`, disable CSRF and HTTP Basic (`httpBasic(AbstractHttpConfigurer::disable)`), and use a custom `StrictHttpFirewall` with `allowUrlEncodedSlash(true)` and `allowUrlEncodedPercent(true)` (`SecurityConfig.java:145-151`) to support RFC 6960 Appendix A.1.1 GET requests.

| Order | Chain Bean | Matcher | Policy & Headers | Auth Mechanisms |
|---|---|---|---|---|
| **1** | `ocspProtocolFilterChain` | `/ocsp`, `/ocsp/**`, `/actuator/health`, `/actuator/info` (+ `/actuator/prometheus` if port isolation disabled) | `permitAll()` | None (public OCSP protocol & health) |
| **2** | `authBoundaryFilterChain` | `/api/v1/auth/**` | `permitAll()`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin` | `ClientCertificateAuthFilter` + active mode filter (JWT) so `/me` & `/login` inspect credentials |
| **3** | `adminAndAppFilterChain` | Catch-all (`/**`) | Strict CSP (`default-src 'self'; script-src 'self'; ... frame-ancestors 'none'`). Permits `OPTIONS`, `/`, `/console/**`, `/docs/**`, `/api/v1/client/**`. Requires `authenticated()` for `/api/v1/admin/**`, `/v3/api-docs/**`, `/swagger-ui/**`, `anyRequest()`. | `ClientCertificateAuthFilter` + (`oauth2ResourceServer().jwt()` in `KEYCLOAK` mode **or** `LocalBearerTokenAuthFilter` in `SELF_MANAGEMENT` mode) |

## 5.2 Authentication Modes & Token Flows

1. **`KEYCLOAK` Mode** (`app.auth.mode=KEYCLOAK`, default in `application.yml:3`):
   - **Realm**: `incert` (`keycloak/realm-export.json:2-7`).
   - **Public Client**: `ocsp-console` (`publicClient: true`, Authorization Code + PKCE `S256`, `directAccessGrantsEnabled: false`, `implicitFlowEnabled: false`). Protocol mappers inject `groups` (`full.path=false`) and audience `aud: "ocsp-responder"` (`keycloak/realm-export.json:66-127`).
   - **Confidential Client**: `ocsp-user-sync` (`serviceAccountsEnabled: true`, `realm-management` roles — legacy sync artifact, currently unused by backend).
   - **Frontend Flow** (`LoginPage.js:66-171`): Generates 32-byte `code_verifier`, `S256` `code_challenge`, and 16-byte CSRF `state` in `sessionStorage`; exchanges `code` at Keycloak `/token`; validates Bearer token via `POST /api/v1/auth/login`; stores `ocsp_bearer_token` and `ocsp_id_token` in `localStorage`. Logout performs RP-initiated redirect to Keycloak `/logout` (`AuthContext.js:26-43`).
   - **Backend Validation** (`SecurityConfig.java:88-120`, `KeycloakJwtAuthenticationConverter.java:18-97`): `NimbusJwtDecoder` fetches JWKS from `keycloak.jwk-set-uri`, validates signature, `exp`/`nbf`, `iss == keycloak.issuer-uri`, and `aud` contains `ocsp-responder`. Roles are extracted from `realm_access.roles`, `resource_access.<clientId>.roles`, top-level `roles`, and exact `groups` mapping (`ocsp-administrators`→`ROLE_ADMIN`, `ocsp-agents`/`ocsp-operators`→`ROLE_AGENT`, `ocsp-auditors`→`ROLE_AUDITOR`).
   - **Token Refresh**: Not implemented in `ocsp-console`; expired tokens trigger a `401` Axios interceptor (`client.js:28-37`) that clears storage and redirects to `/login`.
2. **`SELF_MANAGEMENT` Mode** (`application-local.yml:43`, `docker-compose.yml:195`):
   - `AdminUserInitializer` seeds `ROLE_ADMIN`, `ROLE_AGENT`, `ROLE_AUDITOR` and bootstrap admin on `ApplicationReadyEvent` (`AdminUserInitializer.java:28-104`).
   - `POST /api/v1/auth/login` verifies BCrypt password via `DatabaseUserDetailsService` and issues an **HS256** JWT (`LocalJwtTokenService.java:26-138`, key = `SHA-256(app.auth.jwt.secret)`, `iss = incert-ocsp`, `exp = PT8H`). Validated by `LocalBearerTokenAuthFilter`.
3. **mTLS Client Certificate Authentication** (`security.tls.client-cert-auth-enabled=true`):
   - `TomcatNativeMtlsConfig` opens HTTPS port `8443` with `certificateVerification="optional"` (`WANT`) backed by hot-reloaded `trusted_cas` (`TomcatNativeMtlsConfig.java:40-128`).
   - `ClientCertificateAuthFilter` validates `jakarta.servlet.request.X509Certificate` via `UserCertificateService.authenticateByClientCertificate()` (checks `trustedCaService.isIssuedByTrustedCa(cert)`, active non-revoked `user_certificates` SHA-256 fingerprint, validity window, and enabled non-deleted user).
   - `POST /api/v1/auth/login/mtls` returns an HS256 JWT in `SELF_MANAGEMENT` mode; in `KEYCLOAK` mode (fixed in commit `fd21918`), it validates the cert and returns `authenticated: true, authType: "MTLS"` without issuing an unusable local HS256 JWT (`AuthenticationService.java:100-115`).
4. **Service-to-Service Authentication**:
   - KMS ↔ OCSP uses RabbitMQ credentials + **AMQPS mTLS** (`5671`, `client-keystore.p12` / `client-truststore.p12`, `verify_peer`, `fail_if_no_peer_cert=true`). No HTTP service-to-service API exists.

:::diagram 11-auth-rbac-security | Figure 5.1 — Authentication Modes (Keycloak PKCE S256, SELF_MANAGEMENT HS256, mTLS) & RBAC Zones

---

# 6. HSM, Crypto Devices, Tokens & Signer Lifecycle

## 6.1 PKCS#11 Integration Architecture (`ipkcs11wrapper`)

All HSM operations run through `Pkcs11Engine` (`signing/pkcs11/Pkcs11Engine.java:22-357`) and `XiPkiPkcs11Library` (`signing/pkcs11/XiPkiPkcs11Library.java:37-442`) backed by `org.xipki:ipkcs11wrapper:1.0.9`:
- **Allowlist Enforcement**: Every `libraryPath` and `libraryWrapperPath` is validated by `LibraryPathAllowlist` (`LibraryPathAllowlist.java:18-192`) against `hsm.allowed-library-dirs` (rejects `..`, relative paths, UNC paths, mixed slashes, null bytes).
- **Module Reference Counting**: `Pkcs11ModuleRegistry` calls `C_Initialize` once per shared library path and `C_Finalize` only when the last device closes (`Pkcs11EngineTest` verified).
- **Session Pooling & Key Caching**: `Pkcs11SessionPool` (`Pkcs11SessionPool.java:20-226`) maintains a bounded `ArrayBlockingQueue` of read-only sessions (default `poolSize=4`, 30s borrow timeout), logs in once (`C_Login`), immediately wipes the `char[]` PIN, retries once on `CKR_SESSION_HANDLE_INVALID`, and transitions the device to `LOCKED` without silent re-login on `CKR_USER_NOT_LOGGED_IN`. `Pkcs11Provider` caches private key handles and slot mechanisms (`C_GetMechanismList`/`C_GetMechanismInfo`) and supports RSA (`SHA{256,384,512}withRSA`, `RSAandMGF1`) and ECDSA (`SHA{256,384,512}withECDSA`) with optional `prehashInJvm`.
- **Supported HSM Backends**:
  1. **SoftHSM2 Primary (`ocsp-hsm`)**: Shared volume `/var/lib/softhsm/tokens` (`chmod 750`, UID `10001`), tokens `ocsp-signing` and `ocsp-signing-2`, library `/usr/lib/softhsm/libsofthsm2.so`.
  2. **SoftHSM2 Secondary (`ocsp-hsm-2`)**: Remote token `ocsp-signing-hsm2` exposed over Unix socket `/run/p11-kit/pkcs11` via `p11-kit server` (`hsm/init-hsm.sh:63-70`), consumed via `/usr/lib/pkcs11/p11-kit-client.so`.
  3. **Utimaco CryptoServer R3**: Overlay `docker-compose.utimaco.yml` mounts `/opt/utimaco` (`libcs_pkcs11_R3.so`, `cs_pkcs11_R3.cfg`, `libpkcs11wrapper.so`) with `CS_PKCS11_R3_CFG` env var (`utimaco/cs_pkcs11_R3.cfg:1-32`). *(Constraint: `XiPkiPkcs11Library:63-66` permits only one JNI wrapper path per JVM.)*

## 6.2 Pattern 2 Zero-PIN Device Lifecycle & EJBCA Signer Rollover

- **Zero-PIN at Rest**: `DatabaseCryptoProviderLoader` registers enabled `crypto_devices` in `LOCKED` state at startup. `CryptoDevicesHealthIndicator` reports `UP` for both `ACTIVE` and `LOCKED` (only `ERROR` reports `DOWN`), while `GET /ocsp/health` gates traffic (`503`) until an admin unlocks a device with `POST /api/v1/admin/crypto-devices/{deviceId}/activate`.
- **Minimal Token Touch Policy** (`OcspSignerManagementService.java:58-1503`): The HSM token is touched ONLY during `generateCsr` (`C_GenerateKeyPair` + CSR signing) and live `/ocsp` signing. UI reads and certificate imports verify the certificate SPKI against `ocsp_keys.public_key_pem` in SQL (works even while the HSM token is `LOCKED`).
- **Zero-Downtime Key Rollover**: On an `ACTIVE` signer, `POST /signers/{id}/csr` stages a fresh `OcspKeyEntity` (`CSR_PENDING`) without disrupting signing; `POST /signers/{id}/keys/{keyId}/cert` imports the CA-signed cert (`READY`, validating expiry, RFC 6960 §2.6 EKU/CA, SPKI match, and logging a warning if `id-pkix-ocsp-nocheck` is absent); `PUT /signers/{id}/keys/{keyId}/activate` (`ROLE_ADMIN`) atomically activates the new key, supersedes the prior key on the same `(signer, token)`, updates `MultiProviderOcspSigner` via `AFTER_COMMIT` event, and broadcasts `SIGNER_SYNC` via RabbitMQ fanout.
- **Expiry Monitoring & Renewal**: `SigningCertificateValidityService` runs on `ApplicationReadyEvent` and daily at `00:00` (`ocsp.jobs.signing-cert-validity.cron`), flagging certificates `EXPIRED` or `EXPIRING_SOON` (`<= 3` days) with `[SIGNING-CERT-ALERT]` logs and supporting renewal CSR generation (`POST /signing-certificates/{id}/renew-request`).

:::diagram 06-signer-model-topology | Figure 6.1 — The 4-Column EJBCA Signer Model: Signer → Crypto Tokens → HSM Keys → Certificates

:::diagram 07-signer-device-lifecycle | Figure 6.2 — OCSP Signer Lifecycle & Pattern 2 Zero-PIN Crypto Device State Machines

:::diagram 08-zero-downtime-rollover | Figure 6.3 — Zero-Downtime Key Rollover Timeline & Scoped Deactivation (THIS_NODE vs ALL_NODES)

---

# 7. Best-Match Signer Selection Algorithm

## 7.1 Exact Specification from Source Code

The Best-Match Signer algorithm spans two collaborating classes:
- **`MultiProviderOcspSigner.selectSigner(CertificateID certId)`** (`signing/hsm/MultiProviderOcspSigner.java:257-303`)
- **`CaSignerMatcher.selectBest(List<MatchedSigner<T>> candidates, CertificateID certId)`** (`signing/hsm/CaSignerMatcher.java:91-149`)

### Inputs
1. `primaryCertId`: First `CertificateID` of the incoming `OCSPReq` (after `OcspResponderService.java:258-266` verifies all `CertID`s in a multi-CertID batch share identical `issuerNameHash` and `issuerKeyHash`).
2. `registeredSigners`: In-memory immutable snapshot built by `SigningCertificateService.buildRegisteredSignerSnapshot()` (`SigningCertificateService.java:512-561`) from `repository.findAllByActiveTrueOrderByActivatedAtDesc()`, pre-filtering expired rows (`notAfter < now`) and computing `preferred` (`true` when `c.providerId == signer.tokens[0].deviceId`, or `c.isActive()` for legacy standalone certs).

### Supported CertID Hash Algorithms (`CaSignerMatcher.java:233-239`)
- `SHA-1` (`1.3.14.3.2.26`), `SHA-256` (`2.16.840.1.101.3.4.2.1`), `SHA-384` (`...2.2`), `SHA-512` (`...2.3`).
- Any unsupported hash OID returns `Optional.empty()` → `UnauthorizedIssuerException` → unsigned `UNAUTHORIZED (6)`.

### Two-Pass Unlock-Aware Orchestration (`MultiProviderOcspSigner.java:257-303`)
1. **Empty Registry Guard**: If `registeredSigners.isEmpty()`, throw `SignerNotConfiguredException` → `TRY_LATER (3)`.
2. **Pass 1 (Unlocked Only)**: Filter `registeredSigners` to candidates with `isAnyProviderUnlocked(ref) == true` (at least one provider in `ref.providerIds()` is `ACTIVE`/`healthy`). Invoke `CaSignerMatcher.selectBest(unlocked, certId)`.
3. **Pass 2 (Locked Fallback)**: If Pass 1 returns empty, invoke `CaSignerMatcher.selectBest(registeredSigners, certId)` across **all** signers (including locked ones).
   - If Pass 2 finds a match on a locked device, `resolveFailoverProvider` returns the primary locked provider and `createContentSigner` throws `DeviceLockedException` → `TRY_LATER (3)` (preventing a false `UNAUTHORIZED` during HSM maintenance/restart).
   - If Pass 2 also returns empty → throw `UnauthorizedIssuerException` → unsigned `UNAUTHORIZED (6)` without touching any HSM.
4. **HA Failover & SHA-1 Hash Bridge**: `resolveFailoverProvider(ref.providerIds())` (`L367-384`) selects the first `ACTIVE`/`healthy` provider in priority order. `CaSignerMatcher.computeSha1IssuerHashes(matched)` (`L210-231`) computes 20-byte SHA-1 `(issuerNameHash, issuerKeyHash)` so SHA-256/384/512 CertIDs can fall back to SHA-1-indexed `revocation_status` rows.

### Candidate Scoring, Priority Rules & Tie-Break (`CaSignerMatcher.java:106-148`)

| Match Case | RFC 6960 Basis | Exact Code Condition | Base Score | + `preferred` Bonus | Final Score |
|---|---|---|---|---|---|
| **Validity Gate** | §4.2.2.2 | `now < notBefore \|\| now > notAfter` | *Skipped* | — | *Excluded* |
| **Case 1 — Direct Issuing CA** | §4.2.2.2 (1) | `digest(subjectPublicKeyBits) == reqIssuerKeyHash` **AND** `digest(subjectEncoded) == reqIssuerNameHash` | `4` | `+1` | **`5`** (pref) / **`4`** |
| **Case 2a — Delegated Signer (SHA-1 + AKI)** | §2.6 / §4.2.2.2 (2) | `hasOcspSigningEku == true` **AND** `hashAlg == SHA-1` **AND** `AKI != null`: rejects if `AKI != reqIssuerKeyHash`; matches if `digest(issuerEncoded) == reqIssuerNameHash` | `3` | `+1` | **`4`** (pref) / **`3`** |
| **Case 2b — Delegated Signer (No AKI or SHA-256/384/512)** | §2.6 / §4.2.2.2 (2) | `hasOcspSigningEku == true` **AND** (`AKI == null` **OR** `hashAlg != SHA-1`): matches if `digest(issuerEncoded) == reqIssuerNameHash` | `1` | `+1` | **`2`** (pref) / **`1`** |
| **No Match** | §2.3 | None of the above | `0` | — | *Excluded* |

**Tie-Break Rule (`CaSignerMatcher.java:143`)**: Strict `if (score > bestScore)`. Because candidates are ordered by `activatedAt DESC`, on equal scores the **most recently activated** active certificate wins.

:::landscape
## 7.2 Best-Match Signer Decision Flowchart

:::diagram 09-best-match-signer-flowchart | Figure 7.1 — Exact Best-Match Signer Algorithm (MultiProviderOcspSigner Two-Pass + CaSignerMatcher Scoring)
:::endlandscape

## 7.3 Five Worked Examples

| # | Scenario & Inputs | Pass & Scoring Trace | Winner & Outcome |
|---|---|---|---|
| **Ex 1** | **Direct Issuing CA vs Delegated Signer (SHA-1)**: Request for CA-A (`SHA-1`). Active unlocked signers: `S1` (Direct CA-A, `preferred=true`), `S2` (Delegated CA-A w/ AKI, `preferred=true`). | Pass 1 evaluates both: `S1` matches Case 1 → `4 + 1 = 5`; `S2` matches Case 2a → `3 + 1 = 4`. | **`S1` wins (`5 > 4`)**. Signs `BasicOCSPResponse` (`SUCCESSFUL`). |
| **Ex 2** | **Multi-CA Routing (CA-A vs CA-B)**: Request for CA-B (`SHA-1`). Active unlocked signers: `S_A` (Delegated CA-A, HSM-1), `S_B` (Delegated CA-B w/ AKI, HSM-2). | Pass 1: `S_A` fails AKI & issuer DN (`score=0`); `S_B` matches Case 2a (`score=3` or `4`). | **`S_B` wins** on HSM-2. Multi-CA isolation preserved. |
| **Ex 3** | **SHA-256 CertID with Delegated Signer**: Request for CA-A using `SHA-256` `CertID`. Active unlocked signer `S_A` (Delegated CA-A, SHA-1 AKI). | Pass 1: `hasSha1Aki` is `false` (non-SHA-1); matches Case 2b (`digest_SHA256(issuerEncoded) == reqIssuerNameHash`) → `score = 1 (+1 if preferred)`. `computeSha1IssuerHashes` derives 20B SHA-1 hashes for DB fallback. | **`S_A` wins (`1`/`2`)**. `CertificateStatusService` queries SHA-256 columns, falls back to derived SHA-1 hashes. |
| **Ex 4** | **Primary Token Locked → Failover or `TRY_LATER`**: Request for CA-A. `S_A1` on `softhsm-primary` (`LOCKED`), `S_A2` on `hsm-2-primary` (`ACTIVE`). | Pass 1 filters to unlocked (`S_A2`) → matches `S_A2` → signs via `hsm-2-primary`. If `hsm-2-primary` is *also* `LOCKED`, Pass 1 is empty → Pass 2 matches `S_A1` → `createContentSigner` throws `DeviceLockedException`. | **Failover signs cleanly** when 1 HSM is unlocked; returns **`TRY_LATER (3)`** (never false `UNAUTHORIZED`) when all HSMs are locked. |
| **Ex 5** | **Tie-Break Edge Case (`4 == 4`)**: Request for CA-A (`SHA-1`). Active unlocked signers ordered `activatedAt DESC`: `S_del` (Delegated w/ AKI, `preferred=true`, activated today) before `S_ca` (Direct CA, `preferred=false`, activated yesterday). | Pass 1: `S_del` scores `3 + 1 = 4` (`bestScore=4`); `S_ca` scores `4 + 0 = 4`. Strict `score > bestScore` (`4 > 4` is `false`). | **`S_del` wins by recency** (`activatedAt DESC`). Documented in Section 13 as a subtle priority edge case. |

---

# 8. Database Architecture

## 8.1 Dual-Vendor Flyway Strategy

Spring Boot Flyway uses `locations: classpath:db/migration/{vendor}` (`application.yml:59-64`), resolving cleanly to:
- **MariaDB 10.11**: `ocsp-responder/src/main/resources/db/migration/mariadb/V1__baseline_schema.sql` (304 lines) + `V2__seed_data.sql`
- **PostgreSQL 16**: `ocsp-responder/src/main/resources/db/migration/postgresql/V1__baseline_schema.sql` (282 lines) + `V2__seed_data.sql`

Hibernate runs with `ddl-auto: validate` and `open-in-view: false` (`application.yml:54-56`).

:::landscape
## 8.2 Entity-Relationship Diagram (All 17 Tables)

:::diagram 12-database-er-architecture | Figure 8.1 — Complete 17-Table Dual-Vendor Database Architecture (Grouped by Domain)
:::endlandscape

## 8.3 Table-by-Table Reference (17 Tables)

| # | Table | `@Entity` / Status | Primary Key | Purpose & Key Constraints |
|---|---|---|---|---|
| 1 | `revocation_status` | `RevocationStatus` | `id` (BIGINT) | Replicated certificate revocation state. UQ `uq_cert_id (issuer_name_hash, issuer_key_hash, serial_number)`, UQ `source_event_id`. Stores SHA-1 (20B) & SHA-256 (32B) issuer hashes, `status`, `revocation_time`, `revocation_reason`, monotonic `sequence`. |
| 2 | `inbox_event` | `InboxEvent` | `event_id` (VARCHAR 64) | Transactional RabbitMQ inbox idempotency & audit log (`RECEIVED`, `PROCESSED`, `DUPLICATE`, `SKIPPED`, `FAILED`), `delivery_tag`, `consumer_queue`, `redelivered`, `error_message`. |
| 3 | `reconciliation_manifest_state` | `ReconciliationManifestState` | `id` (TINYINT/SMALLINT = 1) | Cluster-shared singleton holding latest KMS `OutboxManifestEvent` summary counts and `manifest_json`. |
| 4 | `signing_certificates` | `SigningCertificate` | `id` (BIGINT) | Registry of X.509 OCSP signing certificates (`alias` UQ, `provider_id`, `key_label`, `certificate_pem`, `not_before`/`not_after`, `signature_algorithm`, `active`, `activated_at`). |
| 5 | `crypto_providers` | `CryptoProviderEntity` | `id` (BIGINT) | PKCS#11 vendor driver definitions (`code` UQ, `wrapper_type='PKCS11J'`, `library_path`, `library_wrapper_path`, `enabled`). Seeded with `softhsm2` & `p11kit-hsm2`. |
| 6 | `crypto_devices` | `CryptoDeviceEntity` | `id` (BIGINT) | Zero-PIN HSM slot/token records (`device_id` UQ, FK `provider_id -> crypto_providers`, `token_label`, `slot_id`, `pool_size`, `prehash_in_jvm`, `is_default`, `enabled`). Seeded with `softhsm-primary`, `softhsm-secondary`, `hsm-2-primary`. |
| 7 | `ocsp_signers` | `OcspSignerEntity` | `id` (BIGINT) | First-class OCSP Signer aggregate (`code` UQ, `status`, `subject_dn`, `key_id`, `key_label`, `key_algorithm`, `key_size`, `signature_algorithm`, `prehash_in_jvm`, `csr_pem`, `certificate_pem`, `signing_certificate_id`, `active`). |
| 8 | `ocsp_signer_tokens` | `OcspSignerTokenEntity` | `id` (BIGINT) | Ordered M:N binding between `ocsp_signers` and `crypto_devices` (`priority_order`, `role`). UQ `(signer_id, token_device_id)`, FKs `ON DELETE CASCADE`. |
| 9 | `ocsp_keys` | `OcspKeyEntity` | `id` (BIGINT) | Persisted HSM key metadata (`key_label` UQ, `cka_id_hex`, FKs `token_device_id`, `signer_id` `ON DELETE SET NULL`, `public_key_pem`, `public_key_sha1`, `csr_pem`, `certificate_pem`, `active`). Enables zero-HSM-touch cert import & rollover. |
| 10 | `users` | `UserEntity` | `id` (CHAR/VARCHAR 36) | Local / mTLS user accounts (`username` UQ, `external_id` UQ, `auth_source`, `password_hash`, `enabled`, `tenant_id`, soft-delete `deleted_at`, `preferences_json`). |
| 11 | `roles` | `RoleEntity` | `id` (BIGINT) | RBAC roles (`name` UQ). Seeded with `ROLE_ADMIN`, `ROLE_AGENT`, `ROLE_AUDITOR`. |
| 12 | `user_roles` | `@JoinTable` | `(user_id, role_id)` | Join table linking `users` and `roles` (`ON DELETE CASCADE`). |
| 13 | `user_certificates` | `UserCertificateEntity` | `id` (CHAR/VARCHAR 36) | User-assigned X.509 mTLS client certificates (FK `user_id -> users ON DELETE CASCADE`, `fingerprint_sha256` UQ, `certificate_pem` `TEXT`, `revoked`). |
| 14 | `trusted_cas` | `TrustedCaEntity` | `id` (CHAR/VARCHAR 36) | Hot-reloaded mTLS trust anchors (`alias` UQ, `fingerprint_sha256` UQ, `certificate_pem` `TEXT`, `enabled`). |
| 15 | `cert_event_audit` | *(Unmapped Legacy)* | `event_id` (VARCHAR 64) | Legacy event audit table present in `V1` with zero Java references. |
| 16 | `ocsp_signing_cert` | *(Unmapped Legacy)* | `id` (BIGINT) | Legacy signing cert table present in `V1` with zero Java references. |
| 17 | `identity_outbox` | *(Unmapped Legacy)* | `id` (CHAR/VARCHAR 36) | Legacy Keycloak user-sync outbox table present in `V1` with zero Java references. |

## 8.4 MariaDB vs PostgreSQL Schema Differences

| Aspect | MariaDB 10.11 (`mariadb/V1`) | PostgreSQL 16 (`postgresql/V1`) |
|---|---|---|
| UUID Columns | `CHAR(36)` | `VARCHAR(36)` (matches Hibernate `String` `ddl-auto: validate`) |
| Binary Columns | `BINARY(20)`, `BINARY(32)`, `VARBINARY(64)` | `BYTEA` |
| Timestamps | `DATETIME(3)` / `DATETIME(6)` + `ON UPDATE CURRENT_TIMESTAMP` | `TIMESTAMPTZ` (relies on JPA `@PreUpdate`) |
| Booleans / Small Ints | `TINYINT(1)` / `TINYINT` | `BOOLEAN` / `SMALLINT` |
| Auto-Increment | `BIGINT AUTO_INCREMENT` | `BIGINT GENERATED BY DEFAULT AS IDENTITY` |
| Secondary FK Indexes | Explicit indexes on `user_roles(role_id)`, `crypto_devices(provider_id)`, `ocsp_keys(token_device_id, signer_id)`, `ocsp_signer_tokens(token_device_id)` | Omitted in `V1` (recommended to add in V3) |

---

# 9. Complete REST & OCSP API Reference (79 Endpoints)

## 9.1 Public OCSP Protocol & Client Endpoints (6 Endpoints)

| Method | Path | Required Role / Policy | Input | Output / Errors | Source |
|---|---|---|---|---|---|
| `POST` | `/ocsp` | Public (Chain 1) | DER `application/ocsp-request` (`<=10KB`) | DER `application/ocsp-response` (`X-OCSP-Node`); `MALFORMED`/`TRY_LATER`/`UNAUTHORIZED`/`INTERNAL_ERROR` | `OcspResponderController:48` |
| `GET` | `/ocsp/health` | Public (Chain 1) | None | `200` `OcspReadinessStatus` (`READY`) or `503` (`HSM_DEVICE_LOCKED`/`NO_ACTIVE_CERT`) | `OcspResponderController:64` |
| `GET` | `/ocsp/**` | Public (Chain 1) | URL-encoded Base64/Base64URL DER path | DER `application/ocsp-response`; `400` on invalid Base64 or `..` | `OcspResponderController:84` |
| `POST` | `/api/v1/client/check` | Public (custom URL: `ROLE_ADMIN` + SSRF check) | `OcspCheckRequest` (single or `serialHexes`, `POST`/`GET`, `includeNonce`) | `200` `OcspCheckResult`; `403` non-admin custom URL; `400` SSRF/loopback | `OcspClientController:41` |
| `GET` | `/api/v1/client/info` | Public (Chain 3) | None | `200` service metadata & RFC 6960 / RFC 9654 compliance list | `OcspClientController:108` |
| `GET` | `/api/v1/client/presets` | Public (Chain 3) | None | `200` sample test serial presets | `OcspClientController:125` |

## 9.2 Authentication Endpoints (4 Endpoints)

| Method | Path | Required Role / Policy | Input | Output / Errors | Source |
|---|---|---|---|---|---|
| `GET` | `/api/v1/auth/config` | Public (Chain 2) | None | `200` `{ authMode, tlsEnabled, clientCertAuthEnabled, keycloak }` | `AuthController:40` |
| `GET` | `/api/v1/auth/me` | Public (returns `401` if unauth) | Bearer JWT or mTLS cert | `200` `InternalPrincipal` summary; `401` | `AuthController:51` |
| `POST` | `/api/v1/auth/login` | Public (Chain 2) | `{ username, password }` or Bearer JWT | `200` `{ authenticated, accessToken?, roles, authMode }`; `401` | `AuthController:69` |
| `POST` | `/api/v1/auth/login/mtls` | Public (Chain 2) | Tomcat X.509 client cert | `200` `{ authenticated, authType: "MTLS", accessToken? }`; `401` | `AuthController:95` |

## 9.3 Dashboard, Status, Inbox & Reconciliation Endpoints (9 Endpoints)

| Method | Path | Required Permission | Input | Output / Errors | Source |
|---|---|---|---|---|---|
| `GET` | `/api/v1/admin/dashboard` (+ `/stats`) | `DASHBOARD_READ` | None | `200` cert counts, RPS, latency, error rate, signing expiry, recon health | `AdminDashboardController:76` |
| `GET` | `/api/v1/admin/health` | `DASHBOARD_READ` | None | `200` signer type & days-left health | `AdminDashboardController:118` |
| `GET` | `/api/v1/admin/cert-check/{serialHex}` | `CERT_CHECK_READ` | Path `serialHex` | `200` `CertStatusResponse` (`GOOD`/`REVOKED`/`UNKNOWN` + diagnostics) | `CertCheckController:53` |
| `GET` | `/api/v1/admin/revocations` (+ `/revocation-feed`) | `REVOCATION_READ` | `?page&size` | `200` paginated revoked certificates | `RevocationFeedController:42` |
| `GET` | `/api/v1/admin/certificates` | `INBOX_READ` | `?page&size` | `200` paginated `revocation_status` rows | `InboxAdminController:46` |
| `GET` | `/api/v1/admin/inbox` | `INBOX_READ` | `?page&size&serial` | `200` paginated `inbox_event` audit log | `InboxAdminController:83` |
| `GET` | `/api/v1/admin/inbox/stats` | `INBOX_READ` | None | `200` counts by `processing_status` | `InboxAdminController:120` |
| `GET` | `/api/v1/admin/reconciliation/verify` | `INBOX_READ` | None | `200` Outbox↔Inbox↔DB parity report | `InboxAdminController:144` |
| `POST` | `/api/v1/admin/reconciliation/replay` | `INBOX_REPLAY` | Optional body | `200` replay command dispatch summary | `InboxAdminController:156` |

## 9.4 HSM Crypto Providers & Devices Endpoints (14 Endpoints)

| Method | Path | Required Permission | Input | Output / Errors | Source |
|---|---|---|---|---|---|
| `GET` | `/api/v1/admin/crypto-providers` | `CRYPTO_DEVICE_READ` | None | `200` `List<CryptoProviderDto>` | `CryptoDeviceController:42` |
| `GET` | `/api/v1/admin/crypto-providers/allowed-dirs` | `CRYPTO_DEVICE_READ` | None | `200` `List<String>` allowlist directories | `CryptoDeviceController:49` |
| `GET` | `/api/v1/admin/crypto-providers/{id}/slots` | `CRYPTO_DEVICE_READ` | Path `id` | `200` `List<CryptoSlotDto>` (PIN-less discovery) | `CryptoDeviceController:56` |
| `POST` | `/api/v1/admin/crypto-providers/{id}/tokens/initialize` | `CRYPTO_DEVICE_MANAGE` | `InitializeTokenRequest` (transient SO/User PIN) | `201` `InitializeTokenResponse`; `400` | `CryptoDeviceController:72` |
| `POST` | `/api/v1/admin/crypto-providers` | `CRYPTO_DEVICE_MANAGE` | `CryptoProviderRequest` | `201` `CryptoProviderDto`; `400` if path not allowlisted | `CryptoDeviceController:96` |
| `PUT` | `/api/v1/admin/crypto-providers/{id}` | `CRYPTO_DEVICE_MANAGE` | `CryptoProviderRequest` | `200` `CryptoProviderDto`; `400`/`404` | `CryptoDeviceController:107` |
| `DELETE` | `/api/v1/admin/crypto-providers/{id}` | `CRYPTO_DEVICE_MANAGE` | Path `id` | `204`; `400`/`409` if referenced by devices | `CryptoDeviceController:118` |
| `GET` | `/api/v1/admin/crypto-devices` | `CRYPTO_DEVICE_READ` | None | `200` `List<CryptoDeviceDto>` (live `LOCKED`/`ACTIVE`) | `CryptoDeviceController:134` |
| `POST` | `/api/v1/admin/crypto-devices` | `CRYPTO_DEVICE_MANAGE` | `CryptoDeviceRequest` | `201` `CryptoDeviceDto` (starts `LOCKED`) | `CryptoDeviceController:141` |
| `PUT` | `/api/v1/admin/crypto-devices/{id}` | `CRYPTO_DEVICE_MANAGE` | `CryptoDeviceRequest` | `200` `CryptoDeviceDto`; `400`/`404` | `CryptoDeviceController:152` |
| `DELETE` | `/api/v1/admin/crypto-devices/{id}` | `CRYPTO_DEVICE_MANAGE` | Path `id` | `204`; `400`/`409` if referenced by active cert | `CryptoDeviceController:163` |
| `POST` | `/api/v1/admin/crypto-devices/{deviceId}/activate` | `CRYPTO_DEVICE_MANAGE` | `ActivateCryptoDeviceRequest` (`pin`) | `200` `CryptoDeviceDto` (`ACTIVE`); `400` invalid PIN | `CryptoDeviceController:177` |
| `POST` | `/api/v1/admin/crypto-devices/{deviceId}/deactivate` | `CRYPTO_DEVICE_MANAGE` | `?scope=THIS_NODE\|ALL_NODES` | `200` `CryptoDeviceDto` (`LOCKED`) | `CryptoDeviceController:193` |
| `POST` | `/api/v1/admin/crypto-devices/{deviceId}/sync-keys` | `CRYPTO_DEVICE_MANAGE` | Path `deviceId` | `200` `List<OcspKeyDto>` | `CryptoDeviceController:206` |

## 9.5 OCSP Signers & Signing Certificates Endpoints (32 Endpoints)

| Method | Path | Required Permission | Input | Output / Errors | Source |
|---|---|---|---|---|---|
| `GET` | `/api/v1/admin/signers` (+ `/signer`) | `SIGNING_CERT_READ` | None | `200` `List<SignerDto>` (0 HSM calls) | `OcspSignerController:42` |
| `GET` | `/api/v1/admin/signers/keys` | `SIGNING_CERT_READ` | None | `200` `List<OcspKeyDto>` (0 HSM calls) | `OcspSignerController:49` |
| `GET` | `/api/v1/admin/signers/{id}` | `SIGNING_CERT_READ` | Path `id` | `200` `SignerDto`; `404` | `OcspSignerController:56` |
| `POST` | `/api/v1/admin/signers` | `SIGNING_CERT_CREATE_CSR` | `SignerRequest` | `201` `SignerDto`; `400` | `OcspSignerController:67` |
| `PUT` | `/api/v1/admin/signers/{id}` | `SIGNING_CERT_CREATE_CSR` | `SignerRequest` | `200` `SignerDto`; `400`/`404` | `OcspSignerController:78` |
| `DELETE` | `/api/v1/admin/signers/{id}` | `SIGNING_CERT_DELETE` | Path `id` | `204`; `400` if active | `OcspSignerController:93` |
| `POST` | `/api/v1/admin/signers/{id}/csr` | `SIGNING_CERT_CREATE_CSR` | `SignerCsrRequest` | `201` `SignerCsrResponse`; `400`/`404` | `OcspSignerController:107` |
| `GET` | `/api/v1/admin/signers/{id}/csr` | `SIGNING_CERT_READ` (`generateIfMissing=true`: `CREATE_CSR`) | `?generateIfMissing=false\|true` | `200` `SignerCsrResponse`; `403`/`404` | `OcspSignerController:124` |
| `GET` | `/api/v1/admin/signers/{id}/cert` | `SIGNING_CERT_READ` | Path `id` | `200` `SignerCertificateDto`; `404` | `OcspSignerController:150` |
| `POST` | `/api/v1/admin/signers/{id}/cert` | `SIGNING_CERT_IMPORT` (`activateImmediately`: `ADMIN`) | `SignerCertImportRequest` | `200` `SignerDto`; `400`/`403`/`404` | `OcspSignerController:164` |
| `POST` | `/api/v1/admin/signers/{id}/tokens/{deviceId}` | `SIGNING_CERT_CREATE_CSR` | Path `id`, `deviceId` | `200` `SignerDto` | `OcspSignerController:186` |
| `DELETE` | `/api/v1/admin/signers/{id}/tokens/{deviceId}` | `SIGNING_CERT_CREATE_CSR` | Path `id`, `deviceId` | `200` `SignerDto`; `400` if active key on token | `OcspSignerController:201` |
| `POST` | `/api/v1/admin/signers/{id}/keys/{keyId}/cert` | `SIGNING_CERT_IMPORT` (`activateImmediately`: `ADMIN`) | `SignerCertImportRequest` | `200` `SignerDto`; `400`/`403` | `OcspSignerController:214` |
| `PUT` | `/api/v1/admin/signers/{id}/keys/{keyId}/activate` | `SIGNING_CERT_ACTIVATE` | Path `id`, `keyId` | `200` `SignerDto`; `400` | `OcspSignerController:237` |
| `PUT` | `/api/v1/admin/signers/{id}/keys/{keyId}/deactivate` | `SIGNING_CERT_DEACTIVATE` | Path `id`, `keyId` | `200` `SignerDto`; `400` | `OcspSignerController:252` |
| `DELETE` | `/api/v1/admin/signers/{id}/keys/{keyId}` | `SIGNING_CERT_DELETE` | Path `id`, `keyId` | `204`; `400` if active | `OcspSignerController:267` |
| `PUT` | `/api/v1/admin/signers/{id}/activate` | `SIGNING_CERT_ACTIVATE` | Path `id` | `200` `SignerDto`; `400` | `OcspSignerController:281` |
| `PUT` | `/api/v1/admin/signers/{id}/deactivate` | `SIGNING_CERT_DEACTIVATE` | `?scope=ALL_NODES\|THIS_NODE` | `200` `SignerDto` | `OcspSignerController:294` |
| `GET` | `/api/v1/admin/signing-certificates` | `SIGNING_CERT_READ` | None | `200` `List<SigningCertificateDto>` | `SigningCertificateController:55` |
| `GET` | `/api/v1/admin/signing-certificates/active` | `SIGNING_CERT_READ` | None | `200` `SigningCertificateDto`; `404` | `SigningCertificateController:66` |
| `POST` | `/api/v1/admin/signing-certificates` | `SIGNING_CERT_IMPORT` (`activateImmediately`: `ADMIN`) | `AddSigningCertificateRequest` | `201` `SigningCertificateDto`; `400`/`403` | `SigningCertificateController:80` |
| `PUT` | `/api/v1/admin/signing-certificates/{id}/activate` | `SIGNING_CERT_ACTIVATE` | Path `id` | `200` `SigningCertificateDto`; `400` | `SigningCertificateController:103` |
| `PUT` | `/api/v1/admin/signing-certificates/{id}/deactivate` | `SIGNING_CERT_DEACTIVATE` | Path `id` | `200` `SigningCertificateDto`; `400` if last active | `SigningCertificateController:122` |
| `GET` | `/api/v1/admin/signing-certificates/hsm-info` | `SIGNING_CERT_READ` | None | `200` `HsmInfoDto` | `SigningCertificateController:136` |
| `GET` | `/api/v1/admin/signing-certificates/providers` | `SIGNING_CERT_READ` | None | `200` `List<ProviderDeviceInfo>` | `SigningCertificateController:143` |
| `GET` | `/api/v1/admin/signing-certificates/providers/{id}/capabilities` | `SIGNING_CERT_READ` | Path `id` | `200` `ProviderCapabilities` | `SigningCertificateController:151` |
| `POST` | `/api/v1/admin/signing-certificates/check-algorithm` | `SIGNING_CERT_READ` | `AlgorithmCheckRequest` | `200` `AlgorithmValidationResult` | `SigningCertificateController:164` |
| `POST` | `/api/v1/admin/signing-certificates/csr` | `SIGNING_CERT_CREATE_CSR` | `GenerateCsrRequest` | `201` `GenerateCsrResponse` | `SigningCertificateController:180` |
| `DELETE` | `/api/v1/admin/signing-certificates/{id}` | `SIGNING_CERT_DELETE` | Path `id` | `204`; `400` if active | `SigningCertificateController:198` |
| `GET` | `/api/v1/admin/signing-certificates/validity` | `SIGNING_CERT_READ` | None | `200` `SigningCertValidityReportDto` | `SigningCertificateController:215` |
| `POST` | `/api/v1/admin/signing-certificates/validity/check` | `SIGNING_CERT_VALIDITY_CHECK` | None | `200` `SigningCertValidityReportDto` | `SigningCertificateController:223` |
| `POST` | `/api/v1/admin/signing-certificates/{id}/renew-request` | `SIGNING_CERT_RENEW` | `RenewalCsrRequest` | `201` `GenerateCsrResponse` | `SigningCertificateController:233` |

## 9.6 Users & Trusted CAs Endpoints (14 Endpoints)

| Method | Path | Required Permission | Input | Output / Errors | Source |
|---|---|---|---|---|---|
| `GET` | `/api/v1/admin/users` | `USER_MANAGE` | None | `200` active non-deleted users | `UserManagementController:75` |
| `GET` | `/api/v1/admin/roles` | `USER_MANAGE` | None | `200` all RBAC roles | `UserManagementController:81` |
| `POST` | `/api/v1/admin/users` | `USER_MANAGE` | Create user DTO | `201`; `409` in `KEYCLOAK` mode | `UserManagementController:92` |
| `PUT` | `/api/v1/admin/users/{id}` | `USER_MANAGE` | Update user DTO | `200`; `409` in `KEYCLOAK` mode | `UserManagementController:105` |
| `PUT` | `/api/v1/admin/users/{id}/enabled` | `USER_MANAGE` | `{ enabled }` | `200`; `400` last-admin/self; `409` in `KEYCLOAK` | `UserManagementController:122` |
| `POST` | `/api/v1/admin/users/{id}/reset-password` | `USER_MANAGE` | `{ password }` | `200`; `409` in `KEYCLOAK` mode | `UserManagementController:139` |
| `DELETE` | `/api/v1/admin/users/{id}` | `USER_MANAGE` | `?anonymizeGdpr=false\|true` | `204`; `400` last-admin/self; `409` in `KEYCLOAK` | `UserManagementController:193` |
| `GET` | `/api/v1/admin/users/{id}/certificates` | `USER_MANAGE` | Path `id` | `200` user X.509 mTLS certs | `UserManagementController:155` |
| `POST` | `/api/v1/admin/users/{id}/certificates` | `USER_MANAGE` | `{ certificatePem }` | `201`; `400` if not issued by active Trusted CA | `UserManagementController:166` |
| `DELETE` | `/api/v1/admin/users/{id}/certificates/{certId}` | `USER_MANAGE` | Path `id`, `certId` | `204` | `UserManagementController:180` |
| `GET` | `/api/v1/admin/trusted-cas` | `TRUSTED_CA_READ` | None | `200` `List<TrustedCaDto>` | `TrustedCaController:36` |
| `POST` | `/api/v1/admin/trusted-cas` | `TRUSTED_CA_MANAGE` | `{ alias, certificatePem }` | `201` + hot-reload Tomcat truststore; `400` if `CA:FALSE` | `TrustedCaController:43` |
| `PUT` | `/api/v1/admin/trusted-cas/{id}/enabled` | `TRUSTED_CA_MANAGE` | `{ enabled }` | `200` + hot-reload Tomcat truststore | `TrustedCaController:57` |
| `DELETE` | `/api/v1/admin/trusted-cas/{id}` | `TRUSTED_CA_MANAGE` | Path `id` | `204` + hot-reload Tomcat truststore | `TrustedCaController:68` |

---

# 10. Complete Use Case Catalog (UC-01 through UC-33)

Every use case discovered in Phase 1 is documented below with actor, preconditions, main flow, alternative/error flows, sequence diagram reference, and source code citations.

## 10.1 Group 1 — OCSP Protocol & Verification (UC-01 to UC-05)

:::diagram 04-rfc6960-decision-flow | Figure 10.1 — RFC 6960 & RFC 9654 Request Processing Decision Flow & Error Status Codes (UC-01 to UC-05)

:::diagram 05-delegated-responder-trust | Figure 10.2 — Authorised (Delegated) Responder Trust Chain — RFC 6960 §2.6 & §4.2.2.2

| ID & Name | Actor & Preconditions | Main Flow | Alternative & Error Flows | Source Files |
|---|---|---|---|---|
| **UC-01: Query Certificate Status via OCSP POST** | **Actor**: External OCSP Client. **Pre**: Active unexpired signer + unlocked HSM device. | 1. Client sends `POST /ocsp` (`application/ocsp-request`, DER `<=10KB`). 2. `OcspResponderService.handle()` parses `OCSPReq`, validates 1..10 CertIDs, critical extensions, RFC 9654 nonce (1..128B), and same-CA batch rule. 3. `selectSigner(primaryCertId)` picks Best-Match Signer. 4. Looks up each CertID in `revocation_status` (SHA-1 or SHA-256 + SHA-1 fallback). 5. Signs fresh `BasicOCSPResponse` (`RespID=byName`, `producedAt=thisUpdate=now`, `nextUpdate=+24h`, echoes nonce) and returns `200 application/ocsp-response`. | Oversized/invalid DER, 0/>10 CertIDs, bad nonce, or unsupported critical ext → `MALFORMED_REQUEST (1)`; mixed-CA batch or unknown CA → `UNAUTHORIZED (6)`; no signer or HSM locked → `TRY_LATER (3)`; unexpected error → `INTERNAL_ERROR (2)`. | `OcspResponderController.java:48-54`, `OcspResponderService.java:185-381`, `CaSignerMatcher.java:91-149` |
| **UC-02: Query Certificate Status via OCSP GET** | **Actor**: External OCSP Client. **Pre**: Same as UC-01. | 1. Client sends `GET /ocsp/{url-encoded-base64-der}`. 2. `OcspResponderController` rejects blank/`..`, percent-decodes preserving `+`, strips CR/LF, decodes Base64URL or standard Base64. 3. Delegates to `OcspResponderService.handle(der)`. | Invalid Base64 or path traversal (`..`) → HTTP `400 Bad Request`; protocol errors return DER `OCSPResponse` status codes as in UC-01. | `OcspResponderController.java:84-159`, `SecurityConfig.java:145-151` |
| **UC-03: Check OCSP Responder LB Readiness** | **Actor**: Load Balancer / SRE. **Pre**: Service running. | 1. Caller sends `GET /ocsp/health`. 2. `checkReadiness()` verifies `signingCertDaysUntilExpiry() >= 0` and >=1 HSM provider `healthy()`. 3. Returns `200 OK` (`ocspReady=true`, `X-OCSP-Ready: true`). | No active cert, expired cert, or all HSMs `LOCKED`/`ERROR` → `503 SERVICE_UNAVAILABLE` (`ocspReady=false`) so LB drains traffic. | `OcspResponderController.java:64-72`, `OcspResponderService.java:100-182` |
| **UC-04: Interactive OCSP Verification & Diagnostics** | **Actor**: Public user (`/ocsp-client`) or Authenticated user (`/cert-checker`). **Pre**: Issuer CA PEM loaded or supplied. | 1. User supplies single serial/PEM or 1–10 serials (`serialHexes`), method (`POST`/`GET`), and nonce toggle. 2. `OcspClientService` builds SHA-1 CertIDs + 32-byte RFC 9654 CSPRNG nonce, sends request, verifies signature, RFC 6960 §4.2.2.2 authorization, nonce echo, and `thisUpdate`/`nextUpdate` freshness. 3. Returns per-CertID results, RFC checks, and `openssl ocsp` CLI command. | Non-admin custom `responderUrl` → `403` (auth) or overridden to default (anon); Admin custom URL resolving to loopback/private/link-local IP → `400` SSRF block; `UNKNOWN` runs 5-step diagnostics (SPKI vs raw key hash, DN encoding, decimal-vs-hex, DB sync). | `OcspClientController.java:41-103`, `OcspClientService.java:170-854`, `CertCheckerPage.js:1-690` |
| **UC-05: Direct Database Certificate Status Lookup** | **Actor**: Admin / Agent / Auditor. **Pre**: Authenticated with `CERT_CHECK_READ`. | 1. Caller invokes `GET /api/v1/admin/cert-check/{serialHex}` (or `/cert-checker` Tab 1). 2. `CertCheckController` canonicalizes hex serial and queries `revocation_status`. 3. Returns status, revocation time/reason, and sequence. | Missing serial → `UNKNOWN` with decimal-vs-hex mismatch hint if decimal equivalent exists. | `CertCheckController.java:53-103`, `CanonicalizeSerialHexUseCase.java` |

## 10.2 Group 2 — Authentication, Identity & Trust Management (UC-06 to UC-11)

:::diagram 10-uc-auth-trust-seq | Figure 10.2 — Sequence Diagram: User Administration & Hot-Reload mTLS Truststore (UC-09 to UC-11; see Figure 5.1 for UC-06 to UC-08)

| ID & Name | Actor & Preconditions | Main Flow | Alternative & Error Flows | Source Files |
|---|---|---|---|---|
| **UC-06: Authenticate via Keycloak OIDC (PKCE)** | **Actor**: Admin / Agent / Auditor. **Pre**: `app.auth.mode=KEYCLOAK`, Keycloak reachable. | 1. Console reads `/api/v1/auth/config`. 2. Generates 32B `code_verifier`, `S256` `code_challenge`, 16B `state`. 3. Redirects to Keycloak, validates `state`, exchanges `code` at `/token`, verifies Bearer token via `POST /api/v1/auth/login`. 4. Backend validates JWKS sig, `iss`, `aud=ocsp-responder`, maps roles/groups. | `state` mismatch → abort login; invalid/expired JWT or wrong `aud`/`iss` → `401`; logout triggers RP-initiated Keycloak `/logout`. | `LoginPage.js:66-171`, `SecurityConfig.java:88-120`, `KeycloakJwtAuthenticationConverter.java:18-97` |
| **UC-07: Authenticate via Self-Managed Credentials** | **Actor**: Admin / Agent / Auditor. **Pre**: `app.auth.mode=SELF_MANAGEMENT`, user exists & enabled. | 1. User submits username/password to `POST /api/v1/auth/login`. 2. `DatabaseUserDetailsService` loads user and verifies BCrypt hash. 3. `LocalJwtTokenService` issues 8h HS256 JWT (`iss=incert-ocsp`). | Invalid credentials, disabled or soft-deleted user → `401`; called in `KEYCLOAK` mode without Bearer token → `401`. | `AuthController.java:69-91`, `AuthenticationService.java:81-98`, `LocalJwtTokenService.java:26-138` |
| **UC-08: Authenticate via mTLS Client Certificate** | **Actor**: Admin / Agent / Auditor. **Pre**: `security.tls.client-cert-auth-enabled=true`, Tomcat `:8443`, user cert assigned & issued by active Trusted CA. | 1. Browser presents client cert during TLS handshake. 2. `ClientCertificateAuthFilter` / `POST /api/v1/auth/login/mtls` verifies issuer in `activeTrustedCas`, SHA-256 fingerprint in `user_certificates`, validity dates, and active user. 3. Issues HS256 JWT in `SELF_MANAGEMENT` mode (or direct per-request mTLS principal in `KEYCLOAK` mode). | Untrusted CA, revoked/expired cert, or disabled user → `401`. | `ClientCertificateAuthFilter.java:30-65`, `UserCertificateService.java:107-131`, `AuthenticationService.java:100-115` |
| **UC-09: Manage Local Users & Roles** | **Actor**: `ROLE_ADMIN`. **Pre**: `USER_MANAGE` permission. | 1. Admin lists/creates/updates/enables/resets password or deletes users on `/users` (`GET/POST/PUT/DELETE /api/v1/admin/users`). 2. `LocalIdentityService` validates patterns & persists BCrypt hash. 3. Delete performs soft-delete (`deleted_at`) or GDPR anonymization (`?anonymizeGdpr=true`). | Mutations in `KEYCLOAK` mode → `409 Conflict`; disabling/deleting self or last active `ROLE_ADMIN` → `400 Bad Request`. | `UserManagementController.java:75-210`, `LocalIdentityService.java:28-136`, `UserDomainSupport.java:25-139` |
| **UC-10: Assign & Revoke User mTLS Certificates** | **Actor**: `ROLE_ADMIN`. **Pre**: Target user exists; issuing CA is active in `trusted_cas`. | 1. Admin uploads/pastes X.509 PEM to `POST /api/v1/admin/users/{id}/certificates`. 2. Service validates `isIssuedByTrustedCa(cert)`, computes SHA-256 fingerprint, persists `user_certificates`. 3. Admin can unassign via `DELETE .../certificates/{certId}`. | Cert not signed by active Trusted CA or duplicate fingerprint → `400`. Works in both `KEYCLOAK` and `SELF_MANAGEMENT` modes. | `UserManagementController.java:155-190`, `UserCertificateService.java:40-105`, `UserManagementPage.js` |
| **UC-11: Manage Trusted CAs & Hot-Reload mTLS Truststore** | **Actor**: `ROLE_ADMIN`. **Pre**: Valid CA PEM (`BasicConstraints >= 0`). | 1. Admin imports (`POST`), toggles (`PUT .../enabled`), or deletes (`DELETE`) Trusted CA on `/trusted-cas`. 2. `TrustedCaService` persists change, updates `activeTrustedCas`, publishes `TrustedCasReloadedEvent`. 3. `TomcatNativeMtlsConfig` rebuilds in-memory `KeyStore` and calls `protocol.reloadSslHostConfigs()` with zero restart. | Non-CA cert (`CA:FALSE`), duplicate alias/fingerprint → `400`. | `TrustedCaController.java:36-77`, `TrustedCaService.java:57-172`, `TomcatNativeMtlsConfig.java:69-82` |

## 10.3 Group 3 — HSM Providers, Crypto Devices & Slots (UC-12 to UC-17)

:::diagram 11-uc-hsm-devices-seq | Figure 10.3 — Sequence Diagram: PKCS#11 Providers, Slots, Token Init & Runtime Unlock (UC-12 to UC-17)

| ID & Name | Actor & Preconditions | Main Flow | Alternative & Error Flows | Source Files |
|---|---|---|---|---|
| **UC-12: Register & Manage PKCS#11 Crypto Providers** | **Actor**: `ROLE_ADMIN`. **Pre**: Native `.so`/`.dll` inside `hsm.allowed-library-dirs`. | 1. Admin creates/updates/deletes vendor driver (`POST/PUT/DELETE /api/v1/admin/crypto-providers`). 2. `LibraryPathAllowlist` validates canonical path. 3. Persists `crypto_providers`. | Path outside allowlist, `..` traversal, or UNC path → `400`; deleting provider with linked devices → `400`/`409`. | `CryptoDeviceController.java:42-125`, `LibraryPathAllowlist.java:18-192` |
| **UC-13: Discover Live HSM Slots & Initialize Token / Vslot** | **Actor**: `ROLE_ADMIN` (read slots: `CRYPTO_DEVICE_READ`; init: `CRYPTO_DEVICE_MANAGE`). | 1. `GET /crypto-providers/{id}/slots` calls PIN-less `Pkcs11Engine.discoverSlots` (`C_GetSlotList(true)` + `C_GetTokenInfo`). 2. `POST .../tokens/initialize` runs `C_InitToken` + SO `C_Login` + `C_InitPIN`, handles SoftHSM2 slot reassignment, wipes SO/User PINs in `finally`, optionally registers device. | Invalid SO PIN or PKCS#11 error → `400`, PIN arrays always wiped. | `CryptoDeviceController.java:56-90`, `Pkcs11Engine.java:210-350`, `CryptoDevicesPage.js` |
| **UC-14: Register & Configure HSM Crypto Devices** | **Actor**: `ROLE_ADMIN`. **Pre**: Enabled `CryptoProviderEntity`. | 1. Admin registers slot/token (`POST /crypto-devices`) with `tokenLabel`/`slotId`, `poolSize`, `prehashInJvm`. 2. Persists `crypto_devices` (zero PIN columns) and registers adapter in `PkcsProviders` in `LOCKED` state. | Duplicate `deviceId` → `400`; deleting/renaming device referenced by active `SigningCertificate` → blocked (`400`). | `CryptoDeviceController.java:134-170`, `CryptoDeviceService.java:220-390` |
| **UC-15: Runtime Unlock (Activate) & Lock (Deactivate) HSM Device** | **Actor**: `ROLE_ADMIN`. **Pre**: Registered `crypto_device`. | 1. Admin submits transient PIN to `POST /crypto-devices/{deviceId}/activate`. 2. `Pkcs11jCryptoProviderAdapter` opens session pool, calls `C_Login`, wipes PIN, transitions to `ACTIVE`. 3. `POST .../deactivate?scope=THIS_NODE\|ALL_NODES` calls `C_Logout` (`LOCKED`); `ALL_NODES` also sets `enabled=false` and broadcasts `TOKEN_DEACTIVATE` over RabbitMQ. | Wrong PIN (`CKR_PIN_INCORRECT`) → `400` (remains `LOCKED`); `CKR_USER_NOT_LOGGED_IN` during signing auto-locks without silent re-login. | `CryptoDeviceController.java:177-202`, `Pkcs11jCryptoProviderAdapter.java:90-220`, `CryptoDeviceService.java:420-520` |
| **UC-16: Sync Pre-Existing HSM Keys** | **Actor**: `ROLE_ADMIN`. **Pre**: Target device `ACTIVE`. | 1. Caller invokes `POST /api/v1/admin/crypto-devices/{deviceId}/sync-keys`. 2. Enumerates token key objects via PKCS#11 and upserts metadata into `ocsp_keys`. | Device `LOCKED` → `400`. *(API-only; unused in current UI.)* | `CryptoDeviceController.java:206-215`, `CryptoDeviceService.java:530-620` |
| **UC-17: Introspect HSM Capabilities & Check Algorithm Support** | **Actor**: Admin / Agent / Auditor (`SIGNING_CERT_READ`). **Pre**: Device `ACTIVE`. | 1. `GET /signing-certificates/providers/{id}/capabilities` queries `C_GetMechanismList`/`C_GetMechanismInfo`. 2. `POST /signing-certificates/check-algorithm` pre-validates `(keyAlgorithm, keySize, signatureAlgorithm, prehashInJvm)`. | Device `LOCKED` or unsupported mechanism → returns structured incompatibility reasons before CSR/activation. | `SigningCertificateController.java:151-175`, `Pkcs11Provider.java:320-450` |

## 10.4 Group 4 — OCSP Signers, Key Lifecycle & Signing Certificates (UC-18 to UC-23)

:::diagram 12-uc-signer-rollover-seq | Figure 10.4 — Sequence Diagram: Signer Creation, CSR, Zero-HSM Cert Import & Zero-Downtime Rollover (UC-18 to UC-23)

| ID & Name | Actor & Preconditions | Main Flow | Alternative & Error Flows | Source Files |
|---|---|---|---|---|
| **UC-18: Create, Update & Delete OCSP Signers & Token Bindings** | **Actor**: Agent/Admin (`CREATE_CSR`; delete: `ROLE_ADMIN`). **Pre**: Valid crypto devices. | 1. Create/edit `OcspSignerEntity` (`POST/PUT /signers`) with ordered `ocsp_signer_tokens`. 2. Link/unlink individual tokens (`POST/DELETE /signers/{id}/tokens/{deviceId}`). 3. Inspect interactive 4-column SVG topology graph on `/signers/:id`. | Attaching pre-existing foreign keys → rejected (exclusive key isolation); deleting active signer or unlinking token with active key → `400`. | `OcspSignerController.java:42-102,186-206`, `OcspSignerManagementService.java:80-290`, `SignerDetailPage.js` |
| **UC-19: Generate HSM Keypair & PKCS#10 CSR** | **Actor**: Agent / Admin (`SIGNING_CERT_CREATE_CSR`). **Pre**: Bound HSM token `ACTIVE`. | 1. Caller sends `POST /signers/{id}/csr` (or `GET .../csr?generateIfMissing=true` — now strictly gated by `canCreateCsr` in commit `fd21918`). 2. HSM generates RSA/EC keypair (`C_GenerateKeyPair`) and signs PKCS#10 CSR. 3. Persists `OcspKeyEntity` (`CSR_PENDING`, `public_key_pem`, `csr_pem`). On an `ACTIVE` signer, stages next key without disrupting live traffic. | Auditor calling `GET .../csr?generateIfMissing=true` → `403`; token `LOCKED` or unsupported algorithm → `400`. | `OcspSignerController.java:107-147`, `OcspSignerManagementService.java:320-470` |
| **UC-20: Import CA-Signed OCSP Signing Certificate** | **Actor**: Agent (stage only) or Admin (`activateImmediately=true`). **Pre**: Matching `ocsp_keys` row exists. | 1. Caller posts PEM to `POST /signers/{id}/cert`, `POST /signers/{id}/keys/{keyId}/cert`, or `POST /signing-certificates`. 2. Validates non-expired `notAfter`, RFC 6960 §2.6 (`id-kp-OCSPSigning` EKU or `CA:TRUE`), logs warning if `id-pkix-ocsp-nocheck` missing, matches SPKI against `ocsp_keys.public_key_pem` (**0 HSM calls**, works while token `LOCKED`). 3. Marks key `READY`. | Expired cert, missing EKU/CA, or SPKI mismatch → `400`; Agent passing `activateImmediately=true` → `403`. | `OcspSignerController.java:164-230`, `SigningCertificateService.java:138-279`, `OcspSignerManagementService.java:519-596` |
| **UC-21: Activate & Deactivate Signer / Signing Key (Rollover)** | **Actor**: `ROLE_ADMIN` (`SIGNING_CERT_ACTIVATE`/`DEACTIVATE`). **Pre**: Cert imported & non-expired. | 1. `PUT /signers/{id}/keys/{keyId}/activate` (or `/signers/{id}/activate`) atomically activates target key, supersedes prior active key on same `(signer, token)`, refreshes `MultiProviderOcspSigner` on `AFTER_COMMIT`, and broadcasts `SIGNER_SYNC`. 2. `PUT .../deactivate?scope=ALL_NODES\|THIS_NODE` pauses cluster-wide or locally (multi-key `THIS_NODE` atomic exclusion fixed in commit `fd21918`). | Expired cert or incompatible HSM mechanism → `400`; deactivating last remaining active `SigningCertificate` → blocked (`400`). | `OcspSignerController.java:237-306`, `OcspSignerManagementService.java:605-689,1043-1096`, `SigningCertificateService.java:295-490` |
| **UC-22: Delete Inactive Signer Key or Signing Certificate** | **Actor**: `ROLE_ADMIN` (`SIGNING_CERT_DELETE`). **Pre**: Target key/cert is not active. | 1. `DELETE /signers/{id}/keys/{keyId}` or `DELETE /signing-certificates/{id}` removes DB metadata. | Active key/certificate → `400` (must deactivate first). | `OcspSignerController.java:267-276`, `SigningCertificateController.java:198-210` |
| **UC-23: Monitor Signing Certificate Expiry & Renew** | **Actor**: Scheduled Cron (`00:00` daily) or Agent/Admin. **Pre**: Registered signing certs. | 1. `SigningCertificateValidityService` evaluates all certs against `alertThresholdDays=3`, categorizing `HEALTHY`, `EXPIRING_SOON`, `EXPIRED` and logging `[SIGNING-CERT-ALERT]`. 2. Operator triggers `POST /signing-certificates/{id}/renew-request` (reuse key or new label) → imports renewed cert on `/signing-validity`. | Token `LOCKED` during renewal CSR → `400`. | `SigningCertificateValidityService.java:33-214`, `ScheduledJobsConfig.java:18-31`, `SigningCertValidityPage.js` |

## 10.5 Group 5 — Revocation Ingestion, Inbox & Reconciliation (UC-24 to UC-29)

:::diagram 13-uc-inbox-reconciliation-seq | Figure 10.5 — Sequence Diagram: RabbitMQ Ingestion, Outbox↔Inbox Reconciliation & Cluster Control (UC-24 to UC-29)

| ID & Name | Actor & Preconditions | Main Flow | Alternative & Error Flows | Source Files |
|---|---|---|---|---|
| **UC-24: Ingest Certificate Status Events from KMS** | **Actor**: KMS via RabbitMQ. **Pre**: AMQPS mTLS channel connected. | 1. `CertificateStatusListener` consumes `ocsp.certificate.status`. 2. `CertificateStatusConsumerService` runs in a single `@Transactional` block: checks `inbox_event` by `eventId`, writes `RECEIVED`, calls `statusService.applyStatusChange` (monotonic `sequence`), marks `PROCESSED` (or `SKIPPED` if stale). | Existing non-FAILED `eventId` → `DUPLICATE` (no-op); exception rolls back outer TX, records `FAILED` via `InboxFailureRecorder` (`REQUIRES_NEW`), retries 3× (500ms × 2), then routes to `ocsp.certificate.status.dlq`. | `CertificateStatusListener.java:21-35`, `CertificateStatusConsumerService.java:28-115`, `InboxFailureRecorder.java:22-62` |
| **UC-25: Browse Revocation Feed & Replicated Certificates** | **Actor**: Admin / Agent / Auditor. **Pre**: `REVOCATION_READ` / `INBOX_READ`. | 1. `GET /api/v1/admin/revocations` and `/certificates` return paginated views on `/revocations` (auto-refresh 15s) with sync lag. | Empty DB → empty page cleanly rendered. | `RevocationFeedController.java:42-80`, `InboxAdminController.java:46-76`, `RevocationFeed.js` |
| **UC-26: Inspect Responder Inbox Audit Log & Stats** | **Actor**: Admin / Agent / Auditor (`INBOX_READ`). | 1. `GET /api/v1/admin/inbox?serial=...` and `/inbox/stats` render event audit table, delivery tags, redelivery flags, and status counts on `/inbox` (3s live toggle). | None (read-only). | `InboxAdminController.java:83-136`, `InboxAuditPage.js` |
| **UC-27: Automatic Outbox↔Inbox Manifest Reconciliation & Replay** | **Actor**: KMS Manifest → `OutboxReconciliationService`. **Pre**: `auto-replay-enabled=true`. | 1. Consumes `OutboxManifestEvent` on `ocsp.reconciliation.manifest`. 2. Persists singleton `reconciliation_manifest_state (id=1)`. 3. Compares missing `eventId`s, `FAILED` inbox rows (up to 1000), missing serials, and stale sequences. 4. If discrepancies exist and 15s cooldown elapsed, publishes `REPLAY_EVENTS` to `incert.reconciliation.request.v1`. | Cooldown active → defers replay; zero discrepancies → marks healthy. | `OutboxReconciliationService.java:78-168`, `OcspRabbitMqProperties.java:11-24` |
| **UC-28: Manual Reconciliation Verification & Replay Trigger** | **Actor**: Verify: `INBOX_READ`; Replay: `INBOX_REPLAY` (Admin/Agent). | 1. `GET /reconciliation/verify` returns full parity report (publishes `REQUEST_MANIFEST` if no manifest cached yet). 2. `POST /reconciliation/replay` publishes `REPLAY_EVENTS` for missing/failed/stale items. | Auditor calling `POST /replay` → `403`. | `InboxAdminController.java:144-160`, `OutboxReconciliationService.java:249-347` |
| **UC-29: Synchronize Cluster Nodes via Fanout Broadcast** | **Actor**: Sibling `ocsp-responder` replicas. **Pre**: `ocsp.cluster.control` fanout exchange bound to per-node `AnonymousQueue`. | 1. Local `AFTER_COMMIT` `ClusterControlBroadcastEvent` publishes JSON `WireMessage` with `instanceId`. 2. Sibling nodes ignore own `instanceId` and execute `applyRemoteTokenDeactivate` (`TOKEN_DEACTIVATE`) or `reloadFromDatabase` (`SIGNER_SYNC`). | Broker unavailable → local node still succeeds; sibling nodes catch up on next sync/restart. | `ClusterControlBroadcaster.java:28-71`, `RabbitMqConfig.java:103-119` |

## 10.6 Group 6 — Monitoring, Operations & Security Enforcement (UC-30 to UC-33)

:::diagram 14-uc-ops-monitoring-seq | Figure 10.6 — Sequence Diagram: Telemetry, Port Isolation & OTel Pipeline (UC-30 to UC-33)

| ID & Name | Actor & Preconditions | Main Flow | Alternative & Error Flows | Source Files |
|---|---|---|---|---|
| **UC-30: View Operations Dashboard & Live Telemetry** | **Actor**: Admin / Agent / Auditor (`DASHBOARD_READ`). | 1. `/dashboard` polls `GET /api/v1/admin/dashboard/stats` every 5s. 2. Displays 7 KPIs, 16-point RPS/error `AreaChart`, 8-point PKCS#11 latency `BarChart`, and health/topology badges. | `401` triggers Axios interceptor → clears storage & redirects to `/login`. | `AdminDashboardController.java:76-186`, `DashboardPage.js`, `useDashboardStats.js` |
| **UC-31: Scrape Prometheus Metrics & View Distributed Traces** | **Actor**: Prometheus / SRE / Jaeger. | 1. `EndpointObservationInterceptor`, `OcspResponderService`, `MultiProviderOcspSigner`, and Spring AMQP export OTLP/HTTP spans to OTel Collector (`4318`). 2. OTel Collector forwards traces to Jaeger (`4317`) and derives RED `spanmetrics` (`8889`). 3. Prometheus scrapes `:8889` & `/actuator/prometheus` every 10s. | *(Note: `prometheus.yml:15` scrapes `:8080`, which needs updating to admin port when port isolation is enabled.)* | `observability/otel-collector-config.yaml`, `observability/prometheus.yml`, `EndpointObservationInterceptor.java:21-113` |
| **UC-32: Enforce L4 Port Isolation & Production Secrets Guard** | **Actor**: Platform Runtime / Spring Boot Startup. | 1. `ProductionSecretsValidator` checks DB, RabbitMQ, TLS, JWT, and admin secrets outside `dev`/`local`/`test`. 2. `PortIsolationFilter` segregates `:8080` (`/ocsp/**` only) from `:9090` (Admin/Console/Actuator). | Weak/blank/default secret in `prod` → fails startup (`IllegalStateException`); `/api/**` on `:8080` → `404`; `..`/`%2e` → `400`. | `ProductionSecretsValidator.java:21-82`, `PortIsolationFilter.java:36-100` |
| **UC-33: Switch Console Theme (Light/Dark) & Access Portals** | **Actor**: Any Console User. | 1. User toggles Dark/Light mode in sidebar, mobile header, or login page; Mantine persists `ocsp-color-scheme` in `localStorage`. 2. User opens external portal links (Swagger, Jaeger, Prometheus, Keycloak, RabbitMQ). | *(Minor UI debt: `ProtectedRoute.js:9` and `SignerDetailPage.js` SVG fills retain dark-mode values.)* | `main.js:10-23`, `mantineTheme.js:3-85`, `App.js:125-165` |

---

# 11. RFC 6960 & RFC 9654 Compliance Audit

## 11.1 Audit Methodology & Verification Evidence

- **Normative References**: Official IETF **RFC 6960** (*X.509 Internet PKI Online Certificate Status Protocol — OCSP*) and **RFC 9654** (*OCSP Nonce Extension*, obsoleting RFC 8954 and updating RFC 6960 §4.4.1).
- **Automated Test Execution (Executed Live on Commit `fd21918` + 32B Client Nonce)**:
  - **Backend Maven Suite (`mvn -f ocsp-responder/pom.xml test`)**: **153 / 153 tests PASSED** across **35 test classes** (`0` failures, `0` errors, `0` skipped, including `OcspResponderServiceTest`, `OcspResponderControllerTest`, `OcspClientServiceTest`, `MultiProviderOcspSignerTest`, `Pkcs11EngineTest`, `XiPkiSoftHsmIntegrationTest`, `SigningCertificateServiceTest`, `ArchitectureBoundaryTest`).
  - **Frontend Unit Tests (`node --test ocsp-console/tests/errorHandler.test.mjs`)**: **3 / 3 tests PASSED**.
- **Live `openssl ocsp` Against Running Docker Stack**: **NOT VERIFIED** in this audit session because Docker is not running on the audit host Mac (confirmed by stakeholder). All protocol encodings and verifications below are verified via BouncyCastle ASN.1/DER JUnit tests and source-code inspection.

> **OVERALL COMPLIANCE VERDICT — PARTIAL (CANNOT DECLARE FULL COMPLIANCE)**
> While all core RFC 6960 signing, status, error, delegated authorization, and RFC 9654 nonce `MUST` requirements implemented by the responder pass automated verification, **full RFC 6960 compliance is NOT declared** because:
> 1. **RFC 6960 §4.1.1 / §4.1.2 (Optional Signed Requests)**: `optionalSignature` is not inspected (`NOT VERIFIED` / `PARTIAL` if signed requests are ever required).
> 2. **RFC 6960 Appendix A.1.1 / RFC 5019**: HTTP caching headers (`Cache-Control`, `Expires`, `ETag`, `Last-Modified`) are absent on `GET /ocsp/**` responses.
> 3. **Live `openssl ocsp` interoperability test** against a running container stack is **NOT VERIFIED** on this host.

## 11.2 Normative Compliance Matrix (RFC 6960 & RFC 9654)

| RFC & Section | Requirement | Level | Status | Code Evidence | Test Evidence | Remediation / Fix |
|---|---|---|---|---|---|---|
| **RFC 6960 §4.1.1** | Parse ASN.1 DER `OCSPRequest` (`tbsRequest`, `requestList`, `CertID`) | **MUST** | COMPLIANT | `OcspResponderService.java:234-240,362-372` (`new OCSPReq(der)`, size `<=10KB`, `1..10` CertIDs) | `OcspResponderServiceTest` (12 tests PASS) | None |
| **RFC 6960 §4.1.1** | Support multiple `CertID`s in `requestList` | **MAY** | PARTIAL | `OcspResponderService.java:258-285` (1..10 CertIDs supported for **same CA**; mixed-CA batch returns `UNAUTHORIZED`) | `OcspClientServiceTest` (Same-CA batch PASS) | If mixed-CA batches are required by clients, evaluate per-CertID authorization or document Same-CA constraint |
| **RFC 6960 §4.1.1** | Support `CertID` hash algorithms (SHA-1 & SHA-256/384/512) | **MUST** (SHA-1) / **SHOULD** (SHA-256+) | COMPLIANT | `CaSignerMatcher.java:233-239`, `CertificateStatusService.java:61-99` (SHA-1, SHA-256/384/512 + SHA-1 fallback) | `OcspResponderServiceTest.shouldPassSha256CertIdAlgorithmToStatusService`, `CertificateStatusServiceTest` | Populate `issuer_*_hash_sha256` on KMS write to skip SHA-1 fallback |
| **RFC 6960 §4.1.2** | Reject unrecognized **critical** request or singleRequest extensions | **MUST** | COMPLIANT | `OcspResponderService.java:323-343` (`validateCriticalExtensions` → `MALFORMED_REQUEST`) | `OcspResponderServiceTest` (critical request & singleRequest ext tests PASS) | None |
| **RFC 6960 §4.1.2** | Verify `optionalSignature` / `requestorName` if request is signed | **MAY** | NOT APPLICABLE | `ocspReq.isSigned()` is never checked; `SIG_REQUIRED (5)` is never returned | None | Document as unsigned-request responder; add signature check if client-signed OCSP requests are required |
| **RFC 6960 §2.2 & §4.2.1** | Return `good`, `revoked` (with `revocationTime` & optional RFC 5280 `CRLReason`), or `unknown` | **MUST** | COMPLIANT | `OcspResponderService.java:299-321` (`toBcStatus`; omits `UNSPECIFIED`/null `CRLReason` per RFC 5280 §5.3.1) | `OcspResponderServiceTest` (GOOD, REVOKED, UNKNOWN, UNSPECIFIED omission PASS) | None |
| **RFC 6960 §2.3 & §4.2.1** | Return unsigned `OCSPResponseStatus` errors: `malformedRequest (1)`, `internalError (2)`, `tryLater (3)`, `unauthorized (6)` | **MUST** | COMPLIANT | `OcspResponderService.java:185-229,374-381` | `OcspResponderServiceTest` (all 4 error statuses PASS) | None |
| **RFC 6960 §4.2.1** | All definitive `BasicOCSPResponse` messages digitally signed with supported signature algorithm | **MUST** | COMPLIANT | `OcspResponderService.java:267-295`, `Pkcs11Provider.java` (RSA PKCS#1 v1.5, RSASSA-PSS, ECDSA SHA-256/384/512) | `OcspResponderServiceTest`, `Pkcs11EngineTest`, `XiPkiSoftHsmIntegrationTest` | None |
| **RFC 6960 §4.2.1** | Encode `ResponderID` (`byName` or `byKey`) | **MUST** | COMPLIANT | `OcspResponderService.java:269` (`new RespID(chain[0].getSubject())` — always `byName`) | `OcspResponderServiceTest` | Optional: add config toggle for `byKey` if requested by relying parties |
| **RFC 6960 §2.6 & §4.2.2.2** | Delegated responder cert issued by cognizant CA and contains `id-kp-OCSPSigning` EKU (`1.3.6.1.5.5.7.3.9`) | **MUST** | COMPLIANT | Enforced at import (`SigningCertificateService.java:165-185`), selection (`CaSignerMatcher.java:126-135`), and client verification (`OcspClientService.java:518-567`) | `SigningCertificateServiceTest`, `MultiProviderOcspSignerTest` | None |
| **RFC 6960 §4.2.2.2.1** | Support `id-pkix-ocsp-nocheck` (`1.3.6.1.5.5.7.48.1.5`) on delegated signer certs | **MAY** / **SHOULD** | COMPLIANT | `SigningCertificateService.java:186-195` warns if absent; `OcspClientService.java:555-563` inspects & reports presence | `SigningCertificateServiceTest` (observed in test logs) | None |
| **RFC 6960 §4.2.2.1** | Include accurate `producedAt`, `thisUpdate`, and `nextUpdate` timestamps | **MUST** (`producedAt`, `thisUpdate`) / **SHOULD** (`nextUpdate`) | COMPLIANT | `OcspResponderService.java:268-286` (`producedAt = thisUpdate = now`, `nextUpdate = now + PT24H`) | `OcspResponderServiceTest`, `OcspClientServiceTest` | None |
| **RFC 9654 §2.1 & §3.1** | Nonce length `1..128` octets; reject `0` or `>128` octets with `malformedRequest`; echo exact nonce when supported | **MUST** | COMPLIANT | `application.yml:156` (`max-nonce-octets: 128`, fixed in `fd21918`), `OcspResponderService.java:287-293,345-360` | `OcspResponderServiceTest.shouldEnforceRfc9654NonceLengthBounds` (0B, 128B, 129B PASS) | None |
| **RFC 9654 §2.1** | OCSP **requester** using nonce **MUST** generate >=32 octets via CSPRNG | **MUST** | COMPLIANT | `OcspClientService.java:231-241` (`new byte[32]` via `SecureRandom`, fixed in this audit) | `OcspClientServiceTest` (PASS) | None |
| **RFC 6960 §4.4.2–§4.4.8** | Optional extensions (`crlReferences`, `acceptableResponses`, `archiveCutoff`, `serviceLocator`, `preferredSignatureAlgorithms`, `extendedRevoke`) | **MAY** | NOT APPLICABLE | Not implemented; non-critical unrecognized extensions are ignored per §4.4, critical ones rejected per §4.1.2 | `OcspResponderServiceTest` | Implement only if client PKI profile mandates `extendedRevoke` or `archiveCutoff` |
| **RFC 6960 App. A.1** | HTTP `POST` (`Content-Type: application/ocsp-request` → `application/ocsp-response`) | **MUST** | COMPLIANT | `OcspResponderController.java:48-54,161-169` | `OcspResponderControllerTest` (PASS) | None |
| **RFC 6960 App. A.1.1** | HTTP `GET {url}/{url-encoded-base64-der}` transport | **MUST** (if GET supported) | COMPLIANT | `OcspResponderController.java:84-159` (`percentDecodePreservingPlus`, Base64 + Base64URL) | `OcspResponderControllerTest` (standard Base64 `+`/`/`/`=` & Base64URL PASS) | None |
| **RFC 6960 App. A.1.1 / RFC 5019** | HTTP caching headers (`Cache-Control`, `Expires`, `ETag`, `Last-Modified`) on GET responses | **SHOULD** | PARTIAL | `OcspResponderController.java:161-169` emits no caching headers (responses are freshly signed) | `OcspResponderControllerTest` | Add `Cache-Control: no-store` for nonce responses and `max-age` / `Expires` (`nextUpdate`) for non-nonce GET responses |
| **RFC 6960 End-to-End** | Live `openssl ocsp` CLI verification against running container stack | Operational | NOT VERIFIED | Docker not running on audit Mac | Automated JUnit/SoftHSM2 suite PASS (153/153) | Run `openssl ocsp -issuer ... -cert ... -url http://localhost:8080/ocsp -resp_text` on Docker host |

---

# 12. Operations Guide

## 12.1 Installation & Deployment Topologies

| Topology | Command / Profiles | Prerequisites |
|---|---|---|
| **Docker — MariaDB 10.11 + Dual SoftHSM2 + Keycloak + RabbitMQ + OTel** | `docker compose up --build -d` (profile `dev`) | Docker Compose v2; default ports `8080` (OCSP), `8089`/`3002` (Console), `3307` (MariaDB), `5671`/`15672` (RabbitMQ), `8081` (Keycloak), `16686` (Jaeger), `9091` (Prometheus) |
| **Docker — PostgreSQL 16 + Utimaco CryptoServer R3** | `docker compose -f docker-compose.yml -f docker-compose.postgres.yml -f docker-compose.utimaco.yml up -d` (`dev,postgres`) | Place Utimaco `libcs_pkcs11_R3.so`, `libpkcs11wrapper.so`, and `cs_pkcs11_R3.cfg` in `ocsp-responder/src/main/resources/utimaco/` (or align mount to `./utimaco/`) |
| **Local Windows / macOS Host (PostgreSQL + Utimaco)** | `scripts/start-postgres-utimaco.ps1 -Local` or `mvn spring-boot:run -Dspring-boot.run.profiles=local` | Set `CS_PKCS11_R3_CFG` env var to `cs_pkcs11_R3.cfg`, `HSM_DEFAULT_WRAPPER_PATH`, and start `postgres` + `rabbitmq` |
| **Production (`prod` or `prod,postgres`)** | Container `ocsp/responder:local` with `SPRING_PROFILES_ACTIVE=prod[,postgres]` | All production secrets set (`ProductionSecretsValidator` enforces non-default DB, RabbitMQ, TLS, JWT/admin secrets); L4 port isolation active (`8080` OCSP, `9090` Admin); Swagger UI disabled |

## 12.2 Key Configuration Profiles & Runtime Parameters

- **`application.yml`**: Base defaults (`app.auth.mode=KEYCLOAK`, `ocsp.responder.next-update-window=PT24H`, `max-request-bytes=10240`, `max-cert-ids=10`, `max-nonce-octets=128`, `ocsp.jobs.signing-cert-validity.cron=0 0 0 * * *`, `alert-threshold-days=3`, Flyway `{vendor}`, `hibernate.ddl-auto=validate`).
- **`application-prod.yml`**: `security.tls.enabled=true`, `security.port-isolation.enabled=true` (`admin-port: 9090`), `springdoc` disabled, OTel trace sampling `0.1`.
- **`application-dev.yml` / `application-local.yml` / `application-postgres.yml`**: Dev Docker defaults, host-local PostgreSQL + `SELF_MANAGEMENT` profile, and composable PostgreSQL Flyway overlay.

## 12.3 Logging, Monitoring & Health Checks

- **Structured MDC Logging**: `application.yml:182` logs `[corr=<correlationId> trace=<traceId> span=<spanId>]` on every HTTP and AMQP transaction (`CorrelationIdFilter.java:27-119`).
- **Actuator & Readiness**:
  - `GET /ocsp/health`: Pattern A LB gate (`200` when active cert non-expired & >=1 HSM unlocked, else `503`).
  - `GET /actuator/health`: Spring health including `CryptoDevicesHealthIndicator` (`UP` for `ACTIVE`/`LOCKED`, `DOWN` only on `ERROR`).
  - `GET /actuator/prometheus`: Micrometer counters/timers (`ocsp.request.duration`, `ocsp.request.error`, `ocsp.request.nonce`, `ocsp.response.status`).
- **Tracing**: OTLP/HTTP (`4318`) → OTel Collector (`spanmetrics` connector) → Jaeger (`16686`) & Prometheus (`9091`).

## 12.4 Backup, Recovery & Troubleshooting

- **Backup & Recovery (`NOT VERIFIED`)**: No automated backup or restore scripts exist in the repository for MariaDB/PostgreSQL, RabbitMQ definitions, or HSM token backups. Operators must implement scheduled `mariadb-dump`/`pg_dump`, HSM vendor key backups (`csadm` / SoftHSM2 volume snapshots), and off-host CA truststore backups before production go-live.
- **Troubleshooting Quick Reference**:
  - **`503 HSM_DEVICE_LOCKED` on `/ocsp/health` or `TRY_LATER (3)` on `/ocsp`**: Expected after container restart (Pattern 2 zero-PIN). Unlock device via `/console/hsm-devices` → `Activate` with transient PIN.
  - **`UNAUTHORIZED (6)` on `/ocsp`**: No active non-expired signer matches `CertID` (check `CaSignerMatcher` AKI/Issuer DN match or mixed-CA batch).
  - **`Large objects may not be used in auto-commit mode` on PostgreSQL**: Resolved in commit `4eaa0c0` by removing `@Lob` from `TrustedCaEntity` and `UserCertificateEntity`.
  - **Outbox↔Inbox drift**: Inspect `/console/inbox`, verify `reconciliation_manifest_state`, or trigger `POST /api/v1/admin/reconciliation/replay` (auto-replay runs every manifest arrival with 15s cooldown).
  - **Startup aborted by `ProductionSecretsValidator`**: Set non-default env vars for DB, RabbitMQ, TLS stores, and (in `SELF_MANAGEMENT`) `ADMIN_PASSWORD` / `APP_AUTH_JWT_SECRET`.

---

# 13. Risks, Technical Debt & Prioritized Recommendations

## 13.1 Fixes Already Applied & Verified During This Audit

| Fix | Commit | Verification |
|---|---|---|
| Removed `@Lob` from `TrustedCaEntity` & `UserCertificateEntity` (PostgreSQL auto-commit crash) | `4eaa0c0` | `mvn test-compile` + full suite PASS |
| Raised `max-nonce-octets` from `32` to `128` (RFC 9654 §2.1/§3.1) & updated client nonce to `32` bytes | `fd21918` + working tree | `OcspResponderServiceTest.shouldEnforceRfc9654NonceLengthBounds` & `OcspClientServiceTest` PASS |
| Added `SIGNING_CERT_CREATE_CSR` check to `GET /signers/{id}/csr?generateIfMissing=true` | `fd21918` | `OcspSignerControllerTest.getCsr_generateIfMissingForbiddenForAuditor` PASS |
| Replaced looped `excludeSignerLocally` with atomic `excludeSignersLocally(Set<Long>)` for multi-key `THIS_NODE` deactivation | `fd21918` | Full suite PASS |
| Prevented `POST /api/v1/auth/login/mtls` from issuing unusable local HS256 JWT in `KEYCLOAK` mode | `fd21918` | Full suite PASS |

## 13.2 Remaining Risks & Prioritized Recommendations (P0–P3)

| Priority | Finding & Source Evidence | Risk / Impact | Recommended Action |
|---|---|---|---|
| **P0** | **Plaintext RabbitMQ AMQP (`5672`) & dev keys in git** (`rabbitmq/rabbitmq.conf:9,31`, `docker-compose.yml:71`, `.gitignore:29-31`) | Plaintext broker port exposed despite config comment; dev private keys tracked with `chmod 644`. | Disable `listeners.tcp` in production config, enable HTTPS on management UI, and inject production mTLS keystores via secrets manager (never git). |
| **P0** | **Hardcoded `localhost` CSP `connect-src`** (`SecurityConfig.java:208`, `ocsp-console/nginx.conf:63`) | Blocks browser OIDC `/token` calls to non-localhost production Keycloak hostnames and external Google Fonts. | Externalize allowed `connect-src` origins via `security.csp.connect-src` property and self-host `Inter`/`JetBrains Mono` fonts. |
| **P1** | **Missing Kubernetes manifests, production TLS ingress & DB/HSM backup scripts** (`.gitlab-ci.yml:132-160`, `docker-compose.yml`) | `.gitlab-ci.yml` `deploy` references absent `k8s-*.yml` with `--insecure-skip-tls-verify=true`; Keycloak runs `start-dev`; no automated backups. | Author hardened K8s/Helm manifests with TLS ingress, remove `--insecure-skip-tls-verify`, and add tested MariaDB/PostgreSQL + HSM backup runbooks. |
| **P1** | **Prometheus scrape target mismatch under Port Isolation** (`observability/prometheus.yml:15` scrapes `:8080`, `application-prod.yml:11` moves `/actuator` to `:9090`) | Metrics scraping fails when `security.port-isolation.enabled=true`. | Point Prometheus scrape target to the admin port (`9090`/`8089`) and align `docker-compose.yml` default (`8089` vs `9090`). |
| **P1** | **No OIDC token refresh in `ocsp-console`** (`AuthContext.js`, `LoginPage.js`) & **SSRF DNS rebinding/redirect TOCTOU** (`OcspClientController.java:88-97`) | Operators are logged out abruptly when Keycloak access token expires (5m default); custom URL validator resolves DNS once prior to `RestClient`. | Implement silent OIDC refresh or BFF session; disable HTTP redirects and pin resolved IP on custom `RestClient` connections. |
| **P2** | **RFC 6960 Appendix A.1.1 / RFC 5019 HTTP caching headers absent** (`OcspResponderController.java:161-169`) & **Non-SHA-1 `CaSignerMatcher` delegated key hash unchecked** (`CaSignerMatcher.java:127`) | Suboptimal CDN/proxy caching on non-nonce GET requests; two CAs sharing a Subject DN could collide on SHA-256 delegated lookup. | Add `Cache-Control`/`Expires` headers for non-nonce GET responses; store issuer SPKI SHA-256 on delegated signers or require `issuer_key_hash_sha256` population on KMS ingestion. |
| **P2** | **Best-Match tie-break edge case (`preferred` Delegated `4` == non-preferred Direct CA `4`)** (`CaSignerMatcher.java:117-143`) | A newly activated preferred delegated signer can outrank a direct issuing CA signer. | Increase Direct Issuing CA base score to `6` so Direct CA always strictly outranks Delegated signers. |
| **P2** | **Single-hop `TrustedCaService.isIssuedByTrustedCa`** (`TrustedCaService.java:152-172`) & **unused `HotReloadableTrustManager`** (`trust/tls/HotReloadableTrustManager.java:28`) | Client certs issued by intermediate CAs require importing the intermediate directly; dead bean adds maintenance confusion. | Upgrade to PKIX `CertPathBuilder` or document direct-issuer policy; remove unused `HotReloadableTrustManager`. |
| **P2** | **Utimaco path mismatch** (`docker-compose.utimaco.yml:26` vs `utimaco/README.md`) & **missing PostgreSQL FK indexes** (`postgresql/V1__baseline_schema.sql`) | Operator confusion deploying Utimaco in Docker; slower joins/deletes on PostgreSQL under load. | Unify Utimaco mount path and add `V3__postgres_fk_indexes.sql`. |
| **P3** | **Legacy artifacts & minor debt**: 3 unmapped tables (`cert_event_audit`, `ocsp_signing_cert`, `identity_outbox`), stale `.github/workflows/ci.yml` (`ocsp-client`) & `scripts/e2e-test.sh`, unused `ocsp-user-sync` Keycloak client, `Flyway validate-on-migrate=false`, `ocsp-console` missing catch-all `<Route path="*">`, `window.confirm()` in 4 pages, and only 3 frontend tests | Reduced maintainability and drift between docs/CI and reality. | Prune unused tables/CI jobs, enable `validate-on-migrate=true`, add 404 fallback & `<ConfirmDialog>` across all pages, and expand frontend Vitest/Playwright coverage. |
