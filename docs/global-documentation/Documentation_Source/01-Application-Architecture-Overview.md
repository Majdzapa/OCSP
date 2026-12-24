# Incert OCSP Responder — Application Architecture Overview

**Document Type:** Client-Facing Global Architecture Documentation (Audience A)  
**Version:** 2.0  
**Date:** 2026-12-24  
**Source Baseline:** `ocsp-responder` (`2.0.0-SNAPSHOT`), `ocsp-console` (`1.0.0`), `docker-compose.yml`

---

## 1. Executive Summary

**Incert OCSP Responder** is an enterprise **RFC 6960 Validation Authority** that answers real-time X.509 certificate status queries (`GOOD`, `REVOKED`, `UNKNOWN`) for relying parties such as web browsers, API gateways, TLS terminators, and enterprise PKI clients.

### Business Problem & Purpose
Certificate Authorities (CAs) and Key Management Systems (KMS) issue and revoke digital certificates, but relying parties need a low-latency, cryptographically verifiable way to check whether a certificate is still trusted at the moment of a transaction. Exposing the Issuing CA or KMS directly to public traffic introduces unacceptable security risk and operational coupling.

Incert OCSP Responder solves this by acting as a **decoupled, zero-cache Validation Authority**:
- **Real-Time Accuracy:** Every OCSP request queries the live database state (`revocation_status`) with zero response caching, ensuring immediate reflection of revocations and unrevocations (`CERTIFICATE_HOLD` release).
- **Hardware-Backed Key Protection:** OCSP responses are signed using private keys stored inside PKCS#11 Hardware Security Modules (HSMs) with `CKA_EXTRACTABLE=false` (SoftHSM2, `p11-kit` remote tokens, or vendor HSMs such as Utimaco CryptoServer R3). Private keys never leave the HSM boundary.
- **Zero Stored HSM PINs:** HSM devices boot in a `LOCKED` state and are unlocked in memory by authorized operators via **Pattern 2 Runtime Activation** (`char[]` PIN wiped immediately after `C_Login`).
- **Event-Driven Isolation:** Certificate status updates arrive asynchronously from the upstream KMS/CA over **RabbitMQ AMQPS with strict mutual TLS (mTLS)**, eliminating synchronous runtime dependencies on the KMS.
- **Enterprise Governance & Observability:** Includes a React/Mantine Admin Console (`ocsp-console`), dual-mode authentication (Keycloak OIDC or Self-Managed JWT + mTLS), RBAC (`ROLE_ADMIN`, `ROLE_AGENT`, `ROLE_AUDITOR`), and agentless OpenTelemetry tracing/metrics.

---

## 2. Business Context & Application Overview

### 2.1 Stakeholders & Actors
| Actor | Role | Primary Interaction |
| :--- | :--- | :--- |
| **Relying Parties** | TLS clients, gateways, OpenSSL, browsers | Public RFC 6960 `POST /ocsp` and `GET /ocsp/{base64}` on port `8080` |
| **PKI Administrators (`ROLE_ADMIN`)** | Full operational & security control | Unlock/lock HSMs, activate signers, manage users, trusted CAs, replay |
| **PKI Agents / Operators (`ROLE_AGENT`)** | Daily signer lifecycle & monitoring | Create signers/CSRs, import certs (cannot activate), view feeds/dashboard |
| **Security Auditors (`ROLE_AUDITOR`)** | Read-only compliance & audit | Inspect dashboard, revocation feed, inbox audit, signers, trusted CAs |
| **Upstream KMS / CA** | Authoritative certificate lifecycle source | Publishes `CertificateStatusChanged` and `OutboxManifestEvent` via RabbitMQ |

### 2.2 Application Boundaries
- **In Scope:** RFC 6960 OCSP request parsing & signing, live DB revocation lookup, multi-HSM PKCS#11 key/CSR/certificate management, RabbitMQ event ingestion & outbox/inbox reconciliation, embedded OCSP client tester, hot-reloadable Trusted CA store, and Admin Console.
- **Out of Scope (External Systems):** End-entity certificate issuance/revocation (handled by external KMS/CA), identity federation (optional external Keycloak), and long-term trace/metric storage (Jaeger & Prometheus).

---

## 3. Functional Architecture

| Capability | Business Description | Verification Status |
| :--- | :--- | :--- |
| **RFC 6960 OCSP Responder** | Processes DER-encoded `POST /ocsp` and Base64/Base64URL `GET /ocsp/**` requests (1–10 `CertID`s per same-CA request, SHA-1 & SHA-256 `CertID`s, RFC 8954 Nonce echo 1–32B, critical extension rejection). | Implemented & Verified |
| **Multi-HSM PKCS#11 Signing** | Supports 1 to N concurrent HSM providers/devices (`SoftHSM2`, `p11-kit-client.so`, Utimaco R3) with CA-scoped signer selection (`CaSignerMatcher`) and ordered HA token failover. | Implemented & Verified |
| **Pattern 2 HSM Activation** | Devices start `LOCKED`; operators unlock via UI/API (`POST /api/v1/admin/crypto-devices/{id}/activate`). PINs are never persisted. | Implemented & Verified |
| **Signer & Key Rollover Lifecycle** | EJBCA-style binding: create signer -> generate HSM key & PKCS#10 CSR -> import CA-signed cert -> atomic zero-downtime key rollover (`+ Next Key`). | Implemented & Verified |
| **KMS Event Sync & Reconciliation** | Transactional Inbox (`inbox_event`), sequence ordering, DLQ (`ocsp.certificate.status.dlq`), cluster-shared manifest state (`reconciliation_manifest_state`), and RabbitMQ-only replay. | Implemented & Verified |
| **Embedded OCSP Client Tester** | Tests Single or Batch (1–10) serials against the responder via POST/GET, verifying signature, CA delegation, Nonce, and freshness, plus generating equivalent `openssl ocsp` commands. | Implemented & Verified |
| **Trusted CA & Hot-Reload mTLS** | Manages `trusted_cas` in DB and dynamically reloads Tomcat's SSL truststore without restarting the server. | Implemented & Verified |
| **User Management & Dual Auth** | Supports `KEYCLOAK` (OIDC JWKS) or `SELF_MANAGEMENT` (HS256 JWT + local users) plus client X.509 mTLS authentication. | Implemented & Verified |

---

## 4. High-Level Architecture (HLD)

The application is structured as an **ArchUnit-enforced Modular Monolith** (`ocsp-responder`, Java 25 / Spring Boot 4.0.0) bundling the **React 18 Admin Console** (`ocsp-console`) at `/console/**` (or deployable via standalone Nginx).

1. **Public Data Plane (Port `8080`):** Exposes `/ocsp`, `/ocsp/**`, and `/ocsp/health` with `permitAll()`. When `security.port-isolation.enabled=true` (default in `prod`), `PortIsolationFilter` blocks all admin/console/Swagger paths on port `8080`.
2. **Admin Control Plane (Port `8089` / `9090` / HTTPS `8443`):** Exposes `/console/**`, `/api/v1/admin/**`, `/api/v1/auth/**`, `/api/v1/client/**`, and `/actuator/**`. Protected by `SecurityConfig` and `OcspPermissionEvaluator`.
3. **Data Persistence Layer:** Dual-database support for **MariaDB 10.11** and **PostgreSQL 16** via Flyway vendor-resolved migrations (`classpath:db/migration/{vendor}` -> `mysql/` or `postgresql/`, 17 tables).
4. **Messaging & Cluster Control:** RabbitMQ 3.13 over AMQPS `:5671` (mTLS) handles certificate status ingestion, outbox-inbox manifest reconciliation, and `ocsp.cluster.control` fanout broadcasts for multi-node token deactivation and signer reload.
5. **Cryptographic Layer:** In-process PKCS#11 via `org.xipki:ipkcs11wrapper` communicating with local SoftHSM2 (`ocsp-hsm`), `p11-kit` Unix-socket remote SoftHSM2 (`ocsp-hsm-2`), or vendor PKCS#11 libraries.

---

## 5. Technology Stack Overview

| Technology | Purpose | Application Usage (Verified) | Rationale |
| :--- | :--- | :--- | :--- |
| **Java 25 + Spring Boot 4.0.0** | Backend runtime & framework | Core responder, REST APIs, Spring Security, JPA, AMQP, Actuator | Unified modular monolith, native OpenTelemetry starter, modern LTS-era JVM |
| **BouncyCastle `1.78.1`** | ASN.1 / DER / X.509 / OCSP | `OCSPReq`, `BasicOCSPResp`, `OCSPRespBuilder`, PKCS#10 CSRs, signature verification | Industry-standard Java PKI/ASN.1 library supporting RFC 6960 & custom `ContentSigner` |
| **XiPKI `ipkcs11wrapper 1.0.9`** | PKCS#11 JNI bridge | `XiPkiPkcs11Library` calling `C_Initialize`, `C_Login`, `C_GenerateKeyPair`, `C_Sign` | Prebuilt cross-platform native wrapper (`linux-x86_64/aarch64`, `macos-universal`) |
| **MariaDB 10.11 / PostgreSQL 16** | Relational persistence | 17 Flyway-managed tables (`revocation_status`, `inbox_event`, `ocsp_signers`, etc.) | ACID transactions for Outbox/Inbox idempotency & indexed CertID lookups |
| **RabbitMQ 3.13** | Asynchronous messaging | AMQPS `:5671` mTLS for status events, reconciliation, and cluster fanout | Lightweight reliable queuing, native DLX/DLQ, low operational overhead vs Kafka |
| **React 18.3 + Mantine 7.17 + Vite 5.4** | Admin Console SPA | 12 pages (`DashboardPage`, `SignersPage`, `CryptoDevicesPage`, `CertCheckerPage`, etc.) | Enterprise-grade accessible UI components with native Light/Dark color scheme |
| **Keycloak 24.0** | Identity & Access Management | Optional OIDC/JWKS provider (`incert` realm, `ROLE_ADMIN`/`AGENT`/`AUDITOR`) | Enterprise SSO/OIDC delegation while preserving `SELF_MANAGEMENT` fallback |
| **OpenTelemetry + Jaeger + Prometheus** | Agentless observability | `spring-boot-starter-opentelemetry` -> OTLP `:4318` -> `otel-collector` | Zero `-javaagent` bytecode overhead on Java 25 / PKCS#11 JNI |

---

## 6. Functional Workflows Summary

1. **OCSP Request Validation & Signing:** Relying party sends `POST /ocsp` or `GET /ocsp/{base64}` -> `OcspResponderService` validates size (`<=10KB`), `CertID` count (`1..10`), critical extensions, and Nonce (`1..32B`) -> `CaSignerMatcher` selects active HSM signer for the Issuing CA -> `CertificateStatusService` queries `revocation_status` (SHA-1 or SHA-256) -> HSM signs `BasicOCSPResponse` -> HTTP `200` DER response.
2. **KMS Status Ingestion & Reconciliation:** KMS publishes `CertificateStatusChanged` -> RabbitMQ mTLS -> `CertificateStatusConsumerService` writes `inbox_event` and updates `revocation_status` if `incoming.sequence >= stored.sequence` -> `OutboxReconciliationService` persists `OutboxManifestEvent` in `reconciliation_manifest_state` (`id=1`) and supports RabbitMQ-only `REPLAY_EVENTS`.
3. **Multi-HSM Activation & Signer Lifecycle:** Responder boots with all HSM devices `LOCKED` -> Admin unlocks HSM 1 (`softhsm-primary`) and/or HSM 2 (`hsm-2-primary`) with PIN -> Admin creates signer & generates non-extractable key + CSR -> CA signs cert -> Admin imports & activates cert -> `/ocsp/health` transitions from `503` to `200 READY`.

---

## 7. Security Architecture

- **Public vs Admin Isolation:** `PortIsolationFilter` + `SecurityConfig` enforce strict separation between `/ocsp/**` (public RFC 6960) and `/api/v1/admin/**` (authenticated RBAC).
- **Zero Persisted HSM PINs & Private Keys:** Private keys are generated inside the HSM (`CKA_EXTRACTABLE=false`); PINs exist only in transient `char[]` buffers during `C_Login` and are zeroed immediately (`Arrays.fill`).
- **Library Allowlist (`LibraryPathAllowlist`):** Restricts PKCS#11 shared library paths to `hsm.allowed-library-dirs`, blocking path traversal (`..`) and arbitrary `dlopen` RCE.
- **Transport & Broker Security:** RabbitMQ enforces AMQPS `:5671` (`verify_peer`, `fail_if_no_peer_cert=true`). Optional Tomcat native mTLS (`security.tls.client-cert-auth-enabled=true`) validates client certificates against `HotReloadableTrustManager` (`trusted_cas`).
- **Startup Guardrail (`ProductionSecretsValidator`):** Blocks startup in non-`dev`/`local`/`test` profiles if default or blank passwords/JWT secrets are detected.

---

## 8. Standards & Compliance Overview

Incert OCSP Responder implements **RFC 6960** (OCSP), **RFC 8954** (OCSP Nonce 1–32 octets), **RFC 5280** (X.509 & `CRLReason` omission when unspecified), and **RFC 4648** (Standard Base64 & Base64URL for HTTP GET). Detailed clause-by-clause evidence is provided in `RFC_6960_Compliance_Assessment.pdf`.

---

## 9. Operational Architecture & Known Client-Confirmation Items

- **Health & Readiness:** `/actuator/health` for container liveness; `GET /ocsp/health` for load-balancer readiness (`200 READY` if >= 1 HSM device is `ACTIVE` with a valid non-expired signing cert; `503` otherwise).
- **Scheduled Jobs:** `ScheduledJobsConfig` runs `SigningCertificateValidityService.runDailyValidityCheck()` daily at `00:00` (`ocsp.jobs.signing-cert-validity.cron`), raising alerts when `daysLeft <= 3`.
- **Open Client Decisions:**
  1. **Caching Policy (`Cache-Control` / `Expires`):** Currently zero-cache (`cachingEnabled=false`); confirm whether HTTP caching headers (RFC 6960 §A.1.1 / RFC 5019) are required behind a CDN.
  2. **Nonce Policy:** Currently echoes valid 1–32 byte nonces (RFC 8954); confirm if replay-protection rate limiting or strict nonce requirement is desired.
  3. **`nextUpdate` Window:** Defaults to `PT24H`; confirm SLA-aligned validity window per CA.
  4. **Signature Algorithms & Multi-Node HSM Clustering:** Confirm required production HSM vendor (e.g., Utimaco R3) and PIN-unlock operational runbook for multi-node restarts.

