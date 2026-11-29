# Incert OCSP Responder & PKCS#11 Signer Platform
## Commercial Solution Brief & Technical Architecture Document

| Metadata | Value |
| :--- | :--- |
| **Product Name** | Incert OCSP Responder (`ocsp-responder` + `ocsp-console`) |
| **Document Type** | Commercial Solution Brief (Sections 1–2) & Technical Architecture Specification (Sections 3–13) |
| **Repository & Branch** | `/Users/hedfimajd/OCSP` (`refactor/monolith-rabbitmq`, commit `6cf6a30`) |
| **Document Version** | 1.0 — Verified Against Source Code |
| **Date** | November 29, 2026 |
| **Architectural Constraints** | **Zero-Cache Read Path** (Source-of-Truth Always) · **Single External KMS** |
| **Status Legend** | `[IMPLEMENTED]` Present in code · `[PARTIAL]` Incomplete or limited · `[PLANNED]` Roadmap only |

---

## Table of Contents

1. [Executive Summary (Commercial)](#1-executive-summary-commercial)
2. [Business Use Cases & Commercial Value](#2-business-use-cases--commercial-value)
3. [Solution Overview (Technical)](#3-solution-overview-technical)
4. [Architecture Diagrams](#4-architecture-diagrams)
5. [Deployment & High Availability](#5-deployment--high-availability)
6. [Signer Component (EJBCA-Style Capabilities)](#6-signer-component-ejbca-style-capabilities)
7. [KMS / HSM Integration & Communication](#7-kms--hsm-integration--communication)
8. [Background Jobs & Schedulers](#8-background-jobs--schedulers)
9. [Security Architecture](#9-security-architecture)
10. [Observability & Operations](#10-observability--operations)
11. [Current Limitations & Constraint Deviations](#11-current-limitations--constraint-deviations)
12. [Roadmap `[PLANNED]`](#12-roadmap-planned)
13. [Appendices](#13-appendices)

---

## 1. Executive Summary (Commercial)

### 1.1 Product Overview

**Incert OCSP Responder** is an enterprise-grade, RFC 6960-compliant Online Certificate Status Protocol (OCSP) validation and hardware-backed signing platform built in Java 25 and Spring Boot 4.0.0 (`ocsp-responder/pom.xml`), paired with an embedded React 18 Administration Console (`ocsp-console/package.json`). It enables Trust Service Providers (TSPs), government PKI operators, financial institutions, and enterprise certificate authorities to deliver real-time, cryptographically signed certificate revocation status directly from an authoritative MariaDB status store and a hardware-protected PKCS#11 HSM.

Unlike traditional monolithic PKI suites that tightly couple certificate issuance, web administration, and validation inside a single heavy Java EE container, Incert OCSP decouples the validation plane from the authoritative **Single External KMS** via mutual-TLS RabbitMQ messaging (`application.yml:71-93,126-136`). This guarantees that the external KMS remains isolated inside a protected network zone while the OCSP responder serves high-availability RFC 6960 validation traffic.

### 1.2 Target Customers

- **Qualified Trust Service Providers (QTSPs) & eIDAS Operators** requiring strict RFC 6960 compliance, hardware-enforced non-extractable signing keys, and deterministic revocation freshness.
- **Government & National PKI Agencies** operating air-gapped or zone-isolated CA/KMS infrastructures where the validation responder must never initiate direct inbound HTTP connections to the KMS.
- **Regulated Financial & Enterprise PKIs** needing modern operational ergonomics (zero-downtime multi-key rollover, live HSM token management, visual signer topology, dual-mode Keycloak/mTLS authentication) without the licensing overhead or operational complexity of legacy CA suites.

### 1.3 Key Differentiators (Proven by Code)

| Differentiator | Status | Technical Evidence in Codebase |
| :--- | :--- | :--- |
| **Deliberate Zero-Cache Revocation Architecture** | `[IMPLEMENTED]` | Response caching was explicitly removed (`V4__remove_cache.sql`). Every OCSP `CertID` lookup queries `revocation_status` directly in MariaDB (`CertificateStatusService.java`), eliminating stale revocation windows and simplifying audit compliance. |
| **Single-KMS Event-Driven Isolation** | `[IMPLEMENTED]` | Zero direct HTTP calls to the external KMS. All revocation updates and Outbox↔Inbox reconciliation manifests flow over mTLS AMQPS (`CertificateStatusListener.java`, `OutboxReconciliationService.java`). |
| **EJBCA-Style Signer & Zero-Downtime Multi-Key Rollover** | `[IMPLEMENTED]` | Signers support multiple keys (`V18__signer_multiple_keys.sql`), interactive CSR generation on a chosen HSM token, zero-HSM-call certificate import with SPKI + `id-kp-OCSPSigning` EKU verification, and instant active-key cutover (`OcspSignerManagementService.java`). |
| **Cluster-Scoped vs. Node-Scoped HSM Control** | `[IMPLEMENTED]` | Operators can activate or deactivate HSM tokens and signers either on `THIS_NODE` only (for surgical node maintenance) or across `ALL_NODES` via RabbitMQ fanout (`ClusterControlBroadcaster.java`, `ocsp.cluster.control`). |
| **Per-Signer `prehashInJvm` HSM Optimization** | `[IMPLEMENTED]` | Each signer can independently toggle `prehashInJvm` (`V19__signer_prehash_in_jvm.sql`) to compute SHA-256/384/512 digests in the JVM before sending raw digest bytes to the HSM, reducing HSM network payload and CPU contention. |
| **Strict RFC 6960 §2.6 / §4.2.2.2 Compliance** | `[IMPLEMENTED]` | Key-first issuer matching (`CaSignerMatcher.java`), mandatory `id-kp-OCSPSigning` EKU enforcement, Nonce echo (up to 32 octets), and strict `UNAUTHORIZED (6)` responses when no active signer is authorized for an Issuing CA (`OcspResponderService.java`). |
| **Production Network Port Isolation** | `[IMPLEMENTED]` | `PortIsolationFilter.java` enforces strict port separation: public OCSP traffic (`/ocsp`, `/ocsp/health`) on `:8080`, while administrative APIs, React Console, OpenAPI docs, and Actuator metrics are isolated on `:8089` / `:9090`. |

> **Architectural Commitment — Deliberate No-Cache & Single-KMS Design:**
> By architectural mandate, Incert OCSP operates **without a caching layer** (no Redis, Memcached, CDN, or OCSP response cache) and integrates with **one authoritative external KMS**. This guarantees always-fresh revocation status, deterministic auditability, and a minimal trust surface — trading higher database read IOPS and a single-KMS availability dependency (analyzed in Sections 5, 11, and 12) for cryptographic and operational certainty.

---

## 2. Business Use Cases & Commercial Value

### 2.1 Problems Solved

1. **Eliminating Revocation Staleness Risk:** Cached OCSP responses can serve `GOOD` for a compromised certificate until TTL expiry. Incert OCSP's zero-cache lookup against `revocation_status` ensures that the instant an event commits via `CertificateStatusListener`, the next OCSP query reflects `REVOKED`.
2. **Protecting the Core CA / KMS Perimeter:** Relying parties never touch the KMS database or API. The responder consumes asynchronous events over mTLS RabbitMQ and reconciles missing events via `OutboxReconciliationService` without exposing KMS HTTP endpoints.
3. **Eliminating Outages During Signing Key Rotation:** Multi-key signer support (`V18__signer_multiple_keys.sql`) allows administrators to generate a new HSM keypair, obtain the signed OCSP certificate from the KMS, and stage it on the signer while the current key continues signing — cutting over in a single atomic transaction.
4. **Preventing Unauthorized or Misconfigured Responses:** Strict `id-kp-OCSPSigning` EKU validation on import and runtime matching (`CaSignerMatcher.java`) prevents accidental deployment of non-OCSP certificates and returns RFC 6960 `UNAUTHORIZED (6)` rather than signing with the wrong CA's responder certificate.
5. **Lowering Operational Complexity:** A single Spring Boot 4 deployment bundles the OCSP responder, embedded React Admin Console (`/console/**`), built-in RFC 6960 Client Tester (`/api/v1/client/check`), and Antora documentation (`/docs/**`).

### 2.2 Compliance & Security Benefits

- **Hardware-Backed Non-Extractable Keys `[IMPLEMENTED]`:** Private keys are generated inside the PKCS#11 HSM (`CKA_EXTRACTABLE = false`, `CKA_SENSITIVE = true` in `Pkcs11Provider.java`) and never leave HSM hardware memory.
- **Deterministic Auditability `[IMPLEMENTED]`:** Every status update received from the KMS is persisted in `inbox_event` (`V5__inbox_event.sql`, `V7__inbox_delivery_tag.sql`) with its UUID `event_id`, raw JSON payload, and delivery metadata; zero-cache reads eliminate cache-invalidation discrepancies during compliance audits.
- **Role-Based Access Control & mTLS `[IMPLEMENTED]`:** Four distinct RBAC roles (`ROLE_ADMIN`, `ROLE_AGENT`, `ROLE_OPERATOR`, `ROLE_AUDITOR`) mapped to 19 granular permissions (`SecurityPermissions.java`), with optional native Tomcat mTLS client-certificate authentication (`TomcatNativeMtlsConfig.java`).

### 2.3 Factual & Fair Comparison with EJBCA

The table below compares Incert OCSP (`refactor/monolith-rabbitmq`) against **EJBCA Community / Enterprise** (Keyfactor) based strictly on features verified in this repository.

| Capability Area | Incert OCSP Responder (Verified in Code) | EJBCA (Reference Industry Benchmark) | Commercial & Architectural Positioning |
| :--- | :--- | :--- | :--- |
| **Core Scope** | Dedicated RFC 6960 OCSP Responder + Signer/HSM lifecycle manager `[IMPLEMENTED]` | Full-stack PKI: Root/Sub-CA issuance, RA, VA (OCSP/CRL), SCEP/CMP/EST/ACME | Incert OCSP is purpose-built as a lightweight Validation Authority (VA) paired with an external KMS; EJBCA is a full CA+VA suite. |
| **CA Certificate Issuance & Profiles** | Externalized to Single KMS; responder generates CSRs & imports signed signer certs `[PARTIAL]` | Native CA hierarchy, certificate/end-entity profiles, approval workflows | Customers using an existing KMS/CA avoid duplicating CA engines. |
| **CRL Generation & Distribution** | Not implemented (outside current codebase scope) | Full CRL & Delta-CRL generation and publishing | EJBCA covers CRL; Incert OCSP focuses exclusively on real-time OCSP. |
| **Zero-Cache Freshness** | Native zero-cache DB read per CertID (`V4__remove_cache.sql`) `[IMPLEMENTED]` | Relies heavily on in-memory OCSP signing/response caches for throughput | Incert OCSP prioritizes zero-staleness compliance by design. |
| **HSM / PKCS#11 Integration** | Direct in-process XiPKI `ipkcs11wrapper` JNI, SoftHSM2 & Utimaco R3, session pool, `prehashInJvm` `[IMPLEMENTED]` | Mature PKCS#11 (P11NG), Azure Key Vault, AWS CloudHSM, nShield, Luna, Utimaco | EJBCA supports broader cloud-KMS connectors; Incert OCSP offers modern per-signer `prehashInJvm` and node/cluster scope control. |
| **Multi-Key Zero-Downtime Rollover** | Native per-signer multi-key staging & atomic cutover (`V18`) `[IMPLEMENTED]` | Supported via Crypto Token key binding & OCSP Key Binding renewal | Comparable operational ergonomics; Incert adds an interactive 4-column SVG topology view (`SignerDetailPage.js`). |
| **KMS / CA Synchronization** | mTLS RabbitMQ Transactional Inbox + Outbox↔Inbox manifest reconciliation `[IMPLEMENTED]` | Peer Connectors (mTLS) or Publisher push to external VA database | RabbitMQ decouples KMS availability from responder traffic spikes. |
| **Modern Stack & Footprint** | Java 25, Spring Boot 4.0, React 18 SPA, ~512 MB–1 GB RAM, fast startup `[IMPLEMENTED]` | WildFly/JBoss Jakarta EE application server, heavier operational footprint | Faster CI/CD, container-native footprint, simpler Java/Spring maintenance. |
| **M-of-N Key Ceremony / Dual Control** | Not implemented (`[PLANNED]` in Section 12) | Native multi-admin approval workflows | EJBCA leads on built-in governance workflows today. |

---

## 3. Solution Overview (Technical)

### 3.1 Technology Stack (Verified in `pom.xml`, `package.json`, `Dockerfile`)

| Layer | Technology & Exact Version | Source Reference |
| :--- | :--- | :--- |
| **Runtime & Language** | Java 25 (`eclipse-temurin:25-jre` / `25-jdk`) | `ocsp-responder/pom.xml:19`, `ocsp-responder/Dockerfile` |
| **Application Framework** | Spring Boot `4.0.0` (Web, Security, OAuth2 Resource Server, Data JPA, AMQP, Actuator, Validation) | `ocsp-responder/pom.xml:10-14,32-75` |
| **ORM & Database** | Hibernate `7.1.8`, MariaDB `10.11` (`mariadb-java-client`), HikariCP (`max=15`, `minIdle=2`, `timeout=3000ms`), Flyway (`V1`–`V19`) | `application.yml:46-69`, `docker-compose.yml:38` |
| **Messaging** | RabbitMQ `3.13-management`, Spring AMQP (AMQPS port `5671`, mTLS PKCS#12 keystore/truststore) | `application.yml:71-93`, `docker-compose.yml:62` |
| **Cryptography & PKCS#11** | Bouncy Castle `bcprov-jdk18on` & `bcpkix-jdk18on` `1.78.1`, XiPKI `ipkcs11wrapper:1.0.9` | `ocsp-responder/pom.xml:95-115` |
| **Observability** | Spring Boot Actuator, Micrometer Prometheus Registry, `micrometer-tracing-bridge-otel` (`probability=1.0`) | `ocsp-responder/pom.xml:80-94`, `application.yml:112-123` |
| **API Documentation** | Springdoc OpenAPI `2.6.0` (Swagger UI) + Antora static docs (`/docs/**`) | `ocsp-responder/pom.xml`, `antora-playbook.yml` |
| **Architecture Testing** | ArchUnit `1.5.1` (`ArchitectureBoundaryTest.java` — 125/125 Maven tests passing) | `ocsp-responder/pom.xml`, `ArchitectureBoundaryTest.java` |
| **Admin Console Frontend** | React `18.3.1`, Mantine `7.17.8`, React Router `6.27.0`, Axios `1.7.7`, Recharts `3.10.1`, Vite `5.4.8` | `ocsp-console/package.json` |
| **IAM (Optional Mode)** | Keycloak `24.0` (OIDC/JWT) or built-in `SELF_MANAGEMENT` (HS256 JWT + DB users + mTLS) | `docker-compose.yml:187`, `application.yml:1-7` |

### 3.2 Modular Monolith Component Map

The backend (`ocsp-responder/src/main/java/lu/incert/ocsp/`) is organized into **10 strictly bounded domain modules**, verified by `ArchitectureBoundaryTest.java` (184 Java source files total):

| Module | Key Classes | Responsibilities | Status |
| :--- | :--- | :--- | :--- |
| **`responder`** | `OcspResponderController`, `OcspResponderService` | RFC 6960 `POST /ocsp`, `GET /ocsp/{base64Request}`, Pattern A LB readiness probe `GET /ocsp/health`, ASN.1 parsing, Nonce echo, `BasicOCSPResp` assembly. | `[IMPLEMENTED]` |
| **`signing`** | `MultiProviderOcspSigner`, `CaSignerMatcher`, `OcspSignerManagementService`, `CryptoDeviceService`, `Pkcs11Provider`, `Pkcs11SessionPool`, `XiPkiPkcs11Library`, `SigningCertificateValidityService` | EJBCA-style Signer aggregate, multi-key rollover, PKCS#11 HSM session pooling, RSA/ECDSA/RSA-PSS signing strategies, per-signer `prehashInJvm`, CSR generation, cert import & EKU check, node vs. cluster deactivation. | `[IMPLEMENTED]` |
| **`status`** | `CertificateStatusService`, `RevocationStatusRepository`, `CertCheckController`, `RevocationFeedController` | Direct MariaDB `revocation_status` lookups by `(issuer_name_hash, issuer_key_hash, serial_number)`, idempotent status upsert with timestamp guard, admin cert check & feed APIs. | `[IMPLEMENTED]` |
| **`rabbitmq`** | `CertificateStatusListener`, `OutboxReconciliationService`, `ClusterControlBroadcaster`, `InboxAdminController` | AMQPS consumption from `ocsp.certificate.status` (3x retry + DLQ), Transactional Inbox (`inbox_event`), pure-RabbitMQ Outbox↔Inbox reconciliation & replay, `ocsp.cluster.control` fanout synchronization. | `[IMPLEMENTED]` |
| **`auth`** | `AuthController`, `UserManagementController`, `LocalBearerTokenAuthFilter`, `ClientCertificateAuthFilter`, `SecurityPermissions`, `SecurityConfig` | Dual-mode authentication (`SELF_MANAGEMENT` HS256 JWT + mTLS vs. `KEYCLOAK` OIDC), 4 RBAC roles, 19 fine-grained permissions, user & client-certificate management. | `[IMPLEMENTED]` |
| **`trust`** | `TrustedCaController`, `TrustedCaService`, `HotReloadableTrustManager`, `TomcatNativeMtlsConfig` | Database-managed Trusted CAs (`trusted_cas`), runtime hot-reload of Tomcat mTLS truststore without JVM restart. | `[IMPLEMENTED]` |
| **`client`** | `OcspClientController`, `OcspClientService` | Built-in RFC 6960 OCSP client tester (`/api/v1/client/check`, `/info`, `/presets`) with exact `UNKNOWN` root-cause diagnostics. | `[IMPLEMENTED]` |
| **`dashboard`** | `AdminDashboardController` | Aggregated operational KPIs (`/api/v1/admin/dashboard`, `/health`) for the React Admin Console. | `[IMPLEMENTED]` |
| **`schedule`** | `ScheduledJobsConfig` | Central `@EnableScheduling` runner executing daily signing certificate validity checks (`0 0 0 * * *`). | `[IMPLEMENTED]` |
| **`shared`** | `PortIsolationFilter`, `CanonicalizeSerialHexUseCase`, shared properties & OpenAPI config | Cross-cutting utilities and port isolation enforcement. ArchUnit enforces zero dependencies from `shared` to feature modules. | `[IMPLEMENTED]` |

### 3.3 Main API Surfaces, Authentication & Authorization

- **Public OCSP Protocol Surface (Port `8080`, unauthenticated per RFC 6960):**
  - `POST /ocsp` (`application/ocsp-request` → `application/ocsp-response`)
  - `GET /ocsp/{base64Request}` (RFC 6960 Appendix A.1 URL-encoded GET)
  - `GET /ocsp/health` (JSON readiness gate: `200 OK` when active signer & HSM ready, `503 Service Unavailable` when locked or unconfigured)
- **Administrative & Operational REST APIs (Port `8089` / `9090` when `SECURITY_PORT_ISOLATION_ENABLED=true`, authenticated):**
  - **Authentication:** `GET /api/v1/auth/config`, `GET /api/v1/auth/me`, `POST /api/v1/auth/login`, `POST /api/v1/auth/login/mtls`
  - **Signers & Keys:** `/api/v1/admin/signers/**` (CRUD, CSR generation, cert import, multi-key attach/activate/delete, token link/unlink, node/cluster activate/deactivate)
  - **Crypto Providers & HSM Devices:** `/api/v1/admin/crypto-providers/**`, `/api/v1/admin/crypto-devices/**` (provider CRUD, slot discovery, token initialization, activate/deactivate with `THIS_NODE`/`ALL_NODES`, key sync)
  - **Signing Certificates (Legacy/Direct View):** `/api/v1/admin/signing-certificates/**` (validity checks, capabilities, algorithm validation, renewal requests)
  - **Revocation, Inbox & Reconciliation:** `/api/v1/admin/certificates`, `/api/v1/admin/revocations`, `/api/v1/admin/cert-check/{serialHex}`, `/api/v1/admin/inbox/**`, `/api/v1/admin/reconciliation/verify`, `POST /api/v1/admin/reconciliation/replay`
  - **Trust & Users:** `/api/v1/admin/trusted-cas/**`, `/api/v1/admin/users/**`, `/api/v1/admin/roles`
  - **Client Tester & Telemetry:** `/api/v1/client/**`, `/api/v1/admin/dashboard`, `/actuator/health`, `/actuator/prometheus`

*(Complete endpoint inventory is provided in Appendix 13.1.)*

---

## 4. Architecture Diagrams

All diagrams below are generated directly from verified codebase components, contain **zero caching components**, and enforce the **single external KMS** constraint. Editable Mermaid (`.mmd`) and vector SVG sources are preserved in `docs/solution-architecture/diagrams/`.

### 4.1 Global System Architecture

![Figure 1 — Incert OCSP Global System Architecture](diagrams/01-global-architecture.svg)

### 4.2 Deployment & Network Zones Architecture

![Figure 2 — Production Target Deployment & Network Zones](diagrams/02-deployment-zones.svg)

### 4.3 Sequence Diagram — End-to-End OCSP Signing Request Flow

![Figure 3 — End-to-End OCSP Signing Request Flow](diagrams/03-sequence-signing-request.svg)

### 4.4 Sequence Diagram — Signer Key Generation & Certificate Issuance Flow

![Figure 4 — Signer Key Generation, CSR & Certificate Issuance Flow](diagrams/04-sequence-certificate-issuance.svg)

### 4.5 Data Flow, Reconciliation, Cluster Control & Scheduled Jobs

![Figure 5 — Event Ingestion, Reconciliation, Cluster Control & Scheduled Jobs](diagrams/05-dataflow-and-jobs.svg)

---

## 5. Deployment & High Availability

### 5.1 Current Deployment Topology (Verified in Code)

| Artifact | Purpose & Exact Configuration | Status |
| :--- | :--- | :--- |
| **`docker-compose.yml`** | Single-host Docker Compose stack on bridge network `ocsp-net` running 5 containers: `mariadb:10.11`, `rabbitmq:3.13-management` (AMQPS `:5671`), `hsm` (SoftHSM2 with 2 tokens: `ocsp-signing`, `ocsp-signing-2`), `ocsp-responder` (`:8080`, `:8089`, `:3002`), and `keycloak:24.0` (`:8081`). | `[IMPLEMENTED]` |
| **`docker-compose.utimaco.yml`** | Production HSM overlay mounting Utimaco CryptoServer R3 PKCS#11 client library (`libcs_pkcs11_R3.so`) and `cs_pkcs11_R3.cfg` into `ocsp-responder`. | `[IMPLEMENTED]` |
| **`ocsp-responder/Dockerfile`** | Multi-stage build compiling `ocsp-console` (React), Antora docs, and Maven JAR (`eclipse-temurin:25-jre`) into a single self-contained image. | `[IMPLEMENTED]` |
| **`ocsp-console/Dockerfile` + `nginx.conf`** | Optional standalone NGINX reverse proxy serving static React SPA and proxying `/api/` and `/ocsp` to a single upstream `http://ocsp-responder:8080`. | `[IMPLEMENTED]` |
| **`.github/workflows/ci.yml`** | GitHub Actions CI pipeline. *(Drift note: still references legacy `ocsp-client` Maven module and `tsc --noEmit`, which were merged/converted to JS.)* | `[PARTIAL]` |
| **Kubernetes / Helm / Terraform** | **Not present in the repository.** No Helm charts, K8s manifests, or Terraform IaC exist today. | `[PLANNED]` |

### 5.2 Load Balancer Configuration

- **In Repository Today `[PARTIAL]`:** There is **no production multi-instance Load Balancer configuration** (no HAProxy, Envoy, NGINX upstream pool, or Kubernetes Ingress) in the codebase. Only `ocsp-console/nginx.conf` exists, which proxies to a single container (`proxy_pass http://ocsp-responder:8080`).
- **Application-Level LB Readiness Support `[IMPLEMENTED]`:** `OcspResponderController.health()` (`OcspResponderController.java`) exposes a dedicated **Pattern A Load Balancer readiness gate** at `GET /ocsp/health`:
  - Returns **HTTP `200 OK`** (`{"status":"READY", ...}`) only when an active signing certificate and unlocked HSM provider are operational on that node.
  - Returns **HTTP `503 Service Unavailable`** (`HSM_DEVICE_LOCKED` or `NO_ACTIVE_SIGNING_CERT`) when a node's token is deactivated (`THIS_NODE`) or its HSM session fails — allowing any external L7 LB (HAProxy/NGINX/F5/ALB) to drain traffic from that node automatically within one health-check interval.
  - **Sticky sessions:** Not required. OCSP HTTP requests are completely stateless, and `SELF_MANAGEMENT` / `KEYCLOAK` admin APIs use stateless JWT bearer tokens.

### 5.3 Stateless vs. Stateful Components

| Component | Statefulness | Multi-Instance Behavior | Source Reference |
| :--- | :--- | :--- | :--- |
| **HTTP Request Processing (`OcspResponderController`)** | Stateless | Any instance can serve any `POST /ocsp` or `GET /ocsp/{b64}` request. | `OcspResponderController.java` |
| **PKCS#11 HSM Sessions (`Pkcs11SessionPool`)** | **Stateful per JVM** | Each responder instance maintains its own native PKCS#11 sessions and login state against the shared HSM. Deactivating a token on `ALL_NODES` uses `ClusterControlBroadcaster` (`ocsp.cluster.control` fanout) to close sessions across every node. | `Pkcs11SessionPool.java`, `ClusterControlBroadcaster.java` |
| **In-Memory Active Signer Registry (`MultiProviderOcspSigner`)** | **Stateful per JVM** (Synced via RabbitMQ Fanout) | Active signer metadata and `X509Certificate` objects are held in `CopyOnWriteArrayList` / `AtomicReference` per JVM and refreshed on startup, local mutation, or `ocsp.cluster.control` broadcast. *(Flagged as a cache deviation in Section 11.2.)* | `MultiProviderOcspSigner.java:35-36` |
| **MariaDB 10.11 (`ocsp` database)** | **Stateful (Shared Source of Truth)** | Single database instance in `docker-compose.yml`. No replication or backup automation is configured in code. | `docker-compose.yml:37-56` |
| **RabbitMQ 3.13** | **Stateful (Message Broker)** | Single broker in `docker-compose.yml`. Competing consumers on `ocsp.certificate.status`; per-node `AnonymousQueue` on `ocsp.cluster.control`. | `docker-compose.yml:61-81`, `RabbitMqConfig.java` |

### 5.4 Availability Design, Probes, Retries & Graceful Shutdown

- **Health & Readiness Probes `[IMPLEMENTED]`:**
  - `GET /ocsp/health`: OCSP-specific cryptographic readiness gate (`200` / `503`).
  - `GET /actuator/health`: Spring Boot Actuator liveness/readiness (used in `docker-compose.yml:177`).
- **Retries & Timeouts `[IMPLEMENTED]` / `[PARTIAL]`:**
  - RabbitMQ consumer retries: `3` attempts with exponential backoff (`initial-interval: 500ms`, `multiplier: 2.0`), then dead-lettered to `ocsp.certificate.status.dlq` (`application.yml:88-93`).
  - MariaDB HikariCP connection timeout: `3000ms`, pool size `15` (`application.yml:51-54`).
  - Built-in OCSP Client HTTP timeouts: connect `5s`, read `10s` (`application.yml:145-146`).
  - **Missing `[PLANNED]`:** No Resilience4j circuit breaker on HSM/DB calls, and `server.shutdown=graceful` is **not** explicitly configured in `application.yml` (defaults to Spring Boot immediate shutdown unless enabled).
- **Database HA & Backups `[PLANNED]`:** Neither MariaDB Galera/primary-replica replication nor automated `mariadb-dump` / PITR backup scripts exist in the repository.

### 5.5 Availability Model & Single Points of Failure (SPOFs)

| Component | Current Deployment | SPOF? | Failure Impact | Mitigations Within Constraints |
| :--- | :--- | :--- | :--- | :--- |
| **Single External KMS** | 1 external system (Client Constraint 2) | **YES (Accepted SPOF)** | New issuances and revocations stop propagating; **existing OCSP signing continues** using the last replicated state in MariaDB until KMS recovers. | Asynchronous RabbitMQ buffering, Transactional Outbox↔Inbox reconciliation (`OutboxReconciliationService`), DLQ replay, KMS health alerting, provider SLA. *(No secondary KMS proposed.)* |
| **PKCS#11 HSM** | Single SoftHSM2 / Utimaco R3 appliance | **YES** (unless hardware-clustered at HSM vendor layer) | Signing fails (`INTERNAL_ERROR (2)`), `/ocsp/health` returns `503`. | Hardware vendor HA (e.g., Utimaco internal failover cluster within the single HSM vendor boundary), `Pkcs11SessionPool` session recovery, Prometheus error alerting. |
| **MariaDB 10.11** | Single container (`docker-compose.yml`) | **YES** | Every OCSP lookup fails (`INTERNAL_ERROR (2)`) because there is zero cache. | Deploy MariaDB Primary + Read Replicas (Section 12.2), HikariCP tuning, ProxySQL, automated backups. |
| **RabbitMQ 3.13** | Single broker (`docker-compose.yml`) | **YES** | Revocation ingestion and `ocsp.cluster.control` fanout pause; OCSP serving continues on existing DB state. | Deploy 3-node RabbitMQ Quorum Queue cluster (`[PLANNED]`). |
| **`ocsp-responder` App** | 1 container in Compose; designed for N≥3 | **NO** (when N≥2 behind LB) | Zero downtime on single-node loss; LB removes failed node via `/ocsp/health`. | Multi-instance deployment across availability zones (`[PLANNED]`). |

### 5.6 Performance Without Cache — Hot Path Analysis

Because **no caching layer is permitted**, every OCSP request executes directly against the authoritative data and cryptographic planes. The table below quantifies exact database queries and HSM/KMS calls per request verified from code:

| Hot Path | Endpoint / Class | DB Queries per Request | HSM / KMS Calls per Request | Latency & Bottleneck Notes |
| :--- | :--- | :--- | :--- | :--- |
| **OCSP Single-Cert Lookup & Sign** | `POST /ocsp` (`OcspResponderService.java`) | **1 SELECT** on `revocation_status` using covering unique index `uq_cert_id(issuer_name_hash, issuer_key_hash, serial_number)` | **1 PKCS#11 `C_Sign`** (HSM) · **0 KMS calls** | At 1M requests/day (~11.6 req/s avg, ~100–300 req/s peak), MariaDB primary handles 1 indexed SELECT effortlessly (~0.3–1 ms). **True bottleneck is HSM `C_Sign` throughput** (RSA-2048/4096 ~200–1,000 ops/s per HSM; ECDSA P-256 ~2,000+ ops/s). Enabling `prehashInJvm=true` reduces HSM network I/O and hashing load. |
| **OCSP Multi-Cert Batch (`N` CertIDs, max 10)** | `POST /ocsp` (`OCSP_MAX_CERT_IDS=10`) | **`N` sequential SELECTs** (up to 10) on `revocation_status` | **1 PKCS#11 `C_Sign`** (signs entire `BasicOCSPResp` once) · **0 KMS calls** | `OcspResponderService` iterates per `Req` in a loop; batching into a single `WHERE ... IN (...)` query is a clean non-cache DB optimization. |
| **Admin Certificate Status Lookup** | `GET /api/v1/admin/cert-check/{serialHex}` | **1 SELECT** on `revocation_status` (canonicalized hex serial) | **0 HSM** · **0 KMS** | Low volume (operator UI). |
| **KMS Revocation Event Ingestion** | `CertificateStatusListener` → `CertificateStatusService` | **1 SELECT** (`inbox_event` idempotency) + **1 INSERT** (`inbox_event`) + **1 SELECT/UPSERT** (`revocation_status`) inside 1 `@Transactional` unit | **0 HSM** · **0 KMS** (pushed via RabbitMQ) | Write contention on `revocation_status` is minimal; indexed by `uq_cert_id`. |
| **CRL Generation / Lookup** | *Not implemented in codebase* | N/A | N/A | CRL is not present in code. |

> **Design Trade-Off Summary (Zero Cache):**
> - **Benefits:** Zero revocation staleness (immediate `REVOKED` visibility), zero cache invalidation bugs across 3+ nodes, simpler consistency model, straightforward eIDAS/PKI audit defense.
> - **Trade-Offs:** Every OCSP request incurs 1+ MariaDB round-trip and 1 HSM signature; DB connection pool (`maximum-pool-size: 15`) and HSM TPS ceiling become the direct scaling boundaries (addressed without caching via DB read replicas, HikariCP/ProxySQL tuning, ECDSA/`prehashInJvm`, and LB rate limiting in Section 12).

---

## 6. Signer Component (EJBCA-Style Capabilities)

### 6.1 Cryptographic Abstraction & Algorithms

- **Provider SPI (`CryptoProviderPort`, `PkcsProviders`, `CryptoProviderLoader`) `[IMPLEMENTED]`:** Decouples OCSP signing from vendor libraries. `Pkcs11Provider` (`ocsp-responder/src/main/java/lu/incert/ocsp/signing/pkcs11/Pkcs11Provider.java`) uses XiPKI `ipkcs11wrapper:1.0.9` to load native PKCS#11 `.so` libraries from an explicit allowlist (`hsm.allowed-library-dirs`, `application.yml:160`) to prevent arbitrary shared-library injection.
- **Supported Signing Algorithms `[IMPLEMENTED]`:**
  - **RSA PKCS#1 v1.5:** `SHA256withRSA`, `SHA384withRSA`, `SHA512withRSA`
  - **RSA-PSS:** `SHA256withRSAandMGF1`, `SHA384withRSAandMGF1`, `SHA512withRSAandMGF1`
  - **ECDSA:** `SHA256withECDSA`, `SHA384withECDSA`, `SHA512withECDSA` (P-256 / P-384 / P-521)
- **Per-Signer `prehashInJvm` Toggle `[IMPLEMENTED]`:** Persisted in `ocsp_signers.prehash_in_jvm` (`V19__signer_prehash_in_jvm.sql`). When `true`, the JVM computes the SHA-2 digest locally and sends only the 32–64 byte digest (`CKM_RSA_PKCS` / `CKM_ECDSA`) to the HSM; when `false`, the full `TBSResponseData` is hashed inside the HSM (`CKM_SHA256_RSA_PKCS` / `CKM_ECDSA_SHA256`).

### 6.2 Key Lifecycle, Multi-Key Rollover & CSR Workflow

1. **Token Binding (`ocsp_signer_tokens`, `V17`) `[IMPLEMENTED]`:** Each signer can be linked to one or more HSM tokens (`crypto_devices`) with priority ordering (`PRIMARY`, `FAILOVER`). Operators can dynamically link/unlink tokens via `POST/DELETE /api/v1/admin/signers/{id}/tokens/{deviceId}` (`OcspSignerController.java`).
2. **Keypair Generation & CSR (`POST /api/v1/admin/signers/{id}/csr`) `[IMPLEMENTED]`:** When a signer is bound to multiple tokens, the UI prompts the operator to pick the target HSM token (`deviceId`). `Pkcs11Provider` executes `C_GenerateKeyPair` (`CKA_EXTRACTABLE=false`) and signs a PKCS#10 CSR, persisting key metadata (`key_label`, `algorithm`, `public_key_pem`, `csr_pem`) in `ocsp_keys`.
3. **Zero-HSM-Call Certificate Import (`POST /api/v1/admin/signers/{id}/keys/{keyId}/cert`) `[IMPLEMENTED]`:** Validates that the uploaded X.509 certificate's `SubjectPublicKeyInfo` matches `ocsp_keys.public_key_pem` and enforces the RFC 6960 §4.2.2.2 `id-kp-OCSPSigning` (`1.3.6.1.5.5.7.3.9`) Extended Key Usage — requiring **zero HSM calls**.
4. **Multi-Key Zero-Downtime Rollover (`V18__signer_multiple_keys.sql`) `[IMPLEMENTED]`:** A signer can hold multiple keys simultaneously (e.g., active current key + staged next key). Calling `PUT /api/v1/admin/signers/{id}/keys/{keyId}/activate` atomically promotes the new key and broadcasts a reload via `ocsp.cluster.control`.
5. **Existing Key Attachment (`POST /api/v1/admin/signers/{id}/keys/{keyId}`) `[IMPLEMENTED]`:** Keys discovered via HSM sync (`POST /api/v1/admin/crypto-devices/{deviceId}/sync-keys`) can be attached to any signer without regenerating key material.

### 6.3 Runtime Signing Validation Steps (`OcspResponderService` + `CaSignerMatcher`)

For every incoming OCSP request (`OcspResponderService.java:158-250`):
1. Enforce max request size (`OCSP_MAX_REQUEST_BYTES = 10240`).
2. Parse ASN.1 `OCSPReq`; enforce `1 <= CertID count <= 10` (`OCSP_MAX_CERT_IDS`) and Nonce length `<= 32` octets (`OCSP_MAX_NONCE_OCTETS`).
3. Query MariaDB `revocation_status` for each `CertID` (no cache).
4. Match an active authorized signer using `CaSignerMatcher.java` (RFC 6960 §2.6 key-first match on `issuerKeyHash`, fallback `issuerNameHash`, plus `id-kp-OCSPSigning` EKU verification). If no active signer is authorized for the Issuing CA, throw `UnauthorizedIssuerException` → return RFC 6960 **`UNAUTHORIZED (6)`**.
5. Construct `BasicOCSPResp` with `thisUpdate = now`, `nextUpdate = now + 24h` (`OCSP_NEXT_UPDATE_WINDOW`), optional Nonce echo, and full signer certificate chain; sign via `Pkcs11Provider`.

### 6.4 Signer Audit Trail Status

- **What Exists `[PARTIAL]`:** Structured SLF4J application logs (`lu.incert.ocsp` at `INFO`), Micrometer counters (`ocsp.response.status`, `ocsp.request.error`, `ocsp.request.nonce`, `ocsp.request.duration`), and `inbox_event` persistence for KMS ingestion.
- **What Is Missing `[PLANNED]`:** There is **no dedicated tamper-evident database audit table** recording every administrative mutation (who activated/deactivated a token/signer) or every OCSP signing event.

### 6.5 EJBCA Signer Capability Matrix

| Signer / VA Capability | Status | Source Reference |
| :--- | :--- | :--- |
| PKCS#11 Crypto Token Management (init, activate, deactivate, sync keys) | `[IMPLEMENTED]` | `CryptoDeviceController.java`, `CryptoDeviceService.java` |
| Node-Scoped (`THIS_NODE`) vs. Cluster-Wide (`ALL_NODES`) Deactivation | `[IMPLEMENTED]` | `CryptoDeviceService.java`, `OcspSignerManagementService.java`, `ClusterControlBroadcaster.java` |
| Multi-Key Per Signer & Zero-Downtime Key Rollover | `[IMPLEMENTED]` | `V18__signer_multiple_keys.sql`, `OcspSignerController.java` |
| Interactive Signer Topology Graph (Signer → Tokens → Keys → Certs) | `[IMPLEMENTED]` | `ocsp-console/src/pages/SignerDetailPage.js` |
| RFC 6960 §2.6 Key-First Matching & `id-kp-OCSPSigning` EKU Enforcement | `[IMPLEMENTED]` | `CaSignerMatcher.java`, `OcspResponderService.java` |
| Per-Signer `prehashInJvm` & Algorithm Selection (RSA / RSA-PSS / ECDSA) | `[IMPLEMENTED]` | `V19__signer_prehash_in_jvm.sql`, `Pkcs11Provider.java` |
| Signing Certificate Expiry Monitoring (Daily Cron + 3-Day Alert) | `[IMPLEMENTED]` | `ScheduledJobsConfig.java`, `SigningCertificateValidityService.java` |
| CA Hierarchy / Certificate Profiles / End-Entity Templates | `[PLANNED]` *(Out of scope — owned by External Single KMS)* | External KMS responsibility |
| CRL / Delta-CRL Generation & Distribution | *Not in codebase* | Not implemented (excluded from roadmap per scope note) |
| M-of-N Dual-Control / Key Ceremony Approval Workflow | `[PLANNED]` | Not implemented |

---

## 7. KMS / HSM Integration & Communication

### 7.1 Single External KMS Communication (RabbitMQ AMQPS)

Incert OCSP integrates with **one authoritative External KMS** exclusively through **asynchronous RabbitMQ AMQPS (port `5671`, mutual TLS)** (`application.yml:71-93,126-136`):

- **Zero Direct HTTP Calls to KMS `[IMPLEMENTED]`:** The responder holds no KMS URL, REST client, or API token.
- **Transport Security `[IMPLEMENTED]`:** Mutual TLS using PKCS#12 client keystore (`RABBITMQ_SSL_KEYSTORE`) and truststore (`RABBITMQ_SSL_TRUSTSTORE`) with hostname verification enabled (`RABBITMQ_SSL_VERIFY_HOSTNAME=true`).
- **Topology & Contracts (`RabbitMqConfig.java`, `application.yml:126-136`):**
  1. **Status Ingestion:** Exchange `incert.certificate.status` → Routing Key `incert.certificate.status.v1` → Queue `ocsp.certificate.status`. On failure after 3 retries (`500ms`, `1000ms`, `2000ms`), messages route to DLX `incert.certificate.status.dlx` → `ocsp.certificate.status.dlq`.
  2. **Outbox↔Inbox Reconciliation:** KMS publishes manifests to `ocsp.reconciliation.manifest` (`incert.reconciliation.manifest.v1`). `OutboxReconciliationService` diffs received `eventId`s against MariaDB `inbox_event` (`GET /api/v1/admin/reconciliation/verify`) and requests targeted replays on `kms.reconciliation.request` (`POST /api/v1/admin/reconciliation/replay`).
- **Single-KMS SPOF Mitigations (Within Single-KMS Boundary):** Durable RabbitMQ queues buffer events during KMS or responder restarts; `inbox_event` guarantees idempotent replay; `OutboxReconciliationService` detects and heals missed deliveries; OCSP serving continues uninterrupted from MariaDB during KMS maintenance windows.

### 7.2 PKCS#11 HSM Integration

- **Protocol & Library `[IMPLEMENTED]`:** In-process JNI via XiPKI `ipkcs11wrapper:1.0.9` loading either SoftHSM2 (`libsofthsm2.so`, dev/test) or Utimaco CryptoServer R3 (`libcs_pkcs11_R3.so`, production overlay `docker-compose.utimaco.yml`).
- **Session Pooling (`Pkcs11SessionPool.java`) `[IMPLEMENTED]`:** Reuses authenticated `CK_SESSION_HANDLE` connections across concurrent HTTP threads, avoiding expensive per-request `C_OpenSession` / `C_Login` overhead.
- **Key-Never-Leaves-HSM Guarantee `[IMPLEMENTED]`:** Keys are created with `CKA_TOKEN=true`, `CKA_PRIVATE=true`, `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, `CKA_SIGN=true`. All signing executes inside the HSM via `C_SignInit` / `C_Sign`.
- **PIN & Secret Handling `[IMPLEMENTED]` / `[PARTIAL]`:** HSM User PINs are passed as `char[]` at runtime and wiped (`Arrays.fill(pin, '\0')`) after `C_Login`. In `HSM_MODE=DATABASE`, tokens stay locked after JVM restart until an administrator activates them via `POST /api/v1/admin/crypto-devices/{deviceId}/activate` (PIN is **not** persisted in MariaDB).
- **Deviation Flagged (Single-KMS Constraint):** While the external KMS is strictly single-provider, the internal PKCS#11 layer (`PkcsProviders.java`, `MultiProviderOcspSigner.java:268-285`) supports binding multiple HSM tokens (`PRIMARY`/`FAILOVER`) and includes a software-key dev fallback (`SoftwareKeyOcspSigner.java` when `hsm.enabled=false`). See Section 11.3 for full disclosure.

---

## 8. Background Jobs & Schedulers

### 8.1 Complete Inventory of Scheduled Jobs & Async Listeners

| Job / Listener | Class & File Path | Trigger / Schedule | Idempotency | Failure Handling | Multi-Instance Locking | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Daily Signing Certificate Validity Check** | `ScheduledJobsConfig.runDailySigningCertificateValidityJob()` (`schedule/ScheduledJobsConfig.java:23`) | `@Scheduled(cron = "${ocsp.jobs.signing-cert-validity.cron:0 0 0 * * *}")` + `ApplicationReadyEvent` + manual `POST /validity/check` | Read-only check (naturally idempotent; updates local `AtomicReference<Instant>` and logs warnings) | Logs `WARN`/`ERROR` when cert expires within `alert-threshold-days` (`3` days) | **NONE (No ShedLock / DB Lock)** — every instance executes concurrently at 00:00 and emits duplicate alerts | `[IMPLEMENTED]` |
| **Certificate Status Event Consumer** | `CertificateStatusListener` (`rabbitmq/listener/CertificateStatusListener.java`) | Event-driven AMQPS listener on `ocsp.certificate.status` | **Strictly idempotent** via `inbox_event` PK (`event_id`) + `eventTimestamp` out-of-order guard | 3 retries (`500ms * 2.0`), then rejected to DLQ (`ocsp.certificate.status.dlq`) | Competing consumers (RabbitMQ delivers each message to 1 instance; DB unique PK prevents race duplicates) | `[IMPLEMENTED]` |
| **Outbox Manifest Consumer** | `OutboxReconciliationService.onOutboxManifest()` (`rabbitmq/service/OutboxReconciliationService.java`) | Event-driven AMQPS listener on `ocsp.reconciliation.manifest` | Overwrites `latestManifestRef` in memory | Standard AMQP error handling | Competing consumer (**caveat:** only the receiving node holds `latestManifestRef` in memory!) | `[PARTIAL]` |
| **Cluster Control Fanout Listener** | `ClusterControlBroadcaster.onClusterControlMessage()` (`rabbitmq/service/ClusterControlBroadcaster.java`) | Event-driven AMQPS fanout on `ocsp.cluster.control` (per-node `AnonymousQueue`) | Idempotent reload; ignores events where `originNodeId == localNodeId` | Logs error; node state can be resynced via admin reload | Broadcast to **all** instances by design | `[IMPLEMENTED]` |

---

## 9. Security Architecture

| Security Domain | Implementation Details (Verified in Code) | Source Reference | Status |
| :--- | :--- | :--- | :--- |
| **Dual-Mode Authentication** | Configurable via `APP_AUTH_MODE`: **`SELF_MANAGEMENT`** (HS256 local JWT with configurable expiration `PT8H`, BCrypt DB users, optional mTLS cert login) or **`KEYCLOAK`** (OAuth2 Resource Server validating OIDC JWTs via `jwk-set-uri` and `issuer-uri`). | `application.yml:1-7,95-100`, `LocalBearerTokenAuthFilter.java`, `SecurityConfig.java` | `[IMPLEMENTED]` |
| **RBAC & Fine-Grained Permissions** | 4 roles (`ROLE_ADMIN`, `ROLE_AGENT`, `ROLE_OPERATOR`, `ROLE_AUDITOR`) mapped to **19 granular permissions** (`SecurityPermissions.java`), enforced via `@PreAuthorize` on all admin controllers. | `SecurityPermissions.java`, `V8__users_and_roles.sql`, `V9__dual_mode_identity.sql` | `[IMPLEMENTED]` |
| **Native Tomcat mTLS & Hot-Reload Truststore** | When `SECURITY_TLS_CLIENT_CERT_AUTH_ENABLED=true`, `TomcatNativeMtlsConfig` binds `HotReloadableTrustManager` backed by `trusted_cas` table (`TrustedCaService`), authenticating admin clients by X.509 certificate (`ClientCertificateAuthFilter`) without restarting the JVM. | `TomcatNativeMtlsConfig.java`, `HotReloadableTrustManager.java`, `ClientCertificateAuthFilter.java` | `[IMPLEMENTED]` |
| **Network Port Isolation** | `PortIsolationFilter` isolates public RFC 6960 traffic (`/ocsp/**`) on `ocsp-port` (`8080`) from admin UI, REST APIs, Swagger, and Actuator on `admin-port` (`8089`/`9090`). *(Disabled by default in dev: `SECURITY_PORT_ISOLATION_ENABLED=false`.)* | `PortIsolationFilter.java`, `application.yml:19-22` | `[IMPLEMENTED]` |
| **Transport & Broker Encryption** | RabbitMQ defaults to AMQPS mTLS (`port 5671`, `verify-hostname=true`). Error stacktraces and messages are suppressed in HTTP responses (`server.error.include-stacktrace: never`). | `application.yml:76-84,108-110` | `[IMPLEMENTED]` |
| **Input & Protocol Hardening** | Strict ASN.1 bounds (`OCSP_MAX_REQUEST_BYTES=10240`, `OCSP_MAX_CERT_IDS=10`, `OCSP_MAX_NONCE_OCTETS=32`), PKCS#11 library path allowlist (`HSM_ALLOWED_LIBRARY_DIRS`), parameterized JPA/SQL queries. | `application.yml:139-141,160`, `OcspResponderService.java` | `[IMPLEMENTED]` |
| **Secrets Management** | Environment variables + mounted PKCS#12 files in `docker-compose.yml` (default dev passwords present as fallbacks). No Vault/KMS secret-store integration in code. | `docker-compose.yml`, `application.yml` | `[PARTIAL]` |
| **API Rate Limiting / WAF** | **Not implemented in application code.** Must be enforced at the external L7 Load Balancer / API Gateway. | N/A | `[PLANNED]` |

---

## 10. Observability & Operations

### 10.1 Logging, Metrics & Distributed Tracing

- **Structured Logging `[IMPLEMENTED]`:** SLF4J/Logback console logging (`%d{yyyy-MM-dd HH:mm:ss.SSS} [%thread] %-5level %logger{36} - %msg%n`, `application.yml:162-167`). JSON log formatting (Logstash encoder) is not configured yet.
- **Micrometer & Prometheus Metrics `[IMPLEMENTED]`:** Exposed at `/actuator/prometheus` and `/actuator/metrics` (`application.yml:112-120`). Verified custom business metrics:
  - `ocsp.request.duration` (Timer — end-to-end OCSP latency) — `OcspResponderService.java`
  - `ocsp.response.status` (Counter — tagged by RFC 6960 status: `GOOD`, `REVOKED`, `UNKNOWN`, `UNAUTHORIZED`, etc.) — `OcspResponderService.java`
  - `ocsp.request.error` (Counter — malformed/internal errors) — `OcspResponderService.java`
  - `ocsp.request.nonce` (Counter — nonce presence tracking) — `OcspResponderService.java`
  - `ocsp.sync.applied` & `ocsp.sync.skipped` (Counters — RabbitMQ revocation ingestion) — `CertificateStatusService.java`
- **OpenTelemetry Tracing `[IMPLEMENTED]`:** `micrometer-tracing-bridge-otel` is wired with `management.tracing.sampling.probability: 1.0` (`application.yml:121-123`). *(Note: 100% sampling should be lowered to 1–5% in high-volume production to avoid telemetry overhead.)*

### 10.2 Operational Procedures Status

- **Database Schema Upgrades `[IMPLEMENTED]`:** Managed automatically by Flyway (`V1` through `V19`, `spring.jpa.hibernate.ddl-auto=validate`).
- **Backup, Restore & Disaster Recovery `[PLANNED]`:** No automated MariaDB backup scripts, HSM key backup procedures, or DR runbooks exist in the repository.

---

## 11. Current Limitations & Constraint Deviations

### 11.1 Architectural & Operational Gaps

1. **No Production Infrastructure-as-Code or LB Config:** Only `docker-compose.yml` and single-upstream `ocsp-console/nginx.conf` exist; no HAProxy/NGINX multi-node LB, Kubernetes/Helm, or Terraform manifests.
2. **Single-Node MariaDB & RabbitMQ in Compose:** Both data stores are single-instance SPOFs in current deployment files.
3. **No Distributed Scheduler Lock:** `ScheduledJobsConfig` runs without ShedLock, causing duplicate midnight validity checks across multi-instance clusters.
4. **In-Memory Reconciliation Manifest:** `OutboxReconciliationService.latestManifestRef` is stored only in the receiving node's JVM heap — in a 3-node cluster, calling `/reconciliation/verify` on a different node may see `null` until persisted to MariaDB.
5. **No Graceful Shutdown Configuration:** `server.shutdown=graceful` is not set in `application.yml`; rolling restarts may abort in-flight HSM signing calls.
6. **No Immutable Admin/Signing Audit Table:** Audit trail relies on ephemeral stdout logs rather than a dedicated database audit log.
7. **CI Pipeline Drift:** `.github/workflows/ci.yml` references removed `ocsp-client` module and `tsc --noEmit`.

### 11.2 Deviations from Client Constraint 1 ("NO CACHE")

While `V4__remove_cache.sql` cleanly removed OCSP response caching and **no Redis, Memcached, Caffeine, Guava, or `@Cacheable` exists**, our codebase scan identified **8 in-memory/static caching mechanisms** that must be reviewed with the client:

| # | File Path & Symbol | What Is Cached | Classification & Recommendation |
| :--- | :--- | :--- | :--- |
| 1 | `ocsp-responder/src/main/java/lu/incert/ocsp/signing/hsm/MultiProviderOcspSigner.java:35-36` (`stateRef`, `registeredSigners`) | Active signing certificates and signer metadata held in JVM memory (`AtomicReference`, `CopyOnWriteArrayList`), refreshed on startup/mutation/`ocsp.cluster.control` fanout. | **Deviation from strict "every metadata read from DB" rule.** Recommend confirming with client whether RabbitMQ-fanout-invalidated signer metadata is acceptable, or refactoring to read `ocsp_signers`/`ocsp_keys` directly from MariaDB per request. |
| 2 | `ocsp-responder/src/main/java/lu/incert/ocsp/trust/service/TrustedCaService.java:40` (`activeTrustedCas`) | Active Trusted CA `X509Certificate` list in `CopyOnWriteArrayList`. | **Deviation (CA config in memory).** Used by `HotReloadableTrustManager` for TLS handshakes; confirm acceptance or reload via `ocsp.cluster.control` fanout on CA updates. |
| 3 | `ocsp-responder/src/main/java/lu/incert/ocsp/signing/pkcs11/Pkcs11Provider.java:45-46` (`cachedMechanisms`, `cachedKeyHandles`) | PKCS#11 `MechanismInfo` map and `ConcurrentHashMap<String, CachedPrivateKey>` HSM object handles. | **Deviation (HSM key-metadata handle cache).** Eliminates `C_FindObjects` per signature (evicted on `CKR_OBJECT_HANDLE_INVALID`). Confirm if low-level PKCS#11 handle caching is permitted or must be disabled. |
| 4 | `ocsp-responder/src/main/java/lu/incert/ocsp/signing/pkcs11/XiPkiPkcs11Library.java:41` (`MODULE_CACHE`) | Loaded native `.so` `PKCS11` library handles (`ConcurrentHashMap`). | **Low-level native driver singleton** (required by PKCS#11 `C_Initialize` spec; cannot reload `.so` per request). Confirm exemption. |
| 5 | `ocsp-responder/src/main/java/lu/incert/ocsp/signing/pkcs11/Pkcs11ModuleRegistry.java:23` (`modulesByPath`) | Loaded PKCS#11 module wrappers by filesystem path. | **Low-level native driver registry.** Same as #4; confirm exemption. |
| 6 | `ocsp-responder/src/main/java/lu/incert/ocsp/rabbitmq/service/OutboxReconciliationService.java:47` (`latestManifestRef`) | Latest KMS reconciliation manifest in `AtomicReference`. | **Deviation & multi-node bug.** Recommend persisting manifests to MariaDB instead of JVM memory. |
| 7 | `ocsp-responder/src/main/java/lu/incert/ocsp/signing/service/SigningCertificateValidityService.java:40` (`lastCheckedAtRef`) | Timestamp of last validity scan in `AtomicReference`. | **Minor operational state.** Recommend persisting in DB alongside ShedLock. |
| 8 | `ocsp-console/nginx.conf:50-53` (`expires 1y; Cache-Control "public, immutable"`) | Browser HTTP caching of static React JS/CSS/image assets only. *(Note: `/ocsp` responses emit zero `Cache-Control` headers.)* | **Static UI assets only.** Confirm exemption or remove `expires 1y` if strict zero HTTP cache applies even to SPA bundles. |

### 11.3 Deviations from Client Constraint 2 ("SINGLE KMS")

The external KMS integration is strictly **single-KMS** (one RabbitMQ event producer, zero secondary KMS). However, the internal PKCS#11 HSM layer contains multi-provider/failover constructs disclosed below:

| # | File Path & Symbol | Logic Found | Recommendation |
| :--- | :--- | :--- | :--- |
| 1 | `ocsp-responder/src/main/java/lu/incert/ocsp/signing/hsm/MultiProviderOcspSigner.java:268-285` (`resolveFailoverProvider`) | Automatic failover across multiple HSM tokens (`PRIMARY` → `FAILOVER` in `ocsp_signer_tokens`). | Confirm whether failover between slots/tokens on the **same** HSM vendor is desired, or restrict signers to a single token binding. |
| 2 | `ocsp-responder/src/main/java/lu/incert/ocsp/signing/provider/PkcsProviders.java` & `CryptoProviderLoader.java` | SPI registry supporting multiple `CryptoProviderPort` instances (unit-tested with a mock `AWS_KMS` provider in `MultiProviderOcspSignerTest.java:220-249`, though no real cloud KMS exists in `src/main`). | Keep single PKCS#11 HSM configured in production; remove unused SPI extensibility if policy forbids multi-provider code paths. |
| 3 | `ocsp-responder/src/main/java/lu/incert/ocsp/signing/hsm/SoftwareKeyOcspSigner.java` | Software-key signing fallback activated when `hsm.enabled=false`. | Disable/block `hsm.enabled=false` in production profile to guarantee strict HSM-only signing. |

---

## 12. Roadmap `[PLANNED]`

All roadmap items below strictly respect **Client Constraint 1 (No Cache)**, **Client Constraint 2 (Single KMS)**, and the **Scope Note** (no OCSP scaling, CRL distribution, or CDN items).

| Priority | Roadmap Item `[PLANNED]` | Technical Approach (Zero-Cache, Single-KMS Compliant) |
| :--- | :--- | :--- |
| **P0 — Immediate** | **Production L7 Load Balancer & Rate Limiting** | Deploy HAProxy/NGINX/Envoy in DMZ routing `:8080` (`/ocsp`) with `GET /ocsp/health` probes, `server.shutdown=graceful`, and **LB-layer token-bucket rate limiting** (preferred over DB-backed rate limiting, which would add write IOPS to MariaDB). Fix `.github/workflows/ci.yml` drift. |
| **P0 — Immediate** | **MariaDB HA & Read Replicas (Zero-Cache Read Scaling)** | Deploy MariaDB Primary + 2 asynchronous/semi-synchronous Read Replicas behind ProxySQL or Spring `AbstractRoutingDataSource`: route `RevocationStatusRepository` reads to replicas and `CertificateStatusService` / admin writes to primary. Monitor replication lag (`Seconds_Behind_Master < 500ms`) with automatic fallback to primary if lag exceeds threshold. |
| **P0 — Immediate** | **HikariCP & Query Optimization** | Tune `maximum-pool-size` (`30–50` per node, sized against MariaDB `max_connections`), set `leak-detection-threshold`, and batch multi-`CertID` OCSP lookups into a single `IN (...)` query (reducing up to 10 DB round-trips to 1 without caching). |
| **P1 — Short Term** | **Distributed Scheduler Lock & DB-Backed Reconciliation** | Add ShedLock (JDBC lock table in MariaDB) to `ScheduledJobsConfig` so only 1 node executes daily validity checks, and persist `OutboxReconciliationService` manifests in MariaDB instead of JVM heap. |
| **P1 — Short Term** | **Horizontal Auto-Scaling & Multi-AZ Deployment** | Package Kubernetes Helm charts / Terraform modules with PodDisruptionBudgets, multi-AZ topology spread, `SECURITY_PORT_ISOLATION_ENABLED=true`, and automated readiness probes on `/ocsp/health`. |
| **P1 — Short Term** | **Single-KMS & HSM Resilience (No Secondary KMS)** | Add Resilience4j timeouts, exponential backoff, and bulkhead throttling on PKCS#11 HSM calls; configure RabbitMQ 3-node Quorum Queue cluster for durable Single-KMS event buffering; alert on KMS ingestion lag & DLQ depth. |
| **P2 — Medium Term** | **SLO Dashboards, Alerting & Immutable Audit Log** | Build Grafana dashboards & Prometheus Alertmanager rules (p95/p99 `ocsp.request.duration`, `503` `/ocsp/health` state, DLQ > 0, cert expiry < 14 days, MariaDB replica lag); reduce OpenTelemetry sampling to 1–5%; add append-only DB `audit_log` table for all admin actions. |
| **P2 — Medium Term** | **M-of-N Dual-Control Key Ceremony** | Implement four-eyes approval workflow in `ocsp-responder` + `ocsp-console` for sensitive operations (token initialization, key generation, signer activation/deactivation, CA trust updates). |
| **P3 — Long Term** | **Disaster Recovery (RPO/RTO) & Automated Backups** | Automated encrypted MariaDB PITR backups (target RPO ≤ 5 min, RTO ≤ 30 min), documented HSM backup/restore ceremony, and quarterly DR failover drills. |

---

## 13. Appendices

### 13.1 Complete REST Endpoint Index

| Module / Controller | HTTP Method & Path | Auth / Scope |
| :--- | :--- | :--- |
| **`OcspResponderController`** | `POST /ocsp`, `GET /ocsp/{base64Request}`, `GET /ocsp/health` | Public (`:8080`) |
| **`AuthController`** | `GET /api/v1/auth/config`, `GET /api/v1/auth/me`, `POST /api/v1/auth/login`, `POST /api/v1/auth/login/mtls` | Public / Auth |
| **`OcspSignerController`** | `GET/POST /api/v1/admin/signers`, `GET/PUT/DELETE /{id}`, `GET /keys`, `GET/POST /{id}/csr`, `GET/POST /{id}/cert`, `POST /{id}/keys/{keyId}`, `POST /{id}/keys/{keyId}/cert`, `PUT /{id}/keys/{keyId}/activate`, `DELETE /{id}/keys/{keyId}`, `POST/DELETE /{id}/tokens/{deviceId}`, `PUT /{id}/activate`, `PUT /{id}/deactivate` | Admin RBAC (`SIGNER_*`) |
| **`CryptoDeviceController`** | `GET/POST /api/v1/admin/crypto-providers`, `PUT/DELETE /{id}`, `GET /allowed-dirs`, `GET /{id}/slots`, `POST /{id}/tokens/initialize`, `GET/POST /crypto-devices`, `PUT/DELETE /{id}`, `POST /{deviceId}/activate`, `POST /{deviceId}/deactivate`, `POST /{deviceId}/sync-keys` | Admin RBAC (`HSM_*`) |
| **`SigningCertificateController`** | `GET/POST /api/v1/admin/signing-certificates`, `GET /active`, `PUT /{id}/activate`, `PUT /{id}/deactivate`, `DELETE /{id}`, `GET /hsm-info`, `GET /providers`, `GET /providers/{id}/capabilities`, `POST /check-algorithm`, `POST /csr`, `GET /validity`, `POST /validity/check`, `POST /{id}/renew-request` | Admin RBAC |
| **`InboxAdminController`** | `GET /api/v1/admin/certificates`, `GET /inbox`, `GET /inbox/stats`, `GET /reconciliation/verify`, `POST /reconciliation/replay` | Admin RBAC |
| **`CertCheckController` / `RevocationFeedController`** | `GET /api/v1/admin/cert-check/{serialHex}`, `GET /api/v1/admin/revocations` (alias `/revocation-feed`) | Admin RBAC |
| **`TrustedCaController`** | `GET/POST /api/v1/admin/trusted-cas`, `PUT /{id}/enabled`, `DELETE /{id}` | Admin RBAC |
| **`UserManagementController`** | `GET/POST /api/v1/admin/users`, `GET /roles`, `PUT/DELETE /users/{id}`, `PUT /users/{id}/enabled`, `POST /users/{id}/reset-password`, `GET/POST /users/{id}/certificates`, `DELETE /users/{id}/certificates/{certId}` | Admin RBAC (`USER_*`) |
| **`OcspClientController` / `AdminDashboardController`** | `POST /api/v1/client/check`, `GET /api/v1/client/info`, `GET /api/v1/client/presets`, `GET /api/v1/admin/dashboard`, `GET /api/v1/admin/health` | Authenticated |

### 13.2 Key Environment Variables Reference (`application.yml`, `docker-compose.yml`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `OCSP_NODE_ID` | `ocsp-node-1` | Unique node identifier for `ocsp.cluster.control` fanout origin filtering. |
| `APP_AUTH_MODE` | `KEYCLOAK` (`SELF_MANAGEMENT` in Compose) | Switches between local HS256 JWT + mTLS and Keycloak OIDC. |
| `SECURITY_PORT_ISOLATION_ENABLED` | `false` | Enables strict `:8080` (OCSP) vs. `:8089`/`:9090` (Admin) port isolation. |
| `SECURITY_TLS_CLIENT_CERT_AUTH_ENABLED` | `false` | Enables native Tomcat mTLS using `HotReloadableTrustManager`. |
| `MARIADB_HOST` / `PORT` / `DB` / `USER` / `PASSWORD` | `localhost:3307/ocsp` | Authoritative MariaDB connection parameters. |
| `RABBITMQ_HOST` / `PORT` / `TLS_ENABLED` | `localhost:5671`, `true` | Single-KMS AMQPS mTLS broker connection. |
| `HSM_ENABLED` / `HSM_MODE` | `true` / `DATABASE` | Enables PKCS#11 HSM mode with DB-backed provider/device metadata. |
| `HSM_ALLOWED_LIBRARY_DIRS` | `/usr/lib/softhsm,.../opt/utimaco` | Filesystem allowlist for PKCS#11 `.so` libraries. |
| `OCSP_NEXT_UPDATE_WINDOW` | `PT24H` | RFC 6960 `nextUpdate` validity window. |
| `OCSP_MAX_REQUEST_BYTES` / `MAX_CERT_IDS` / `MAX_NONCE_OCTETS` | `10240` / `10` / `32` | Protocol DoS protection bounds. |
| `OCSP_JOB_SIGNING_CERT_VALIDITY_CRON` | `0 0 0 * * *` | Daily signing certificate expiry check schedule (alert threshold `3` days). |

### 13.3 Database Schema Summary (Flyway Migrations `V1`–`V19`)

| Migration(s) | Core Tables & Schema Evolution |
| :--- | :--- |
| `V1`, `V3`, `V4` | `revocation_status` (indexed by `uq_cert_id(issuer_name_hash, issuer_key_hash, serial_number)`). **`V4__remove_cache.sql` explicitly drops all legacy cache tables.** |
| `V5`, `V7` | `inbox_event` (UUID `event_id` PK, payload, delivery tag) for idempotent KMS RabbitMQ ingestion and reconciliation. |
| `V6`, `V12`, `V13` | `signing_certificates` (X.509 PEM, issuer hashes, provider ID, active flag, normalized UTC `DATETIME` columns). |
| `V8`, `V9`, `V10` | Dual-mode RBAC identity tables (`users`, `roles`, `user_roles`, `user_certificates` for mTLS admin login). |
| `V11` | `trusted_cas` for DB-managed mTLS trust anchors (`HotReloadableTrustManager`). |
| `V14`, `V15` | `crypto_providers` (PKCS#11 library path, optional wrapper) and `crypto_devices` (slot, token label, active flag). |
| `V16`, `V17`, `V18`, `V19` | `ocsp_signers` (signer aggregate + `prehash_in_jvm`), `ocsp_signer_tokens` (ordered token bindings), `ocsp_keys` (multi-key per signer for zero-downtime rollover). |

### 13.4 Glossary & Primary Source File Index

- **CertID:** RFC 6960 triplet `(issuerNameHash, issuerKeyHash, serialNumber)` uniquely identifying a certificate.
- **EKU (`id-kp-OCSPSigning`):** OID `1.3.6.1.5.5.7.3.9` authorizing a delegated certificate to sign OCSP responses.
- **PKCS#11:** Cryptographic Token Interface Standard (OASIS) used to communicate with SoftHSM2 and Utimaco R3 HSMs.
- **Transactional Inbox:** Database-backed deduplication table (`inbox_event`) ensuring at-least-once RabbitMQ delivery yields exactly-once state updates.
- **Key Source References:** `ocsp-responder/pom.xml`, `ocsp-responder/src/main/resources/application.yml`, `docker-compose.yml`, `docker-compose.utimaco.yml`, `ocsp-console/nginx.conf`, `OcspResponderService.java`, `MultiProviderOcspSigner.java`, `CaSignerMatcher.java`, `Pkcs11Provider.java`, `OcspSignerManagementService.java`, `CryptoDeviceService.java`, `CertificateStatusService.java`, `CertificateStatusListener.java`, `OutboxReconciliationService.java`, `ClusterControlBroadcaster.java`, `ScheduledJobsConfig.java`, `SigningCertificateValidityService.java`, `PortIsolationFilter.java`, `SecurityPermissions.java`, `ArchitectureBoundaryTest.java`.

