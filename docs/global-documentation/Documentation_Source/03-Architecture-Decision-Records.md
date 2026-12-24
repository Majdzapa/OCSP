# Incert OCSP Responder — Architecture Decision Records (ADR Compendium)

**Document Version:** 2.0  
**Date:** 2026-12-24  
**Origin Classification:** ADRs `001`–`011` are **Documented Original Decisions** from `docs/adr/`; ADRs `012`–`015` are **Current / Inferred Architectural Justifications** reconstructed from verified code and configuration.

---

## Summary Index

| ID | Title | Status | Origin |
| :--- | :--- | :--- | :--- |
| **ADR-001** | Apache Kafka over RabbitMQ for Certificate Status Streaming | **Superseded by ADR-005** | Documented (`docs/adr/ADR-001`) |
| **ADR-002** | Modular Monolith (Spring Modulith) over Microservices | **Superseded by ADR-006** | Documented (`docs/adr/ADR-002`) |
| **ADR-003** | SoftHSM2 (PKCS#11) for OCSP Response Signing | **Accepted** (Evolved via ADR-012) | Documented (`docs/adr/ADR-003`) |
| **ADR-004** | Transactional Outbox Pattern for Certificate Events | **Accepted** | Documented (`docs/adr/ADR-004`) |
| **ADR-005** | RabbitMQ Broker and Pure Asynchronous Event Synchronization | **Accepted** | Documented (`docs/adr/ADR-005`) |
| **ADR-006** | Decoupling OCSP Responder and OCSP Client | **Accepted** | Documented (`docs/adr/ADR-006`) |
| **ADR-007** | Admin API Authentication and Console Login Protection | **Accepted** | Documented (`docs/adr/ADR-007`) |
| **ADR-008** | RabbitMQ Strict Mutual TLS (mTLS) | **Accepted** | Documented (`docs/adr/ADR-008`) |
| **ADR-009** | Dynamic OCSP Signing Certificate Hot Rotation | **Accepted** | Documented (`docs/adr/ADR-009`) |
| **ADR-010** | Configurable Authentication Mode (Keycloak OIDC vs Self-Managed) | **Accepted** | Documented (`docs/adr/ADR-010`) |
| **ADR-011** | OCSP Login TLS Activation / Deactivation & Certificate Auth | **Accepted** | Documented (`docs/adr/ADR-011`) |
| **ADR-012** | Multi-HSM Architecture via `ipkcs11wrapper` + `p11-kit` Unix Socket | **Accepted** | Current / Inferred |
| **ADR-013** | Dual-Database Support (MariaDB & PostgreSQL) via Flyway `{vendor}` | **Accepted** | Current / Inferred |
| **ADR-014** | Agentless OpenTelemetry on Java 25 (`spring-boot-starter-opentelemetry`) | **Accepted** | Current / Inferred |
| **ADR-015** | Port Isolation & Pattern 2 Runtime HSM PIN Activation | **Accepted** | Current / Inferred |

---

## Documented Original ADRs (ADR-001 to ADR-011)

- **ADR-001 (Superseded by ADR-005):** Originally selected Apache Kafka KRaft for partitioned ordering (`issuerKeyHash:serialNumber`) and replay, before being superseded because Kafka introduced disproportionate infrastructure overhead for OCSP status volumes.
- **ADR-002 (Superseded by ADR-006):** Consolidated four separate microservices into a single modular monolith with ArchUnit boundaries (`ArchitectureBoundaryTest`), later refined by ADR-006 to clarify responder vs client separation.
- **ADR-003 (Accepted):** Moved OCSP signing from remote KMS HTTP calls onto local PKCS#11 HSM tokens (`CKA_EXTRACTABLE=false`), eliminating network round-trips and single-point-of-failure coupling on the hot path.
- **ADR-004 (Accepted):** Adopted Transactional Outbox in the KMS (`outbox_event`) paired with Transactional Inbox (`inbox_event`) in `ocsp-responder` (`CertificateStatusConsumerService`), preventing dual-write divergence between MariaDB/PostgreSQL and RabbitMQ.
- **ADR-005 (Accepted):** Standardized on RabbitMQ (`incert.certificate.status` -> `ocsp.certificate.status` + `ocsp.certificate.status.dlq`), removed responder-to-KMS REST polling, and enforced monotonic per-serial `sequence` numbers.
- **ADR-006 (Accepted):** Separated OCSP responder server logic (`responder`) from OCSP client verification (`client`), while preserving an embedded tester UI/API under `/api/v1/client/**` with SSRF protection.
- **ADR-007 (Accepted):** Kept `/ocsp/**` public per RFC 6960 while securing `/api/v1/admin/**` and React `ocsp-console` routes via Spring Security (`SecurityConfig` + `ProtectedRoute`).
- **ADR-008 (Accepted):** Enforced RabbitMQ AMQPS `:5671` with `verify_peer` and `fail_if_no_peer_cert = true`, using PKCS#12 client/broker certificates (`client-keystore.p12`, `client-truststore.p12`).
- **ADR-009 (Accepted):** Enabled hot rotation of OCSP signing certificates (`signing_certificates` / `ocsp_signers` + `ocsp_keys`) without restarting the responder, broadcast across nodes via `ocsp.cluster.control`.
- **ADR-010 (Accepted):** Introduced `app.auth.mode` (`KEYCLOAK` OIDC/JWKS vs `SELF_MANAGEMENT` HS256 JWT + local DB users). In `KEYCLOAK` mode, local user CRUD mutations return `409 Conflict` (`UserManagementController`).
- **ADR-011 (Accepted):** Added runtime/config TLS toggling (`security.tls.enabled`, `security.tls.client-cert-auth-enabled`) and `POST /api/v1/auth/login/mtls` backed by `HotReloadableTrustManager` (`trusted_cas`).

---

## Current / Inferred ADRs (ADR-012 to ADR-015)

### ADR-012: Multi-HSM Architecture via `ipkcs11wrapper` + `p11-kit`
- **Context:** SunPKCS11 (`jdk.crypto.cryptoki`) has limited multi-vendor slot discovery, mechanism introspection, and `C_Initialize`/`C_Finalize` lifecycle control across heterogeneous HSMs (SoftHSM2, `p11-kit`, Utimaco R3).
- **Decision:** Use `org.xipki:ipkcs11wrapper` (`1.0.9`) wrapped behind `Pkcs11LibraryPort` (`XiPkiPkcs11Library`), `Pkcs11ModuleRegistry` (ref-counted `C_Initialize`), `LibraryPathAllowlist`, and `PkcsProviders`. Support simultaneous local SoftHSM2 (`ocsp-hsm`) and socket-isolated `p11-kit` (`ocsp-hsm-2` via `/usr/lib/pkcs11/p11-kit-client.so`).
- **Trade-offs:** (+) Vendor-neutral multi-HSM support, zero key extraction, mechanism validation; (-) Requires `--enable-native-access=ALL-UNNAMED` on Java 25 and careful native handle caching (`MODULE_CACHE`).

### ADR-013: Dual-Database Support (MariaDB & PostgreSQL) via Flyway `{vendor}`
- **Context:** Enterprise clients standardize on either MariaDB/MySQL or PostgreSQL, and maintaining incremental `ALTER TABLE` scripts complicates fresh deployments.
- **Decision:** Maintain clean consolidated 17-table baseline scripts (`V1__baseline_schema.sql`, `V2__seed_data.sql`) under `classpath:db/migration/mysql/` and `postgresql/`, resolved automatically by Flyway `{vendor}` placeholder and `application-postgres.yml` + `docker-compose.postgres.yml`.
- **Trade-offs:** (+) Single Spring Boot artifact for both engines, zero `ALTER TABLE` drift; (-) Schema changes must be kept symmetric across both `mysql/` and `postgresql/` folders.

### ADR-014: Agentless OpenTelemetry on Java 25
- **Context:** Running `-javaagent` bytecode instrumentation on Java 25 with native PKCS#11 JNI (`ipkcs11wrapper`) adds startup latency, memory overhead, and native-interop risk.
- **Decision:** Use native Spring Boot 4 `spring-boot-starter-opentelemetry` + `micrometer-tracing-bridge-otel` + explicit `ObservationRegistry` instrumentation (`OcspResponderService`, `CertificateStatusService`, `MultiProviderOcspSigner`, `EndpointObservationInterceptor`, `HttpClientConfig`).
- **Trade-offs:** (+) Zero bytecode agent, clean W3C `traceparent` + `X-Correlation-Id` propagation across HTTP and RabbitMQ, `spanmetrics` in OTel Collector; (-) Requires explicit `Observation` instrumentation for custom spans.

### ADR-015: Port Isolation & Pattern 2 Runtime HSM PIN Activation
- **Context:** Storing HSM PINs in environment variables or databases violates PKI custody best practices, and exposing `/api/v1/admin/**` or Swagger on the public OCSP port (`8080`) widens the attack surface.
- **Decision:** Enforce `PortIsolationFilter` (true in `prod`: `:8080` serves `/ocsp/**` only; `:8089`/`9090` serves admin/console) and **Pattern 2 Runtime Activation** (`CryptoDeviceService.activate`), where HSMs boot `LOCKED` and `char[]` PINs are wiped immediately after `C_Login`.
- **Trade-offs:** (+) Maximum key/PIN custody and network boundary isolation; (-) Operators must manually unlock HSM devices after each container/node restart.

