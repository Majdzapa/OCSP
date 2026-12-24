# Incert OCSP Responder — Source Code Traceability Index

**Document Version:** 2.0  
**Date:** 2026-12-24  
**Scope:** Complete traceability between documented capabilities, architecture layers, source files, database migrations, configuration properties, and automated tests.

---

## 1. Backend Modules (`ocsp-responder/src/main/java/lu/incert/ocsp/`)

| Module | Feature / Capability | Primary Classes & Methods | Config / Migration | Automated Test Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **Root / Boundary** | Application Bootstrap & ArchUnit Rules | `OcspResponderApplication` (`@SpringBootApplication`, `@EnableScheduling`, `@ConfigurationPropertiesScan`) | `application.yml`, `application-prod.yml`, `application-postgres.yml` | `ArchitectureBoundaryTest` (4 `@ArchTest` rules) |
| **`responder`** | RFC 6960 HTTP POST/GET & Readiness Gate | `OcspResponderController.handlePost()`, `handleGetRequest()`, `decodeBase64OcspRequest()`, `checkOcspReadiness()`; `OcspResponderService.handle()`, `doHandle()`, `validateCriticalExtensions()`, `validateNonce()`, `checkReadiness()`, `toBcStatus()` | `OcspResponderProperties` (`ocsp.responder.*`), `ManagementPortConnectorConfig` (`PASS_THROUGH`) | `OcspResponderControllerTest`, `OcspResponderServiceTest` |
| **`status`** | Live CertID Lookup (SHA-1 & SHA-256) & Sequence-Ordered Updates | `CertificateStatusService.findByCertId()`, `applyStatusChange()`; `CertCheckController.checkStatus()`; `RevocationFeedController.getRevoked()`; `RevocationStatusRepository`; `RevocationStatus`, `RevocationReason` | `V1__baseline_schema.sql` (`revocation_status`, `uq_cert_id`, `idx_revocation_status_sha256_cert_id`) | `CertificateStatusServiceTest`, `CertCheckControllerTest` |
| **`signing` (Ports/PKCS#11)** | Multi-HSM PKCS#11 Engine, Allowlist & Crypto Strategies | `CryptoProviderPort`, `ActivatableCryptoProvider`, `Pkcs11LibraryPort`, `XiPkiPkcs11Library`, `Pkcs11ModuleRegistry`, `Pkcs11Engine`, `Pkcs11Provider`, `Pkcs11jCryptoProviderAdapter`, `LibraryPathAllowlist`, `KeyPairStrategies`, `SignatureStrategies`, `PkcsProviders` | `HsmProperties` (`hsm.*`), `V1__baseline_schema.sql` (`crypto_providers`, `crypto_devices`), `V2__seed_data.sql` | `Pkcs11EngineTest`, `LibraryPathAllowlistTest`, `AlgorithmCapabilityValidationTest`, `XiPkiSoftHsmIntegrationTest` |
| **`signing` (Routing/Lifecycle)** | CA-Scoped Signer Matching, HA Failover & Key Rollover | `MultiProviderOcspSigner.selectSigner()`, `CaSignerMatcher.selectBest()`, `computeSha1IssuerHashes()`, `OcspSignerManagementService`, `CryptoDeviceService`, `SigningCertificateService`, `SigningCertificateValidityService`, `CryptoDeviceController`, `OcspSignerController`, `SigningCertificateController` | `V1__baseline_schema.sql` (`ocsp_signers`, `ocsp_keys`, `ocsp_signer_tokens`, `signing_certificates`) | `MultiProviderOcspSignerTest`, `CryptoDeviceServiceTest`, `OcspSignerManagementServiceTest`, `OcspSignerControllerTest`, `SigningCertificateServiceTest`, `SigningCertificateControllerTest`, `SigningCertificateValidityServiceTest` |
| **`rabbitmq`** | Transactional Inbox, DLQ, Reconciliation & Cluster Broadcast | `CertificateStatusListener`, `CertificateStatusConsumerService.onMessage()`, `InboxFailureRecorder`, `OutboxReconciliationService.onOutboxManifest()`, `verifyReconciliation()`, `triggerReplayViaRabbitMq()`, `ClusterControlBroadcaster`, `InboxAdminController` | `RabbitMqConfig`, `OcspRabbitMqProperties`, `RabbitMqTlsProperties`, `V1__baseline_schema.sql` (`inbox_event`, `reconciliation_manifest_state`) | `CertificateStatusConsumerServiceTest`, `OutboxReconciliationServiceTest`, `InboxAdminControllerTest` |
| **`auth`** | Dual-Mode Auth (Keycloak OIDC vs Self-Managed JWT + mTLS) & RBAC | `SecurityConfig` (3 filter chains + `ocspHttpFirewall()`), `AuthenticationMode`, `KeycloakJwtAuthenticationConverter`, `LocalJwtTokenService`, `ClientCertificateAuthFilter`, `OcspPermissionEvaluator`, `SecurityPermissions`, `AuthController`, `UserManagementController`, `AdminUserInitializer` | `AppAuthProperties` (`app.auth.*`), `KeycloakProperties`, `AdminProperties`, `V1__baseline_schema.sql` (`users`, `roles`, `user_roles`, `user_certificates`), `V2__seed_data.sql` | `SecurityConfig` via `AuthControllerTest`, `AuthenticationModeTest`, `OcspPermissionEvaluatorTest`, `UserManagementControllerTest`, `UserManagementServiceTest` |
| **`client`** | Embedded RFC 6960 Tester (Single & Batch 1–10 CertIDs) | `OcspClientController.checkCertificate()` (SSRF guard), `getInfo()`, `getPresets()`; `OcspClientService.check()`, `doCheck()`, `verifyResponderAuthorization()`, `verifyFreshness()`, `diagnoseUnknownReason()`, `buildOpensslCommand()`; `HttpClientConfig` | `OcspClientProperties` (`ocsp.client.*`) | `OcspClientServiceTest` |
| **`trust`** | Hot-Reloadable Trusted CA Store & Native Tomcat mTLS | `TrustedCaService.reloadTrustStore()`, `importTrustedCa()`, `isIssuedByTrustedCa()`, `HotReloadableTrustManager`, `TomcatNativeMtlsConfig`, `TrustedCaController`, `TrustedCasReloadedEvent` | `V1__baseline_schema.sql` (`trusted_cas`), `AppSecurityProperties.Tls` | `TrustedCaServiceTest`, `HotReloadableTrustManagerTest` |
| **`dashboard`** | Operational Metrics & Health Aggregation | `AdminDashboardController.getStats()`, `getHealth()` | Micrometer `MeterRegistry` + `OutboxReconciliationService` | `AdminDashboardControllerTest` |
| **`schedule`** | Daily Signing Certificate Expiry Check | `ScheduledJobsConfig.runDailySigningCertificateValidityJob()` | `ScheduledJobsProperties` (`ocsp.jobs.signing-cert-validity.*`) | `SigningCertificateValidityServiceTest` |
| **`shared`** | Port Isolation, Correlation/Tracing, Error Handling, Secrets Guard | `PortIsolationFilter`, `CorrelationIdFilter`, `EndpointObservationInterceptor`, `GlobalExceptionHandler`, `ManagementPortConnectorConfig`, `SpaWebMvcConfig`, `ProductionSecretsValidator`, `CanonicalizeSerialHexUseCase`, `PatternValidation` | `AppSecurityProperties` (`security.port-isolation.*`), `OpenApiConfig`, `JacksonConfig` | `PortIsolationFilterTest`, `CorrelationIdFilterAndAdviceTest`, `SpaWebMvcConfigTest`, `ProductionSecretsValidatorTest`, `PatternValidationTest` |

---

## 2. Frontend Modules (`ocsp-console/src/`)

| Layer | Responsibility | Key Files | Backend APIs Consumed | Test Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **Bootstrap & Theme** | React 18 + Mantine v7 Light/Dark Theme & Persistence | `src/main.js`, `src/theme/mantineTheme.js`, `src/index.css` | — | `yarn build` (`vite build`) |
| **Routing & Auth** | Public & Protected Routes, OIDC/Local/mTLS Auth State | `src/App.js`, `src/context/AuthContext.js`, `src/components/ProtectedRoute.js` | `/api/v1/auth/config`, `/login`, `/login/mtls`, `/me` | Manual & Docker browser validation |
| **API Infrastructure** | Axios Instances, Bearer Injection, 401 Handler, Error Formatting | `src/api/client.js`, `src/api/errorHandler.js` | `/api/v1/admin/**`, `/api/v1/auth/**`, `/api/v1/client/**` | `ocsp-console/tests/errorHandler.test.mjs` (`node --test`) |
| **Pages** | Monitoring, HSM/Signer Management, Trust, Checker, Users | `DashboardPage.js`, `RevocationFeed.js`, `InboxAuditPage.js`, `CryptoDevicesPage.js`, `SignersPage.js`, `SignerDetailPage.js`, `SigningCertificatesPage.js`, `SigningCertValidityPage.js`, `CertCheckerPage.js`, `TrustedCasPage.js`, `UserManagementPage.js`, `LoginPage.js` | Corresponding admin/client endpoints | Live Docker validation on `:3002/console/` |
| **Reusable UI** | Shared Layout, Dialogs, Badges & State Views | `PageHeader.js`, `ConfirmDialog.js`, `ErrorBoundary.js`, `InfoTooltip.js`, `StateViews.js`, `StatusBadges.js` | — | `yarn build` |

---

## 3. Infrastructure, Database & Observability Artifacts

| Artifact | Purpose | Source File(s) |
| :--- | :--- | :--- |
| **Container Orchestration** | Default MariaDB + Dual-HSM + RabbitMQ + Keycloak + OTel Stack | `docker-compose.yml`, `hsm/Dockerfile`, `hsm/init-hsm.sh`, `ocsp-responder/Dockerfile`, `ocsp-console/Dockerfile`, `ocsp-console/nginx.conf` |
| **Database Overlays** | PostgreSQL 16 & Utimaco CryptoServer R3 Overlays | `docker-compose.postgres.yml`, `docker-compose.utimaco.yml` |
| **Flyway Migrations** | Clean 17-table baseline schema & seed data for MariaDB and PostgreSQL | `ocsp-responder/src/main/resources/db/migration/mysql/V1__baseline_schema.sql`, `V2__seed_data.sql`; `postgresql/V1__baseline_schema.sql`, `V2__seed_data.sql` |
| **Observability** | Agentless OTLP traces -> Jaeger + SpanMetrics -> Prometheus | `observability/otel-collector-config.yaml`, `observability/prometheus.yml` |
| **Identity Provider** | Pre-configured `incert` realm (`ocsp-console`, `ocsp-user-sync`, roles) | `keycloak/realm-export.json` |
| **Automation & E2E** | Build, Antora docs, Docker lifecycle, E2E verification | `scripts/build-all.sh`, `scripts/build-docs.sh`, `scripts/dev-start.sh`, `scripts/dev-stop.sh`, `scripts/e2e-test.sh` |

