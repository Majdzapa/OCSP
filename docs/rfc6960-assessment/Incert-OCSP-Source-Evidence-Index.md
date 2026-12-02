# Incert OCSP Responder — Source Evidence & Traceability Index

| Metadata | Value |
| :--- | :--- |
| **Product** | Incert OCSP Responder (`ocsp-responder` + `ocsp-console`) |
| **Repository Root** | `/Users/hedfimajd/OCSP` (`feat/opentelemetry`, commit `9f8ca5b`) |
| **Purpose** | Complete traceability linking every documented architectural component, functional capability, security control, database table, and RFC 6960 requirement to exact source files, classes, methods, migrations, and automated tests |
| **Date** | December 2, 2026 |

---

## 1. Module & Architectural Boundary Evidence

Verified by ArchUnit in `ocsp-responder/src/test/java/lu/incert/ocsp/ArchitectureBoundaryTest.java:14-58` (4 enforceable architectural rules: `coreDomainsMustNotDependOnAuth`, `coreDomainsMustNotDependOnRabbitMq`, `sharedMustNotDependOnFeatureDomains`, `domainSlicesMustBeFreeOfCycles`).

| Module Package (`lu.incert.ocsp.*`) | Responsibility | Primary Classes | Automated Tests |
| :--- | :--- | :--- | :--- |
| `responder` | RFC 6960 HTTP POST/GET protocol endpoints, ASN.1 DER parsing, `BasicOCSPResponse` construction, Nonce echo, Pattern A `/ocsp/health` readiness | `OcspResponderController`, `OcspResponderService`, `OcspResponderProperties` | `OcspResponderControllerTest`, `OcspResponderServiceTest` |
| `status` | Zero-cache MariaDB certificate status store, sequence-ordered idempotent status updates, revocation feed & serial lookup | `CertCheckController`, `RevocationFeedController`, `CertificateStatusService`, `RevocationStatus`, `CertificateStatus`, `RevocationReason`, `RevocationStatusRepository` | `CertCheckControllerTest`, `CertificateStatusServiceTest` |
| `signing` | PKCS#11 v2.40 engine (`XiPkiPkcs11Library`), session pooling, RSA/ECDSA/PSS signing, per-signer `prehashInJvm`, EJBCA-style Signer & multi-key rollover, CA-to-signer matching, validity monitoring | `OcspSignerController`, `CryptoDeviceController`, `SigningCertificateController`, `OcspSignerManagementService`, `CryptoDeviceService`, `SigningCertificateService`, `SigningCertificateValidityService`, `MultiProviderOcspSigner`, `CaSignerMatcher`, `Pkcs11Engine`, `Pkcs11Provider`, `Pkcs11SessionPool`, `XiPkiPkcs11Library`, `LibraryPathAllowlist`, `CryptoDevicesHealthIndicator` | `OcspSignerManagementServiceTest`, `CryptoDeviceServiceTest`, `SigningCertificateServiceTest`, `SigningCertificateControllerTest`, `SigningCertificateValidityServiceTest`, `MultiProviderOcspSignerTest`, `Pkcs11EngineTest`, `AlgorithmCapabilityValidationTest`, `LibraryPathAllowlistTest`, `XiPkiSoftHsmIntegrationTest` |
| `rabbitmq` | mTLS AMQPS event ingestion from external KMS, Transactional Inbox (`inbox_event`), DLQ failure recording, pure-RabbitMQ Outbox↔Inbox manifest reconciliation, cluster fanout control | `RabbitMqConfig`, `CertificateStatusListener`, `CertificateStatusConsumerService`, `InboxFailureRecorder`, `OutboxReconciliationService`, `ClusterControlBroadcaster`, `InboxAdminController`, `InboxEvent` | `CertificateStatusConsumerServiceTest`, `OutboxReconciliationServiceTest` |
| `client` | Embedded RFC 6960 OCSP test client (POST/GET, signature/authorization/nonce/freshness verification, SSRF guard) | `OcspClientController`, `OcspClientService`, `HttpClientConfig`, `OcspClientProperties`, `OcspCheckRequest`, `OcspCheckResult` | `OcspClientServiceTest` |
| `auth` | Dual-mode authentication (`SELF_MANAGEMENT` HS256 JWT vs `KEYCLOAK` OIDC/JWT), client-cert mTLS filter, 19-permission RBAC evaluator, local user & mTLS cert management | `SecurityConfig`, `AuthController`, `UserManagementController`, `AuthenticationService`, `LocalJwtTokenService`, `LocalBearerTokenAuthFilter`, `KeycloakJwtAuthenticationConverter`, `ClientCertificateAuthFilter`, `OcspPermissionEvaluator`, `SecurityPermissions`, `LocalIdentityService`, `UserCertificateService`, `AdminUserInitializer` | `AuthControllerTest`, `AuthenticationModeTest`, `OcspPermissionEvaluatorTest`, `UserManagementServiceTest` |
| `trust` | Database-managed Trusted CAs for mTLS, hot-reloadable Tomcat SSLHostConfig truststore without JVM restart | `TrustedCaController`, `TrustedCaService`, `HotReloadableTrustManager`, `TomcatNativeMtlsConfig`, `TrustedCasReloadedEvent`, `TrustedCaEntity` | `TrustedCaServiceTest`, `HotReloadableTrustManagerTest` |
| `dashboard` | Aggregated operational KPIs & Micrometer metrics endpoint for Admin Console | `AdminDashboardController` | `AdminDashboardControllerTest` |
| `schedule` | Central `@EnableScheduling` trigger for daily signing certificate validity checks | `ScheduledJobsConfig` | Covered via `SigningCertificateValidityServiceTest` |
| `shared` | L4 Port Isolation (`PortIsolationFilter`, `ManagementPortConnectorConfig`), Correlation/Trace ID MDC filter, OTel endpoint observation, global REST error advice, SPA routing, fail-fast production secrets validator, serial canonicalization & input regexes | `PortIsolationFilter`, `ManagementPortConnectorConfig`, `CorrelationIdFilter`, `EndpointObservationInterceptor`, `GlobalExceptionHandler`, `SpaWebMvcConfig`, `ProductionSecretsValidator`, `CanonicalizeSerialHexUseCase`, `PatternValidation` | `PortIsolationFilterTest`, `CorrelationIdFilterAndAdviceTest`, `SpaWebMvcConfigTest`, `ProductionSecretsValidatorTest`, `PatternValidationTest` |

---

## 2. Feature-to-Source Implementation Inventory

| Feature | Primary Class / File | Key Methods / Config | Status | Verification Evidence |
| :--- | :--- | :--- | :---: | :--- |
| RFC 6960 POST OCSP Endpoint | `responder/controller/OcspResponderController.java:45-51` | `handlePost(byte[])`, `toResponse(byte[])` | Implemented | `OcspResponderControllerTest` |
| RFC 6960 GET OCSP Endpoint | `responder/controller/OcspResponderController.java:81-93` | `handleGet(String)` (`Base64.getUrlDecoder()`) | Partial | `OcspResponderControllerTest` (base64url only; standard Base64 `+`/`/` fails) |
| Pattern A LB Readiness Gate (`/ocsp/health`) | `responder/controller/OcspResponderController.java:61-69`; `OcspResponderService.java:99-168` | `checkOcspReadiness()`, `checkReadiness()` | Implemented | `OcspResponderControllerTest`, `OcspResponderServiceTest` |
| Zero-Cache MariaDB CertID Lookup | `status/service/CertificateStatusService.java:52-70`; `V4__remove_cache.sql` | `findByCertId(byte[], byte[], byte[])` | Implemented | `CertificateStatusServiceTest` |
| RFC 6960 §4.2.2.2 CA-to-Signer Matching | `signing/hsm/CaSignerMatcher.java:73-143` | `selectBest()`, `hasOcspSigningEku()`, `extractAuthorityKeyId()` | Implemented | `MultiProviderOcspSignerTest` |
| RFC 6960 §4.4.1 / RFC 8954 Nonce Echo | `responder/service/OcspResponderService.java:228-230, 265-271, 298-313` | `validateNonce(Extension)` (`1..32` octets) | Implemented | `OcspResponderServiceTest` |
| Direct PKCS#11 v2.40 HSM Engine | `signing/pkcs11/XiPkiPkcs11Library.java`; `Pkcs11Engine.java`; `Pkcs11SessionPool.java` | `cInitialize`, `cLogin`, `withSession`, `cGenerateKeyPair`, `cSign` | Implemented | `Pkcs11EngineTest`, `XiPkiSoftHsmIntegrationTest` |
| Pattern 2 Runtime HSM PIN Unlock & Wipe | `signing/service/CryptoDeviceService.java:451-481`; `Pkcs11SessionPool.java:57-75` | `activateDevice(String, char[])`, `initPool(char[])` | Implemented | `CryptoDeviceServiceTest`, `Pkcs11EngineTest` |
| Per-Signer `prehashInJvm` Optimization | `V19__signer_prehash_in_jvm.sql`; `RsaPkcsSignatureStrategy.java`; `MultiProviderOcspSigner.java:283-284` | `createContentSigner(keyLabel, alg, prehashInJvm)` | Implemented | `MultiProviderOcspSignerTest`, `Pkcs11EngineTest` |
| Exclusive Signer Key Isolation & Multi-Key Rollover | `V18__signer_multiple_keys.sql`; `signing/service/OcspSignerManagementService.java:96-745` | `createSigner`, `generateCsr`, `importCertificateForKey`, `activateKey`, `deactivateKey` | Implemented | `OcspSignerManagementServiceTest` |
| Ordered Peer Token Binding & Safe Unlink | `OcspSignerTokenEntity.java`; `OcspSignerManagementService.java:780-910, 1101-1157` | `linkTokenToSigner`, `unlinkTokenFromSigner`, `bindTokens` | Implemented | `OcspSignerManagementServiceTest` |
| Cluster-Wide vs. Node-Local Deactivation | `rabbitmq/messaging/ClusterControlBroadcaster.java:38-70`; `CryptoDeviceService.java:494-534`; `OcspSignerManagementService.java:1033-1092` | `deactivateDevice(id, scope)`, `deactivateSigner(id, scope)`, `onClusterControlMessage` | Implemented | `CryptoDeviceServiceTest`, `OcspSignerManagementServiceTest` |
| Transactional Inbox + DLQ Event Sync | `rabbitmq/messaging/CertificateStatusConsumerService.java:36-114`; `InboxFailureRecorder.java` | `consume(...)`, `recordFailure(...)` | Implemented | `CertificateStatusConsumerServiceTest` |
| Pure-RabbitMQ Outbox↔Inbox Reconciliation | `rabbitmq/service/OutboxReconciliationService.java:49-293` | `onOutboxManifest`, `verifyReconciliation`, `triggerReplayViaRabbitMq` | Implemented | `OutboxReconciliationServiceTest` |
| Daily Signing Certificate Validity Monitor | `schedule/ScheduledJobsConfig.java:23-30`; `SigningCertificateValidityService.java:33-213` | `runDailyValidityCheck()`, `createRenewalRequest()` | Implemented | `SigningCertificateValidityServiceTest` |
| Dual-Mode Auth (`SELF_MANAGEMENT` / `KEYCLOAK`) | `auth/config/SecurityConfig.java:92-164`; `LocalJwtTokenService.java`; `KeycloakJwtAuthenticationConverter.java` | `applyAuthMechanisms`, `issueToken`, `convert` | Implemented | `AuthControllerTest`, `AuthenticationModeTest` |
| Fine-Grained RBAC (4 Roles / 19 Permissions) | `auth/security/SecurityPermissions.java:10-83`; `OcspPermissionEvaluator.java:14-49` | `hasPermission(Authentication, Object, Object)` | Implemented | `OcspPermissionEvaluatorTest` |
| Native Tomcat mTLS + Hot-Reloadable Truststore | `trust/tls/TomcatNativeMtlsConfig.java:38-128`; `TrustedCaService.java:57-172` | `onTrustedCasReloaded`, `reloadTrustStore`, `isIssuedByTrustedCa` | Implemented | `TrustedCaServiceTest`, `HotReloadableTrustManagerTest` |
| L4 Data/Control Plane Port Isolation | `shared/web/PortIsolationFilter.java:36-95`; `ManagementPortConnectorConfig.java:22-66` | `doFilterInternal`, `managementPortCustomizer` | Implemented | `PortIsolationFilterTest` |
| Library Path Allowlist (Anti-dlopen RCE) | `signing/provider/LibraryPathAllowlist.java:18-192` | `validateLibraryPath`, `validateOptionalWrapperPath` | Implemented | `LibraryPathAllowlistTest` |
| Production Secrets Fail-Fast Validator | `shared/config/ProductionSecretsValidator.java:19-81` | `afterPropertiesSet()` | Implemented | `ProductionSecretsValidatorTest` |
| OpenTelemetry Tracing + SpanMetrics + Prometheus | `observability/otel-collector-config.yaml`; `prometheus.yml`; `EndpointObservationInterceptor.java`; `CorrelationIdFilter.java` | OTLP HTTP `:4318`, Jaeger `:16686`, Prometheus `:9091` | Implemented | `CorrelationIdFilterAndAdviceTest` |
| Embedded React 18 Admin Console SPA | `ocsp-console/src/App.js`; `ocsp-console/src/pages/*.js`; `SpaWebMvcConfig.java` | 12 responsive Mantine v7 pages + accessible tooltips | Implemented | `SpaWebMvcConfigTest`, `vite build` |

---

## 3. Database Migration Traceability (`V1`–`V19`)

Location: `ocsp-responder/src/main/resources/db/migration/`

| Migration | Summary of Schema Change | Effective Tables Impacted |
| :--- | :--- | :--- |
| `V1__initial_schema.sql` | Initial tables: `revocation_status`, `ocsp_response_cache`, `cert_event_audit`, `ocsp_signing_cert` | `revocation_status` (active); `cert_event_audit`, `ocsp_signing_cert` (legacy unmapped) |
| `V2__db_users.sql` | No-op placeholder (`SELECT 1`) | None |
| `V3__kafka_sync.sql` | Added `sequence` column to `revocation_status`; added Kafka tables | `revocation_status` |
| `V4__remove_cache.sql` | **Dropped** `ocsp_response_cache`, `kafka_consumer_offset`, `event_publication` | Enforces Zero-Cache Architecture |
| `V5__inbox_event.sql` | Created `inbox_event` transactional inbox table | `inbox_event` |
| `V6__signing_certificates.sql` | Created `signing_certificates` table | `signing_certificates` |
| `V7__inbox_delivery_tag.sql` | Added AMQP `delivery_tag`, `consumer_queue`, `redelivered` columns | `inbox_event` |
| `V8__users_and_roles.sql` | Created `roles`, `users`, `user_roles`; seeded `ROLE_ADMIN`, `ROLE_AGENT`, `ROLE_AUDITOR` | `roles` |
| `V9__dual_mode_identity.sql` | Recreated `users` & `user_roles` with `CHAR(36)` UUID PK; added `identity_outbox` (legacy unmapped) | `users`, `user_roles` |
| `V10__user_certificates.sql` | Created `user_certificates` for mTLS SHA-256 fingerprint authentication | `user_certificates` |
| `V11__trusted_cas.sql` | Created `trusted_cas` for dynamic mTLS truststore | `trusted_cas` |
| `V12__fix_certificate_datetime_columns.sql` | Migrated `not_before`/`not_after` from `TIMESTAMP` to `DATETIME(3)` (fixes Y2038) | `trusted_cas`, `user_certificates`, `signing_certificates` |
| `V13__signing_cert_provider_id.sql` | Added `provider_id` column to `signing_certificates` | `signing_certificates` |
| `V14__crypto_providers_and_devices.sql` | Created `crypto_providers` & `crypto_devices` (zero PIN columns); seeded SoftHSM2 | `crypto_providers`, `crypto_devices` |
| `V15__optional_library_wrapper_path.sql` | Made `library_wrapper_path` nullable for built-in `ipkcs11wrapper` loader | `crypto_providers` |
| `V16__ocsp_signers_and_vslots.sql` | Created first-class `ocsp_signers` & `ocsp_signer_vslots` | `ocsp_signers` |
| `V17__ocsp_keys_and_signer_tokens.sql` | Created `ocsp_keys` & `ocsp_signer_tokens`; dropped `ocsp_signer_vslots` | `ocsp_keys`, `ocsp_signer_tokens`, `ocsp_signers` |
| `V18__signer_multiple_keys.sql` | Added per-key `signer_id`, `csr_pem`, `certificate_pem`, `active` for multi-key rollover | `ocsp_keys` |
| `V19__signer_prehash_in_jvm.sql` | Added `prehash_in_jvm BOOLEAN NOT NULL DEFAULT FALSE` | `ocsp_signers` |

