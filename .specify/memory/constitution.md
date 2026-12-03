# Incert OCSP Responder Constitution

## Core Principles

### I. RFC 6960 & PKI Protocol Fidelity (NON-NEGOTIABLE)
- All OCSP request/response handling MUST conform to RFC 6960 (and RFC 8954 for Nonce bounds, RFC 5280 §5.3.1 for `CRLReason` omission when unspecified).
- Responses MUST be freshly signed per request (zero response caching); unsupported critical extensions MUST be rejected with `MALFORMED_REQUEST`.
- Signer selection MUST enforce Issuing CA authorization (`id-kp-OCSPSigning` EKU + AKI + `[notBefore, notAfter]` validity) and return unsigned `UNAUTHORIZED` for unmatched or mixed-CA requests.

### II. Hardware-Backed Key Security & Zero Secret Persistence
- Private OCSP signing keys MUST reside in PKCS#11 HSM slots (`CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`) with Pattern 2 runtime PIN activation (no PINs stored in DB, env, or logs; `char[]` wiped after login).
- Production defaults (`application-prod.yml`) MUST enforce TLS, port isolation, disabled Swagger/OpenAPI endpoints, and non-default secrets.

### III. Modular Domain Boundaries (ArchUnit-Enforced)
- `status`, `responder`, `signing`, `rabbitmq`, and `client` packages MUST NOT depend on `auth` or `rabbitmq` internals; `shared` MUST remain dependency-free of feature domains, verified by `ArchitectureBoundaryTest`.

### IV. Agentless OpenTelemetry & Unified Micrometer Observability
- Observability MUST use native Spring Boot OpenTelemetry + Micrometer `ObservationRegistry` (`spring-boot-starter-opentelemetry` + `micrometer-tracing-bridge-otel` + `opentelemetry-exporter-otlp`) without `-javaagent` bytecode instrumentation (preserving Java 25 and PKCS#11 JNI stability).
- **Single SDK Principle:** Applications MUST use a single auto-configured `OpenTelemetrySdk` / `ObservationRegistry` instance rather than instantiating parallel manual `OpenTelemetrySdk` beans.
- **Cardinality Discipline:** Metrics MUST only use bounded `lowCardinalityKeyValue` tags; unbounded identifiers (`ocsp.cert.serial_hex`, `correlation.id`) MUST be `highCardinalityKeyValue` trace attributes only.
- **End-to-End Context Propagation:** W3C `traceparent` + `X-Correlation-Id` MUST propagate across HTTP (`RestClient`) and AMQP (`spring.rabbitmq.*.observation-enabled=true`) boundaries.
- **Production Sampling:** `application-prod.yml` MUST configure conservative trace sampling (e.g., `0.1` via `OTEL_TRACES_SAMPLER_PROBABILITY`) rather than `1.0` unconditional sampling.

### V. Verification & Quality Gates
- All backend changes MUST pass `mvn -f ocsp-responder/pom.xml test` (including `ArchitectureBoundaryTest`) and frontend changes MUST pass `npm --prefix ocsp-console run build` before commit.

## Governance
- This constitution supersedes ad-hoc conventions. Amendments require updating `.specify/memory/constitution.md` with version bump and rationale.
- All feature plans (`/speckit-plan`) and reviews MUST verify compliance with Principles I–V.

**Version**: 1.0.0 | **Ratified**: 2026-12-03 | **Last Amended**: 2026-12-03
