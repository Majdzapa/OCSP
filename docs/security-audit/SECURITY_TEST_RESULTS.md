# Security Test Results Log

**Date:** 2026-12-24  
**Target:** Local Docker Stack (`ocsp-responder` on `:8080` / `:3002`, `ocsp-hsm` / `ocsp-hsm-2`, `ocsp-keycloak` on `:8081`)

---

## 1. Dynamic API Penetration Test Results (`curl` against Localhost)

| Test | Request | Observed Output | Assessment |
| :--- | :--- | :--- | :--- |
| **Unauth Admin Dashboard** | `GET http://localhost:8080/api/v1/admin/dashboard` | `HTTP 403` | **PASS** (Access denied without credentials) |
| **Unauth User Management** | `GET http://localhost:8080/api/v1/admin/users` | `HTTP 403` | **PASS** (Access denied without credentials) |
| **Port Isolation Check** | `GET http://localhost:8089/api/v1/admin/dashboard` | `HTTP 000` (port not bound) | **FINDING (`VULN-04`)** — `SECURITY_PORT_ISOLATION_ENABLED=false` in Compose |
| **Actuator Exposure** | `GET http://localhost:8080/actuator/prometheus` | `HTTP 200` | **FINDING (`VULN-04`)** — Metrics exposed on `:8080` |
| **Swagger / OpenAPI** | `GET http://localhost:8080/v3/api-docs` & `/swagger-ui/index.html` | `HTTP 403` | **PASS** (Authenticated required) |
| **Path Traversal** | `GET http://localhost:8080/ocsp/..%2Fapi%2Fv1%2Fadmin%2Fusers` | `HTTP 400` | **PASS** (Blocked by `OcspResponderController`) |
| **CORS Evil Origin** | `OPTIONS /api/v1/admin/dashboard` (`Origin: https://evil.attacker.example`) | `HTTP 403` (no `ACAO` header) | **PASS** (Rejected) |
| **SPA Security Headers** | `HEAD http://localhost:3002/console/` | `HTTP 200` (0 security headers) | **FINDING (`VULN-03`)** — Missing CSP, `X-Frame-Options`, `nosniff` |
| **JSON Parse Disclosure** | `POST /api/v1/client/check` (omitting boolean `includeNonce`) | `HTTP 400` with Jackson `FAIL_ON_NULL_FOR_PRIMITIVES` msg | **FINDING (`VULN-05`)** — Internal parser details exposed |
| **Container Runtime UID** | `docker exec ocsp-responder id` & `docker exec ocsp-hsm id` | `uid=0(root)` | **FINDING (`VULN-01`)** — Containers running as root |
| **Authenticated SSRF (Running Container)** | `POST /api/v1/client/check` as `admin` targeting `169.254.169.254` | `HTTP 200` (`Missing Issuer CA Certificate` before SSRF guard) | **NEEDS REBUILD** — Fixed in source (`OcspClientControllerSecurityTest` passes), pending `docker compose up -d --build ocsp-responder` |

---

## 2. Static & Unit Security Test Results (Source Code)

| Suite | Command | Result |
| :--- | :--- | :--- |
| **Java SAST Pattern Scan** | `grep -rnE "Runtime.getRuntime\|ProcessBuilder\|..." ocsp-responder/src/main/java/` | **0 dangerous sinks** (only `HotReloadableTrustManager` implementing `X509TrustManager`) |
| **React SAST Pattern Scan** | `grep -rnE "dangerouslySetInnerHTML\|eval\|..." ocsp-console/src/` | **0 DOM XSS sinks** (`localStorage` token storage noted) |
| **Backend Security Unit Tests** | `mvn -f ocsp-responder/pom.xml test -Dtest=...` | **39/39 PASSED** (`KeycloakJwtAuthenticationConverterTest`, `OcspClientControllerSecurityTest`, `AuthControllerTest`, `AuthenticationModeTest`, `OcspPermissionEvaluatorTest`, `UserManagementControllerTest`, `PortIsolationFilterTest`, `ArchitectureBoundaryTest`) |
| **Frontend Build & Tests** | `vite build && node --test tests/errorHandler.test.mjs` | **PASSED** (`3/3` unit tests) |

