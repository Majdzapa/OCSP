# Security Assessment — Incert OCSP Responder

**Date:** 2026-12-24  
**Target Baseline:** `ocsp-responder` (`2.0.0-SNAPSHOT`), `ocsp-console` (`1.0.0`), `hsm` (`SoftHSM2` / `p11-kit`), `keycloak:24.0`  
**Assessment Scope:** Source-code SAST, dependency review, Docker/container configuration, and live dynamic API testing against authorized local Docker infrastructure (`localhost:8080`, `localhost:3002`, `localhost:8081`).

---

## 1. Attack Surface & Trust Boundaries

| Surface | Port / Endpoint | Exposure | Authentication & Controls |
| :--- | :--- | :--- | :--- |
| **OCSP Data Plane** | `:8080 /ocsp`, `/ocsp/**`, `/ocsp/health` | Public | `permitAll()`; DER size cap (`10KB`), `1..10` CertIDs, `..` traversal block, critical-extension rejection |
| **Actuator** | `:8080 /actuator/health`, `/info`, `/prometheus` | Public when `port-isolation=false` | `permitAll()` on `/actuator/prometheus` when port isolation is disabled (`SecurityConfig.java:114`) |
| **Embedded Admin SPA** | `:3002 /console/**`, `:8080 /console/**` | Public / Internal | Static assets `permitAll()`; API calls require Bearer JWT or mTLS |
| **Auth Endpoints** | `/api/v1/auth/config`, `/login`, `/login/mtls`, `/me` | Public / Session | Credential/OIDC/mTLS login; issues HS256 JWT in `SELF_MANAGEMENT` |
| **Client Tester** | `/api/v1/client/check`, `/info`, `/presets` | Public | `permitAll()`; unauthenticated callers locked to `defaultResponderUrl`; `ROLE_ADMIN` + IP guard on custom URLs |
| **Admin REST API** | `/api/v1/admin/**` | Private / Admin | `@PreAuthorize` RBAC (`ROLE_ADMIN`, `ROLE_AGENT`, `ROLE_AUDITOR`); isolated to `:8089`/`:9090` when `port-isolation=true` |
| **Messaging & HSM** | RabbitMQ `:5671`, SoftHSM2 / `p11-kit` | Internal Docker Net | RabbitMQ strict mTLS (`verify_peer`); Pattern 2 in-memory HSM PINs |

---

## 2. Static & Dependency Security Summary

- **Java SAST (`ocsp-responder/src/main/java/`):** `grep` scan confirmed **0** occurrences of `Runtime.getRuntime()`, `ProcessBuilder`, `ObjectInputStream`, `XMLDecoder`, `createNativeQuery`, or permissive `HostnameVerifier`/`TrustAll` managers. PKCS#11 native libraries are restricted via `LibraryPathAllowlist`.
- **React SAST (`ocsp-console/src/`):** `grep` scan confirmed **0** occurrences of `dangerouslySetInnerHTML`, `eval()`, `new Function()`, `innerHTML`, or `document.write()`.
- **Tooling Note:** `semgrep`, `snyk`, `trivy`, and `zaproxy` were not installed in this environment; SAST, dependency review (`pom.xml`, `package.json`), container inspection, and live `curl` DAST probes were executed directly.

---

## 3. Overall Risk Posture

- **Fixed in Codebase (Pending Docker Image Rebuild & Restart):** OAuth 2.0 Authorization Code + PKCE (`S256`) + `state`, Keycloak `operator` privilege removal, JWT `iss` + `aud` validation, scoped `resource_access` & exact group mapping, `FilterRegistrationBean` deduplication, `LocalJwtTokenService` `iss`/`nbf` checks, authenticated SSRF IP/role guard, and Nginx CSP/header inheritance.
- **Open Findings Requiring Approval Before Modification:**
  1. **Containers run as `root` (`uid=0`)** in `ocsp-responder/Dockerfile`, `ocsp-console/Dockerfile`, and `hsm/Dockerfile`.
  2. **World-writable permissions (`chmod 777`)** on `/var/lib/softhsm/tokens`, `/etc/softhsm2`, and `/run/p11-kit` in `hsm/init-hsm.sh:59,67`.
  3. **Missing HTTP security headers** when `ocsp-responder` serves `ocsp-console` directly (`:3002/console/`).
  4. **Public `/actuator/prometheus` & single-port exposure** when `docker-compose.yml` defaults `SECURITY_PORT_ISOLATION_ENABLED=false`.
  5. **Verbose Jackson parse error messages** in `GlobalExceptionHandler.java:60` and **`localStorage` JWT storage** in `AuthContext.js`.

