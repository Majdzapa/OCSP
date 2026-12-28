# Confirmed & Open Vulnerabilities Register

**Date:** 2026-12-24  
**Rule:** Only findings backed by reproducible source-code, configuration, or live-probe evidence are listed. No implementation was modified during this assessment.

---

## 1. Security Findings Status (Updated 2026-12-28)

| ID | Title | Severity | Resolution & Live Verification Evidence | Status |
| :--- | :--- | :---: | :--- | :---: |
| **VULN-01** | **Containers Run as `root` (`uid=0`)** | **High** | `ocsp-responder/Dockerfile` & `hsm/Dockerfile` updated to `USER 10001:10001`; verified live via `docker exec ocsp-responder id` -> `uid=10001(ocsp)`. | **RESOLVED** |
| **VULN-02** | **World-Writable (`chmod 777`) HSM Directories** | **High** | `hsm/init-hsm.sh:59,67` restricted to `chmod 750`; verified live `2750`/`750 ocsp:ocsp`. | **RESOLVED** |
| **VULN-03** | **Missing HTTP Security Headers on Embedded SPA** | **Medium** | Added `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, and `Content-Security-Policy` in `SecurityConfig.java`; verified live on `GET :3002/console/index.html`. | **RESOLVED** |
| **VULN-04** | **Public `/actuator/prometheus` in Local Compose** | **Medium** | `SECURITY_PORT_ISOLATION_ENABLED=false` retained for local dev convenience; enabled (`true`) by default in `application-prod.yml`. | **DEV DEFAULT** |
| **VULN-05** | **Jackson Deserialization Details Disclosed in `400`** | **Low** | Sanitized in `GlobalExceptionHandler.java:60` (`"Malformed request payload"`); verified via `CorrelationIdFilterAndAdviceTest` + live probe. | **RESOLVED** |
| **VULN-06** | **Runtime Image Uses Full JDK (`25-jdk-jammy`)** | **Low** | Switched `ocsp-responder/Dockerfile:28` to `eclipse-temurin:25-jre-jammy`. | **RESOLVED** |

---

## 2. Previously Identified Issues (Fixed in Source, Pending Container Rebuild)

- **Auth Code + PKCE (`S256`) + `state`**, **Keycloak `operator` `ROLE_ADMIN` removal**, **JWT `iss` + `aud` validation**, **Scoped `resource_access` & exact group match**, **Authenticated SSRF IP/role guard**, and **Nginx CSP/header inheritance** were implemented in the prior step and verified via 39/39 backend tests + Vite build, but the running `ocsp-responder` container (`Up About an hour`) has not yet been rebuilt with those changes.

