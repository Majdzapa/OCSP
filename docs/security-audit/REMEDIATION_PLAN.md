# Security Remediation Plan (Open Findings)

**Date:** 2026-12-24  
**Approval Required:** Per execution rules, no security-sensitive files were modified during this assessment. Approve items below before implementation.

| Priority | Vuln ID | Remediation Action | Target File(s) | Regression Test |
| :---: | :---: | :--- | :--- | :--- |
| **P1** | **VULN-01** | Add dedicated non-root `USER` (e.g., `ocsp:10001` / `nginx`) in `ocsp-responder/Dockerfile`, `hsm/Dockerfile`, and `ocsp-console/Dockerfile`. | `ocsp-responder/Dockerfile`, `hsm/Dockerfile`, `ocsp-console/Dockerfile` | `docker exec <ctr> id` asserts `uid != 0` |
| **P1** | **VULN-02** | Replace `chmod 777` with `chown 10001:10001` and `chmod 750` / `770` for `/var/lib/softhsm/tokens` and `/run/p11-kit`. | `hsm/init-hsm.sh` | `stat -c %a` verifies no world-writable (`o+w`) bit |
| **P1** | **Rebuild** | Rebuild & restart `ocsp-responder` and `ocsp-keycloak` (`docker compose up -d --build`) so PKCE, SSRF, and JWT `iss`/`aud` fixes are live. | `docker-compose.yml` | Re-run live SSRF & OIDC probes -> expect `400`/`403` |
| **P2** | **VULN-03** | Configure Spring Security `.headers(...)` (`frameOptions().deny()`, `contentTypeOptions()`, `referrerPolicy()`, `contentSecurityPolicy(...)`) in `SecurityConfig.java`. | `SecurityConfig.java` | `curl -I :3002/console/` + MockMvc header assertions |
| **P2** | **VULN-04** | Enable `SECURITY_PORT_ISOLATION_ENABLED=true` in production/hardened Compose overlay so `:8080` serves `/ocsp/**` only and `:8089` serves admin/actuator. | `docker-compose.yml` / hardened overlay | `GET :8080/actuator/prometheus -> 404` |
| **P3** | **VULN-05** | Sanitize `HttpMessageNotReadableException` in `GlobalExceptionHandler.java:60` to return `"Malformed JSON request payload"` instead of Jackson internals. | `GlobalExceptionHandler.java` | `CorrelationIdFilterAndAdviceTest` asserts generic 400 body |
| **P3** | **VULN-06** | Switch `ocsp-responder/Dockerfile:28` runtime base image to `eclipse-temurin:25-jre-jammy` (or JRE slim). | `ocsp-responder/Dockerfile` | Container build & healthcheck pass |

