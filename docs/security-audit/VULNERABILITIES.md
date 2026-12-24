# Confirmed & Open Vulnerabilities Register

**Date:** 2026-12-24  
**Rule:** Only findings backed by reproducible source-code, configuration, or live-probe evidence are listed. No implementation was modified during this assessment.

---

## 1. Open Findings (Awaiting Approval to Remediate)

| ID | Title | Severity | Reproducible Evidence | Impact |
| :--- | :--- | :---: | :--- | :--- |
| **VULN-01** | **Containers Run as `root` (`uid=0`)** | **High** | `docker exec ocsp-responder id` -> `uid=0(root)`; `docker exec ocsp-hsm id` -> `uid=0(root)`. `ocsp-responder/Dockerfile`, `ocsp-console/Dockerfile`, `hsm/Dockerfile` lack `USER`. | Container escape or RCE yields root privileges inside container and full access to mounted volumes/sockets. |
| **VULN-02** | **World-Writable (`chmod 777`) HSM Token & `p11-kit` Socket Directories** | **High** | `hsm/init-hsm.sh:59` (`chmod -R 777 /var/lib/softhsm/tokens /etc/softhsm2`) & `:67` (`chmod 777 "${SOCKET_DIR}"`). | Any compromised process or user in the container/volume namespace can tamper with SoftHSM2 token files or connect to `/run/p11-kit/pkcs11`. |
| **VULN-03** | **Missing HTTP Security Headers on Embedded Spring Boot SPA (`:3002/console/`)** | **Medium** | Live `curl -s -I http://localhost:3002/console/` returned `HTTP/1.1 200` with **no** `X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`, or `Referrer-Policy`. | Clickjacking, MIME-sniffing, and heightened XSS impact (amplified by `localStorage` token storage). |
| **VULN-04** | **Public `/actuator/prometheus` & Disabled Port Isolation in `docker-compose.yml`** | **Medium** | Live `GET :8080/actuator/prometheus -> 200`; `GET :8089/api/v1/admin/dashboard -> 000` (`docker-compose.yml:173` defaults `SECURITY_PORT_ISOLATION_ENABLED=false`). | Exposes internal JVM/OCSP telemetry publicly on `:8080` and mixes public/admin planes in default Compose. |
| **VULN-05** | **Jackson Deserialization Details Disclosed in `400` Error Responses** | **Low** | Live `POST :8080/api/v1/client/check` with missing boolean returned `"JSON parse error: Cannot map null into type boolean (set DeserializationConfig...)"` (`GlobalExceptionHandler.java:60`). | Leaks framework (`Jackson`) and Java primitive/field structure to unauthenticated callers. |
| **VULN-06** | **Runtime Image Uses Full JDK + `curl` (`ocsp-responder/Dockerfile:28-33`)** | **Low** | `FROM eclipse-temurin:25-jdk-jammy` with `curl` installed. | Larger attack surface and extra binaries (`javac`, `curl`) available post-exploitation. |

---

## 2. Previously Identified Issues (Fixed in Source, Pending Container Rebuild)

- **Auth Code + PKCE (`S256`) + `state`**, **Keycloak `operator` `ROLE_ADMIN` removal**, **JWT `iss` + `aud` validation**, **Scoped `resource_access` & exact group match**, **Authenticated SSRF IP/role guard**, and **Nginx CSP/header inheritance** were implemented in the prior step and verified via 39/39 backend tests + Vite build, but the running `ocsp-responder` container (`Up About an hour`) has not yet been rebuilt with those changes.

