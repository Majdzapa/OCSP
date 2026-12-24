# Security Test Matrix (Public & Private URL Access)

**Document Version:** 1.0  
**Date:** 2026-12-24  
**Scope:** Positive and Negative Security Verification Cases for `ocsp-responder`, `ocsp-console`, Keycloak, and Reverse Proxy

| Test ID | Category | Scenario | Target URL / Path | Expected Result | Current Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | AuthN | Public unauthenticated access to Admin API | `GET /api/v1/admin/dashboard` (no token) | `401 Unauthorized` | Verified |
| **SEC-02** | AuthN | Private unauthenticated access to Admin API | `GET :8089/api/v1/admin/signers` (no token) | `401 Unauthorized` | Verified |
| **SEC-03** | AuthZ | `ROLE_AUDITOR` calling mutating signer/user endpoint | `POST /api/v1/admin/signers` (Auditor JWT) | `403 Forbidden` | Verified (`OcspPermissionEvaluatorTest`) |
| **SEC-04** | AuthZ | `ROLE_AGENT` attempting signer activation (`ROLE_ADMIN` only) | `POST /api/v1/admin/signers/{id}/cert?activateImmediately=true` | `403 Forbidden` | Verified (`OcspSignerControllerTest`) |
| **SEC-05** | Public API | Anonymous RFC 6960 `POST /ocsp` & `GET /ocsp/{b64}` | `POST :8080/ocsp` (valid DER) | `200 OK` (`application/ocsp-response`) | Verified (`OcspResponderControllerTest`) |
| **SEC-06** | Port Isolation | External caller accessing `/api/v1/admin/**` on public OCSP port (`8080`) | `GET :8080/api/v1/admin/dashboard` (`prod` profile) | `404 Not Found` (`PortIsolationFilter`) | Verified (`PortIsolationFilterTest`) |
| **SEC-07** | Port Isolation | Admin port (`8089`) rejecting public OCSP signing queries | `POST :8089/ocsp` (`prod` profile) | `404 Not Found` (`PortIsolationFilter`) | Verified (`PortIsolationFilterTest`) |
| **SEC-08** | JWT | Invalid JWT signature | `GET /api/v1/admin/dashboard` (tampered signature) | `401 Unauthorized` | Verified |
| **SEC-09** | JWT | Wrong `iss` claim (e.g. `http://evil.local/realms/incert`) | `GET /api/v1/admin/dashboard` (mismatched `iss`) | `401 Unauthorized` | **GAP (`REM-03`)** — currently accepted if signed by JWKS |
| **SEC-10** | JWT | Wrong `aud` claim | `GET /api/v1/admin/dashboard` (`aud=other-service`) | `401 Unauthorized` | **GAP (`REM-03`)** — `aud` not checked |
| **SEC-11** | JWT | Expired token (`exp` in past) | `GET /api/v1/admin/dashboard` (expired JWT) | `401 Unauthorized` | Verified |
| **SEC-12** | Proxy Headers | Spoofed `X-Forwarded-Host` / `X-Forwarded-Proto` from untrusted client | `GET /api/v1/auth/config` with spoofed headers | Ignored / canonical URL returned | Verified (ignored unless proxy trusted) |
| **SEC-13** | CORS | Request from unauthorized `Origin: https://evil.example` | `OPTIONS /api/v1/admin/dashboard` | No `Access-Control-Allow-Origin` returned | Verified (in `prod` once localhost removed) |
| **SEC-14** | OIDC | Invalid `redirect_uri` in Keycloak authorization request | `GET /realms/incert/.../auth?redirect_uri=https://evil.example/cb` | Keycloak error (`Invalid redirect_uri`) | **GAP (`REM-06`)** — wildcard `localhost:*/*` currently open |
| **SEC-15** | SSRF | Authenticated user passing internal URL to OCSP Client Tester | `POST /api/v1/client/check` (`responderUrl=http://169.254.169.254/`) | `400 Bad Request` / Blocked | **GAP (`REM-04`)** — currently unblocked for auth users |

