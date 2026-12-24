# Security Remediation Plan

**Document Version:** 1.0  
**Date:** 2026-12-24  
**Policy:** No source code modified prior to architectural approval. Actions are prioritized `P0` (Critical) through `P3` (Optional Hardening).

---

## P0 — Critical Vulnerabilities (Immediate Action Required)

| ID | Issue | Root Cause & Evidence | Recommended Fix | Validation |
| :--- | :--- | :--- | :--- | :--- |
| **REM-01** | **OAuth2 Implicit Flow without `state`, `nonce`, or PKCE** | `LoginPage.js:95-97` sends `response_type=token` with no `state`; `realm-export.json:72` enables `implicitFlowEnabled: true` | Disable `implicitFlowEnabled` & `directAccessGrantsEnabled`; migrate `ocsp-console` to Authorization Code + PKCE (`S256`) with `state` & `nonce` (or BFF with `HttpOnly` cookies) | Auth code without `code_verifier` or invalid `state` rejected |
| **REM-02** | **Default `operator` User Granted `ROLE_ADMIN` in Keycloak** | `keycloak/realm-export.json:162` assigns `realmRoles: ["ROLE_ADMIN", "ROLE_OPERATOR"]` to `operator` | Remove `ROLE_ADMIN` from `operator`; assign only `ROLE_OPERATOR` / `ROLE_AGENT` | Token for `operator` receives `403` on `/api/v1/admin/users` & signer activation |

## P1 — High-Priority Authentication & Authorization Issues

| ID | Issue | Root Cause & Evidence | Recommended Fix | Validation |
| :--- | :--- | :--- | :--- | :--- |
| **REM-03** | **Missing JWT `iss` and `aud` Validation in `KEYCLOAK` Mode** | `SecurityConfig.java:88-92` uses `NimbusJwtDecoder.withJwkSetUri()` (timestamp-only); `keycloak.issuer-uri` is unused | Add `JwtValidators.createDefaultWithIssuer(issuerUri)` + `aud` validator (`ocsp-responder`); add Keycloak `oidc-audience-mapper` | JWT with wrong `iss` or wrong `aud` returns `401` |
| **REM-04** | **Authenticated SSRF in `POST /api/v1/client/check`** | `OcspClientController.java:45-60` only overrides `responderUrl` for unauthenticated callers; any JWT user can target arbitrary internal URLs/ports | Validate `responderUrl` scheme (`http`/`https`), block loopback/link-local/RFC1918 IPs unless explicitly allowlisted, or restrict custom URLs to `ROLE_ADMIN` + allowlist | `http://169.254.169.254/` or `http://127.0.0.1:8089/` rejected with `400`/`403` |
| **REM-05** | **Split Public/Private Keycloak URLs & Issuer Mismatch Risk** | `.env.example:32-34` omits `KEYCLOAK_PUBLIC_URL` & `KEYCLOAK_ISSUER_URI`; `application.yml:34` falls back to `http://keycloak:8081` | Standardize canonical HTTPS `KC_HOSTNAME` + Split-Horizon DNS so browser and backend use the identical issuer URI | `iss` in browser token matches `issuer-uri` on backend |
| **REM-06** | **Plaintext HTTP & Wildcard CORS/Redirects in Keycloak Realm** | `realm-export.json:5, 73-88` sets `sslRequired: NONE`, `webOrigins: ["*"]`, wildcard `http://localhost:*/*` | Set `sslRequired: external`, exact HTTPS `redirectUris`, explicit `webOrigins`, and remove hardcoded `ocsp-user-sync-secret` | Cross-origin requests from unauthorized domains blocked; invalid redirect URI rejected |

## P2 — Medium-Severity Architectural & Hardening Improvements

| ID | Issue | Root Cause & Evidence | Recommended Fix | Validation |
| :--- | :--- | :--- | :--- | :--- |
| **REM-07** | **Permissive Role/Group Mapping in `KeycloakJwtAuthenticationConverter`** | Lines `40, 53-64` read all `resource_access.*`, use `.contains("admin")`, and auto-elevate username `"admin"` | Scope `resource_access` to `keycloak.client-id`, use exact group names, remove username `"admin"` hardcode | Group `"non-admin"` does not receive `ROLE_ADMIN` |
| **REM-08** | **`localStorage` Token Storage & Missing CSP** | `AuthContext.js` stores `ocsp_bearer_token` & `ocsp_id_token` in `localStorage`; `nginx.conf` lacks CSP | Add strict `Content-Security-Policy` immediately; evaluate BFF pattern (`HttpOnly`, `SameSite=Lax`, `Secure` cookies) for production | CSP header present on HTML & static assets |
| **REM-09** | **Nginx `add_header` Inheritance Drop on Static Assets** | `nginx.conf:50-53` defines `Cache-Control` inside `location ~* \.(js|css|...)$`, dropping server-level security headers | Repeat security headers in static asset `location` or use `ngx_headers_more` | `curl -I` on `.js` asset includes `X-Frame-Options` & `X-Content-Type-Options` |
| **REM-10** | **Duplicate Servlet Filter Execution & Local JWT Gaps** | `ClientCertificateAuthFilter` & `LocalBearerTokenAuthFilter` run on `/ocsp/**`; `LocalJwtTokenService` skips `iss`/`nbf` | Register `FilterRegistrationBean.setEnabled(false)` for both filters; enforce `iss` and `nbf` in `LocalJwtTokenService` | `/ocsp` requests do not invoke auth filters |

## P3 — Optional Hardening

- **REM-11:** Add explicit `server.forward-headers-strategy` restricted to trusted proxy CIDRs and terminate TLS at Nginx (`listen 443 ssl`, HSTS).
- **REM-12:** Add `AuthenticationEntryPoint` and `AccessDeniedHandler` JSON responses in `SecurityConfig` with `X-Correlation-Id`.
- **REM-13:** Add 401 response interceptor to `ocspClientApi` and `authApi` in `ocsp-console/src/api/client.js`.
- **REM-14:** Ensure `KEYCLOAK` mode rejects `POST /api/v1/auth/login/mtls` issuing incompatible HS256 tokens (or issues a proper session/OIDC token).

