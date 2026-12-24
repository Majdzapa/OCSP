# Keycloak & Spring Security Configuration Reference

**Document Version:** 1.0  
**Date:** 2026-12-24  
**Scope:** Canonical OIDC, JWT Validation, Filter Chain Ordering, and Split-Horizon URL Configuration

---

## 1. Current vs Recommended URL & Hostname Matrix

| Parameter | Current Default (`application.yml` / `docker-compose.yml` / `.env.example`) | Recommended Production Configuration |
| :--- | :--- | :--- |
| **`KC_HOSTNAME`** | Unset (Keycloak infers `iss` dynamically from `Host` header: `localhost:8081` vs `keycloak:8081`) | `https://auth.ocsp.example.com` (`KC_HOSTNAME_STRICT=true`, `KC_PROXY_HEADERS=xforwarded`) |
| **`KEYCLOAK_PUBLIC_URL`** | `http://localhost:8081` (or falls back to `http://keycloak:8081` in `application.yml:34`!) | `https://auth.ocsp.example.com` |
| **`KEYCLOAK_ISSUER_URI`** | `http://keycloak:8081/realms/incert` (unused by `SecurityConfig.jwtDecoder()`!) | `https://auth.ocsp.example.com/realms/incert` (validated via `JwtValidators.createDefaultWithIssuer`) |
| **`KEYCLOAK_JWK_SET_URI`** | `http://keycloak:8081/realms/incert/protocol/openid-connect/certs` | `https://auth.ocsp.example.com/realms/incert/protocol/openid-connect/certs` (routed internally via Split-Horizon DNS) |
| **`keycloak.realm` `sslRequired`** | `NONE` (`keycloak/realm-export.json:5`) | `external` (or `all` with internal TLS) |
| **`ocsp-console` OAuth2 Flow** | `implicitFlowEnabled: true`, `response_type=token`, no `state`, no PKCE | `standardFlowEnabled: true`, `implicitFlowEnabled: false`, `pkce.code.challenge.method: S256` |
| **`ocsp-console` `redirectUris`** | 12 wildcard `http://localhost:*/*` entries | Exact HTTPS callback: `https://admin.ocsp.example.com/console/login` |
| **`ocsp-console` `webOrigins`** | `["*"]` (`realm-export.json:88`) | `["https://admin.ocsp.example.com"]` |

---

## 2. Spring Security Filter Chains (`SecurityConfig.java`)

### 2.1 Existing Filter Chain Ordering
1. **`@Order(1)` `ocspProtocolFilterChain`**: `securityMatcher("/ocsp", "/ocsp/**", "/actuator/health", "/actuator/info")` (plus `/actuator/prometheus` when port isolation is off) -> `permitAll()`, stateless, CSRF disabled.
2. **`@Order(2)` `authBoundaryFilterChain`**: `securityMatcher("/api/v1/auth/**")` -> `permitAll()` + `applyAuthMechanisms`.
3. **`@Order(3)` `adminAndAppFilterChain`**: Default catch-all -> `permitAll()` for `/`, `/console/**`, `/docs/**`, `/api/v1/client/**`; `authenticated()` for `/api/v1/admin/**`, `/v3/api-docs/**`, `/swagger-ui/**`, `anyRequest()`.

### 2.2 Required Hardening Changes (Reference)
1. **Disable Auto Servlet Registration of `@Component` Security Filters:** Add `FilterRegistrationBean` with `setEnabled(false)` for `ClientCertificateAuthFilter` and `LocalBearerTokenAuthFilter` so they do not execute on `@Order(1)` `/ocsp/**`.
2. **Enforce Issuer + Audience in `jwtDecoder()`:** Replace `NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build()` with a `@Bean JwtDecoder` combining:
   - `JwtValidators.createDefaultWithIssuer(keycloakProperties.getIssuerUri())`
   - Custom `OAuth2TokenValidator<Jwt>` verifying `aud` contains `ocsp-responder` (paired with a Keycloak `oidc-audience-mapper` on `ocsp-console`).
3. **Restrict `KeycloakJwtAuthenticationConverter`:**
   - Extract `resource_access` roles **only** from `resource_access.get(keycloakProperties.getClientId())`.
   - Replace `groupName.contains("admin")` substring checks with exact group path/name matching (`/ocsp-administrators`, `/ocsp-agents`, `/ocsp-operators`, `/ocsp-auditors`).
   - Remove the hardcoded `username.equalsIgnoreCase("admin")` -> `ROLE_ADMIN` escalation (`KeycloakJwtAuthenticationConverter.java:62-64`).
4. **Trusted Forwarded Headers (`application-prod.yml`):**
   - Configure `server.forward-headers-strategy: NATIVE` (or `FRAMEWORK`) **only** when behind a trusted reverse proxy, with Tomcat `internal-proxies` restricted to the reverse proxy CIDR/IP.

