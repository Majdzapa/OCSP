# ADR-SEC-003: Strict JWT Issuer, Audience, and Scoped Role Validation

- **Status:** Proposed (`REM-03`, `REM-07`)
- **Context:** `SecurityConfig.jwtDecoder()` uses `NimbusJwtDecoder.withJwkSetUri()` (which skips `iss` and `aud`), and `KeycloakJwtAuthenticationConverter` reads roles from all `resource_access.*` clients, uses substring `.contains("admin")` on groups, and elevates username `"admin"` unconditionally.
- **Decision:** Enforce `JwtValidators.createDefaultWithIssuer(issuerUri)` + explicit `aud` validation (`ocsp-responder`), scope `resource_access` to `keycloak.client-id`, use exact group-to-role mapping, and remove hardcoded username elevation.
- **Consequences:** Prevents cross-client/cross-realm token confusion and privilege escalation via group naming.

