# ADR-SEC-002: OAuth 2.0 Authorization Code + PKCE (S256) over Implicit Flow

- **Status:** Proposed (`REM-01`)
- **Context:** `LoginPage.js` currently uses `response_type=token` (OAuth 2.0 Implicit Flow) without `state`, `nonce`, or PKCE, exposing access tokens in URL fragments (`#access_token=...`) and browser history, and leaving the login flow vulnerable to CSRF/token injection.
- **Decision:** Disable `implicitFlowEnabled` and `directAccessGrantsEnabled` on Keycloak client `ocsp-console`, enforce `pkce.code.challenge.method = S256`, and require cryptographic `state` and `nonce` validation in the SPA (or migrate to a Spring Security BFF with `HttpOnly` session cookies).
- **Consequences:** Eliminates URL-fragment token leakage, enables secure `refresh_token` rotation, and aligns with OAuth 2.1 / OWASP ASVS V2/V3.

