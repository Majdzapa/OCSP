# ADR-SEC-001: Canonical OIDC Issuer & Split-Horizon DNS

- **Status:** Proposed (Remediation for Split Public/Private URL Architecture)
- **Context:** Currently, `application.yml` and `.env.example` split `KEYCLOAK_PUBLIC_URL` (`localhost:8081`) from `KEYCLOAK_URL` (`keycloak:8081`), causing `iss` mismatches when strict issuer validation is enabled and risking browser redirects to unreachable internal Docker hostnames.
- **Decision:** Adopt **Option A (Single Canonical Public Identity Hostname + Split-Horizon DNS)** for Keycloak (`https://auth.ocsp.example.com`) paired with **Option D (Dedicated Internal Admin Port / Gateway)** (`PortIsolationFilter`: `:8080` public `/ocsp/**`, `:8089`/`:8443` private admin).
- **Consequences:** Browser and backend both validate against the identical canonical `iss` (`https://auth.ocsp.example.com/realms/incert`), while internal JWKS/token backchannel traffic routes over private DNS without leaving the internal network.

