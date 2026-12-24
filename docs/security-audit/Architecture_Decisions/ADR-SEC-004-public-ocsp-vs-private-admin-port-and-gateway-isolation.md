# ADR-SEC-004: Public OCSP Data Plane vs Private Admin Control Plane Separation

- **Status:** Accepted & Enforced in `prod` (`PortIsolationFilter`, `SecurityConfig`)
- **Context:** Public relying parties require unauthenticated RFC 6960 access on `/ocsp/**`, whereas PKI administration (`/api/v1/admin/**`, `/console/**`, `/swagger-ui/**`, `/actuator/**`) must never be exposed on the public OCSP ingress.
- **Decision:** Maintain a single unified identity architecture (`KEYCLOAK` or `SELF_MANAGEMENT` + mTLS) while enforcing network/port separation via `PortIsolationFilter` (`:8080` OCSP-only vs `:8089`/`:8443` internal/VPN admin) and independent `@PreAuthorize` RBAC on every admin endpoint.
- **Consequences:** Zero administrative attack surface on the public OCSP port, while never treating private network placement as a substitute for authentication/authorization.

