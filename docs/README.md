# Incert OCSP Responder — Documentation Hub

> **Baseline:** `ocsp-responder` v2.0.0-SNAPSHOT + `ocsp-console` v1.0.0 (Java 25, Spring Boot 4.0, React 18 + Mantine v7)

## 1. Core Clean Documentation

| Document | Purpose | Audience |
| :--- | :--- | :--- |
| [ARCHITECTURE_BLUEPRINT.md](./blueprint/ARCHITECTURE_BLUEPRINT.md) | Clean system blueprint: domain modules, Multi-HSM (`p11-kit` + SoftHSM2), MariaDB/PostgreSQL dual-DB, security, agentless OpenTelemetry, and Docker deployment | Architects, Tech Leads, Security |
| [CORE_WORKFLOWS.md](./workflows/CORE_WORKFLOWS.md) | End-to-end technical & operational workflows with sequence diagrams (RFC 6960 OCSP, RabbitMQ sync/reconciliation, Multi-HSM lifecycle, Auth, Batch Client) | Engineers, SREs, QA |
| [Incert-OCSP-RFC6960-Compliance-Audit-v2.pdf](./rfc6960-assessment/Incert-OCSP-RFC6960-Compliance-Audit-v2.pdf) | Evidence-based RFC 6960 / RFC 8954 / RFC 5280 compliance audit (39 requirements, item-by-item breakdown) | Compliance, Auditors, Clients |
| [Incert-OCSP-Functional-Documentation.md](./functional-documentation/Incert-OCSP-Functional-Documentation.md) | Functional capabilities & console user guide | Product Owners, Operators |
| [adr/](./adr/) | Architecture Decision Records (`ADR-001` – `ADR-011`) | Architects, Engineers |
| [modules/ROOT/pages/](./modules/ROOT/pages/) | Antora documentation source (`http://localhost:3002/docs`) | All Stakeholders |

---

## 2. Recommended Enterprise Project Documentation Structure

For a production PKI / Validation Authority project, the following documentation set should exist and stay version-controlled alongside code:

1. **Architecture Blueprint (`docs/blueprint/`):** System context, module boundaries, C4 diagrams, data/security/observability architecture, and deployment topology.
2. **Core Workflows & Runbooks (`docs/workflows/` & `docs/runbooks/`):** Sequence diagrams for critical flows plus operational SOPs (HSM PIN unlock/rotation, DB failover, DLQ replay, incident response, NTP skew check).
3. **Architecture Decision Records (`docs/adr/`):** Immutable rationale for key technology/security choices (e.g., Modulith, RabbitMQ mTLS, Pattern 2 runtime PIN activation, multi-DB Flyway `{vendor}`).
4. **Protocol & Compliance Evidence (`docs/rfc6960-assessment/`):** Normative compliance matrix traced directly to source files and automated tests.
5. **API & Data Contracts:** OpenAPI/Swagger spec (disabled in `prod`, exported in CI) + Flyway clean schema baselines (`mysql/` & `postgresql/`).
6. **Project Governance & AI Constitution (`.specify/memory/constitution.md`):** Non-negotiable engineering, security, and testing gates.

