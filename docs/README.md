# Incert OCSP Responder — Documentation Hub

> **Baseline:** `ocsp-responder` v2.0.0-SNAPSHOT + `ocsp-console` v1.0.0 (Java 25, Spring Boot 4.0, React 18 + Mantine v7, MariaDB 10.11 & PostgreSQL 16, Multi-HSM SoftHSM2 / `p11-kit` / Utimaco R3)

## 1. Master Commercial, Technical & Compliance Documentation

| Document | Purpose | Audience |
| :--- | :--- | :--- |
| [Incert_OCSP_Commercial_and_Technical_Architecture_v3.pdf](./master-documentation/Incert_OCSP_Commercial_and_Technical_Architecture_v3.pdf) ([MD](./master-documentation/Incert_OCSP_Commercial_and_Technical_Architecture_v3.md)) | **Complete v3.0 Commercial & Technical Architecture Reference + Audit Report** (Big Picture, Workflows, Auth/PKCE, Multi-HSM/Utimaco, Auto-Reconciliation, RFC 6960 Matrix & Client Confirmations) | Clients, Architects, Engineers, Auditors |
| [OPERATIONS_RUNBOOK.md](./runbooks/OPERATIONS_RUNBOOK.md) | Day-2 SOPs: MariaDB vs PostgreSQL, Utimaco Docker/Windows setup, Pattern 2 HSM unlock, DLQ & auto-reconciliation | DevOps, SREs, PKI Operators |
| [ARCHITECTURE_BLUEPRINT.md](./blueprint/ARCHITECTURE_BLUEPRINT.md) | Concise architecture blueprint & domain module map | Architects, Tech Leads |
| [CORE_WORKFLOWS.md](./workflows/CORE_WORKFLOWS.md) | Core sequence & flow diagrams | Engineers, QA |

## 2. Specialized Documentation Suites

| Folder | Contents |
| :--- | :--- |
| [global-documentation/](./global-documentation/) | Modular client overview, engineering reference, ADR compendium, RFC 6960 PDF, 12 `.mmd` diagrams, and [Source_Code_Traceability.md](./global-documentation/Source_Code_Traceability.md) |
| [security-audit/](./security-audit/) | Authentication & Public/Private URL security audit PDFs, Keycloak/Spring Security guide, OWASP findings, remediation plan, 6 auth `.mmd` diagrams, and security ADRs |
| [rfc6960-assessment/](./rfc6960-assessment/) | Standalone [Incert-OCSP-RFC6960-Compliance-Audit-v2.pdf](./rfc6960-assessment/Incert-OCSP-RFC6960-Compliance-Audit-v2.pdf) |
| [adr/](./adr/) | Original Architecture Decision Records (`ADR-001` – `ADR-011`) |
| [features/](./features/) | Feature Guides & Implementation Plans: [Thales / SafeNet Luna HSM](./features/thales-luna-hsm-integration.md) and [Post-Quantum Cryptography (PQC)](./features/pqc-ocsp-implementation-plan.md) |
| [modules/ROOT/pages/](./modules/ROOT/pages/) | Antora documentation source |
| [functional-documentation/](./functional-documentation/) & [solution-architecture/](./solution-architecture/) | Historical v1.0 functional & commercial docs (superseded by v3.0 master reference above) |
