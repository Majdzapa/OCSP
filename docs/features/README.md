# Feature Guides & Implementation Plans

This directory contains actionable feature specifications, integration guides, and engineering implementation plans aligned with the Incert OCSP Responder codebase (`ocsp-responder` v2.0.0-SNAPSHOT).

| Feature Document | Scope | Code Changes Needed? |
| :--- | :--- | :--- |
| [Thales / SafeNet Luna HSM Integration](./thales-luna-hsm-integration.md) | Step-by-step setup of Thales/SafeNet Luna HSM (NTLS/STC trust, local Windows/Linux, Docker overlay, Kubernetes, Admin Console & API registration, multi-HSM coexistence) | **None** (Config & DB registration only) |
| [Post-Quantum Cryptography (PQC) for OCSP](./pqc-ocsp-implementation-plan.md) | Engineering plan for NIST FIPS 204 (**ML-DSA**) and FIPS 205 (**SLH-DSA**) OCSP signing via PKCS#11 v3.2, BouncyCastle 1.80+, Strategy Pattern extensions, HSM vendor readiness, and Dual-Hierarchy migration | **Yes** (Phased 4-layer plan documented) |

