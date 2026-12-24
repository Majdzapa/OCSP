# Incert OCSP Responder — Core Workflows

## 1. RFC 6960 OCSP Request Validation & Signing Workflow
Every `POST /ocsp` (`application/ocsp-request`) and `GET /ocsp/{base64}` (`%2B`/`%2F`/`%3D` standard Base64 or `base64url`) executes live without response caching:

```mermaid
sequenceDiagram
  autonumber
  participant C as Relying Party
  participant Ctrl as OcspResponderController
  participant Svc as OcspResponderService
  participant Match as CaSignerMatcher
  participant DB as CertificateStatusService (MariaDB/PG)
  participant HSM as MultiProviderOcspSigner (PKCS#11)

  C->>Ctrl: POST /ocsp (DER) or GET /ocsp/{base64}
  Ctrl->>Svc: handle(derBytes)
  Svc->>Svc: parseRequest() [max 10KB, 1..10 CertIDs]
  Svc->>Svc: validateCriticalExtensions() & validateNonce(1..32B)
  alt Unsupported critical ext / bad DER / bad nonce
    Svc-->>C: DER OCSPResponse (MALFORMED_REQUEST = 1)
  end
  Svc->>Match: selectBest(activeSigners, primaryCertId)
  alt Unknown or mixed Issuing CA
    Svc-->>C: DER OCSPResponse (UNAUTHORIZED = 6)
  else HSM LOCKED / no active signer
    Svc-->>C: DER OCSPResponse (TRY_LATER = 3)
  end
  loop For each CertID (same Issuing CA)
    Svc->>DB: findByCertId(hashAlg, issuerHashes, serial, sha1Fallback)
    DB-->>Svc: GOOD / REVOKED (omit CRLReason if null/UNSPECIFIED) / UNKNOWN
  end
  Svc->>HSM: Sign BasicOCSPResponse (echo Nonce if present)
  Svc-->>C: HTTP 200 (application/ocsp-response, SUCCESSFUL = 0)
```

---

## 2. KMS Event Synchronization & Cluster Reconciliation Workflow
1. **Ingestion (`CertificateStatusConsumerService`):** Consumes `CertificateStatusChanged` from RabbitMQ (`incert.certificate.status`, mTLS port `5671`), records an `inbox_event` row (idempotent on `event_id`), and delegates to `CertificateStatusService.applyStatusChange()`.
2. **Sequence Ordering:** Updates `revocation_status` only when `incoming.sequence >= stored.sequence` (stale events are skipped; failed events route to `ocsp.certificate.status.dlq` after 3 retries).
3. **Cluster-Shared Reconciliation (`OutboxReconciliationService`):** Incoming `OutboxManifestEvent` messages are persisted in `reconciliation_manifest_state` (`id = 1`) so all responder nodes report identical synchronization state via `GET /api/v1/admin/reconciliation/verify` and `GET /api/v1/admin/dashboard`.

---

## 3. Multi-HSM Runtime Activation & Signer Lifecycle
```mermaid
flowchart TD
  Boot["Responder Boot: DatabaseCryptoProviderLoader registers HSM 1 & HSM 2 as LOCKED"] --> Unlock["Admin unlocks HSM 1 (softhsm-primary) & HSM 2 (hsm-2-primary) with PIN"]
  Unlock --> KeyGen["Generate RSA/EC Key Pair inside target HSM token (CKA_EXTRACTABLE=false)"]
  KeyGen --> CSR["Generate PKCS#10 CSR -> Sign by Issuing CA in KMS"]
  CSR --> Import["Import & Activate Delegated Signer Cert (id-kp-OCSPSigning + id-pkix-ocsp-nocheck)"]
  Import --> Route["MultiProviderOcspSigner routes OCSP requests by Issuing CA across all active HSMs"]
```

- **Readiness Gate (`GET /ocsp/health`):** Returns `200 READY` as long as at least one HSM device is `ACTIVE` and has a valid signing certificate; returns `503 SERVICE_UNAVAILABLE` only if all HSMs are `LOCKED` or no valid signing cert exists.

---

## 4. Dual-Mode Authentication & User Management Workflow
- **`SELF_MANAGEMENT` mode:** `POST /api/v1/auth/login` issues HS256 JWT; `/api/v1/admin/users/**` manages local MariaDB/PostgreSQL users and mTLS `user_certificates`.
- **`KEYCLOAK` mode:** Validates Keycloak RS256 JWKS bearer tokens statelessly. `UserManagementController` rejects local user mutations (`POST/PUT/DELETE /users`) with **HTTP `409 Conflict`**, while preserving user read endpoints and mTLS `user_certificates` bindings.

---

## 5. OCSP Client Tester Workflow (Single & Option A Multi-CertID Batch)
1. Operator opens **Cert Checker** (`CertCheckerPage.js`) and pastes the Issuing CA PEM.
2. In **Single** mode or **Multi-CertID Batch** mode (1–10 serials under the same Issuing CA), `POST /api/v1/client/check` builds one `OCSPRequest` containing 1..10 `CertID`s.
3. `OcspClientService` sends the DER request (`POST` or `GET`), verifies the response signature, CA delegation, Nonce echo, and `[thisUpdate, nextUpdate]` freshness across every `SingleResponse`, and renders both the per-certificate table and an equivalent `openssl ocsp ... -serial ...` command.

