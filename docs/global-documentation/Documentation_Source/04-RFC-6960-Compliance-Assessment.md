# Incert OCSP Responder — RFC 6960 Compliance Assessment

**Document Version:** 2.0  
**Date:** 2026-12-24  
**Reference Specifications:** RFC 6960 (OCSP), RFC 8954 (OCSP Nonce), RFC 5280 (X.509 / CRLReason), RFC 4648 (Base64)

---

## 1. Executive Compliance Summary

All core RFC 6960 protocol mechanics for a **Non-Caching, Live-Database, Delegated/Direct-CA OCSP Responder** have been verified directly against the Java source code and JUnit 5 test suite (`OcspResponderControllerTest`, `OcspResponderServiceTest`, `CertificateStatusServiceTest`, `MultiProviderOcspSignerTest`).

| Classification | Count | Summary |
| :--- | :---: | :--- |
| **Implemented** | 19 | Request/Response ASN.1 DER, HTTP POST & GET (Standard Base64 + Base64URL), SHA-1 & SHA-256 CertID, Same-CA Multi-CertID, `good`/`revoked`/`unknown`, `CRLReason` omission, `thisUpdate`/`nextUpdate`/`producedAt`, `ResponderID` by-Name, RFC 8954 Nonce, Critical Extension rejection, Delegated & Direct CA signing, Error codes (`malformedRequest`, `tryLater`, `unauthorized`, `internalError`) |
| **Partial** | 1 | `ResponderID` supports `byName` only (`byKey` hash not exposed as toggle) |
| **Not Applicable** | 2 | `sigRequired` (5) (public responder does not require signed OCSP requests); `ArchiveCutoff` (optional CRL archive extension) |
| **Client Confirmation** | 4 | HTTP Caching headers (`Cache-Control`/`Expires`, RFC 6960 §A.1.1), Nonce enforcement policy (optional vs mandatory), `nextUpdate` window per CA (`PT24H`), `ResponderID` `byName` vs `byKey` preference |

---

## 2. Detailed RFC 6960 Compliance Matrix

| RFC Section | Normative Level | Requirement | Actual Implementation & Source Evidence | Status |
| :--- | :---: | :--- | :--- | :--- |
| **§2.1 / §4.1.1** | MUST | Parse DER `OCSPRequest` (`TBSRequest`, `requestList`) | `OcspResponderService.parseRequest()` enforces `<= 10240` bytes, non-empty `requestList`, `<= 10` CertIDs (`OcspResponderServiceTest`) | **Implemented** |
| **§4.1.1** | MUST | `CertID` (`hashAlgorithm`, `issuerNameHash`, `issuerKeyHash`, `serialNumber`) | Supports SHA-1 (`20B`) and SHA-256 (`32B`) lookups in `CertificateStatusService.findByCertId()` with `CaSignerMatcher.computeSha1IssuerHashes()` fallback | **Implemented** |
| **§4.1.1** | MAY | Multiple `CertID`s in a single `OCSPRequest` | Loops over `requestList` (`1..maxCertIds`), enforces same Issuing CA across all items (`UNAUTHORIZED` on mismatch) | **Implemented** |
| **§4.1.2 / X.509** | MUST | Reject unrecognized critical extensions | `OcspResponderService.validateCriticalExtensions()` rejects any critical request extension != `id_pkix_ocsp_nonce` and any critical `singleRequestExtensions` -> `MALFORMED_REQUEST` | **Implemented** |
| **§4.2.1** | MUST | `OCSPResponseStatus` (`successful=0`, `malformedRequest=1`, `internalError=2`, `tryLater=3`, `unauthorized=6`) | Mapped in `OcspResponderService.handle()` (`buildErrorResponse()`); `sigRequired(5)` unused (`optionalSignature` not required) | **Implemented** |
| **§4.2.1** | MUST | `BasicOCSPResponse` (`tbsResponseData`, `signatureAlgorithm`, `signature`, `certs`) | Built via `BasicOCSPRespBuilder`, signed via HSM `ContentSigner` (`MultiProviderOcspSigner`), embeds signer chain | **Implemented** |
| **§4.2.1** | MUST | `ResponderID` (`byName` or `byKey`) | Uses `new RespID(chain[0].getSubject())` (`byName`) at `OcspResponderService.java:269` | **Partial** (`byName` only) |
| **§4.2.1** | MUST | `CertStatus` (`good`, `revoked`, `unknown`) | `toBcStatus()` maps `GOOD`, `REVOKED` (`RevokedStatus`), and `UNKNOWN` / missing (`UnknownStatus`) | **Implemented** |
| **§4.2.1 / RFC 5280 §5.3.1** | SHOULD | `revocationTime` & optional `revocationReason` (omit if unspecified) | `toBcStatus()` omits `CRLReason` when DB `revocation_reason` is `null` or `UNSPECIFIED(0)`, encodes `1..10` otherwise | **Implemented** |
| **§4.2.2.1** | MUST / SHOULD | `thisUpdate`, `nextUpdate`, `producedAt` | `thisUpdate = producedAt = now`, `nextUpdate = now.plus(nextUpdateWindow)` (`PT24H` default) | **Implemented** |
| **§4.2.2.2** | MUST | Authorized Responder (Direct CA or Delegated `id-kp-OCSPSigning` EKU) | `CaSignerMatcher.selectBest()` checks `notBefore`/`notAfter`, Direct CA (`subject` + `SPKI`), and Delegated EKU (`id_kp_OCSPSigning`) + AKI/IssuerDN | **Implemented** |
| **§4.2.2.2.1** | MAY | `id-pkix-ocsp-nocheck` extension on delegated responder cert | Verified in `OcspClientService.verifyResponderAuthorization()` and supported on imported delegated certs | **Implemented** |
| **§4.4.1 / RFC 8954** | SHOULD | `Nonce` extension (`1..32` octets) | `validateNonce()` enforces `1..32` octets (`maxNonceOctets=32`) and echoes `Nonce` in `BasicOCSPResponse` extensions | **Implemented** |
| **§A.1** | MUST | HTTP `POST` (`application/ocsp-request` -> `application/ocsp-response`) | `OcspResponderController.handlePost()` | **Implemented** |
| **§A.1 / RFC 4648** | MUST | HTTP `GET /ocsp/{base64}` (Standard Base64 with `%2B`/`%2F`/`%3D` & Base64URL) | `OcspResponderController.handleGetRequest()` + `percentDecodePreservingPlus()` + `ManagementPortConnectorConfig` (`EncodedSolidusHandling.PASS_THROUGH`) + `ocspHttpFirewall()` | **Implemented** |
| **§A.1.1** | SHOULD | HTTP Caching headers (`Cache-Control`, `Expires`, `ETag`) | Not emitted (zero-cache architecture returns live DB state on every request) | **Client Confirmation** |

---

## 3. Open Client-Confirmation Items

1. **HTTP Caching Headers (`§A.1.1`):** Confirm whether CDN/proxy caching (`Cache-Control: max-age=...`) should be enabled for `GET /ocsp/**` or remain disabled for strict real-time revocation freshness.
2. **`ResponderID` Choice (`§4.2.1`):** Confirm whether `byName` satisfies all target relying parties or if `byKey` (SHA-1 of responder public key) should be added as a per-signer option.
3. **Nonce Policy (`RFC 8954`):** Confirm whether `Nonce` remains optional (echoed when sent) or if specific CAs require rejecting nonce-less requests.
4. **`nextUpdate` Window (`§4.2.2.1`):** Confirm if `PT24H` meets Relying Party tolerance or needs per-CA configuration.

