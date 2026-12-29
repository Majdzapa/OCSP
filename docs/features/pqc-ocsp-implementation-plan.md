# Feature Implementation Plan: Post-Quantum Cryptography (PQC) for OCSP

> **Document Type:** Technical Architecture & Feature Implementation Plan  
> **Target Baseline:** `ocsp-responder` v2.0.0-SNAPSHOT (Java 25, Spring Boot 4.0, BouncyCastle `1.78.1`, `ipkcs11wrapper` `1.0.9`)  
> **Standards Scope:** NIST FIPS 204 (**ML-DSA**), NIST FIPS 205 (**SLH-DSA**), IETF RFC 9881 (ML-DSA in X.509/PKIX), OASIS **PKCS#11 v3.2**, RFC 6960 (OCSP), IETF LAMPS Composite Signatures (Phase 2)

---

## 1. Executive Summary

This plan defines how to add **Post-Quantum Cryptography (PQC)** signing and certificate validation to the Incert OCSP Responder so it can issue quantum-resistant OCSP responses (`BasicOCSPResponse`) using **ML-DSA** (FIPS 204, formerly Dilithium) and **SLH-DSA** (FIPS 205, formerly SPHINCS+), backed by PQC-capable HSMs (Utimaco Quantum Protect, Thales Luna PQC Firmware, or software/test PKCS#11 modules).

Because the OCSP responder already implements:
- an **Open-Closed Strategy Pattern** (`KeyPairStrategies` + `SignatureStrategies`),
- **live HSM mechanism introspection** (`/providers/{id}/capabilities`), and
- **per-Issuer-CA Best-Match Signer selection** (`OcspSignerSelector`),

PQC can be introduced **cleanly and incrementally** without breaking existing RSA/ECDSA CAs or clients.

---

## 2. Target PQC Algorithms & Standards

| Algorithm | Standard | Security Level | Public Key | Signature Size | OID (Final NIST) | OCSP Suitability |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **ML-DSA-44** | FIPS 204 | NIST Level 2 | 1,312 B | 2,420 B | `2.16.840.1.101.3.4.3.17` | High-throughput OCSP (fast sign/verify, smallest PQC sig) |
| **ML-DSA-65** | FIPS 204 | NIST Level 3 | 1,952 B | 3,309 B | `2.16.840.1.101.3.4.3.18` | **Recommended enterprise default** (CNSA / eIDAS aligned) |
| **ML-DSA-87** | FIPS 204 | NIST Level 5 | 2,592 B | 4,627 B | `2.16.840.1.101.3.4.3.19` | Maximum security (CNSA 2.0) |
| **SLH-DSA-SHA2-128s / 192s / 256s** | FIPS 205 | Levels 1 / 3 / 5 | 32–64 B | 7,856–29,792 B | `2.16.840.1.101.3.4.3.20+` | Hash-based backup (slow signing — avoid for high-TPS OCSP; suitable for low-volume / root-backed signers) |
| **Composite ML-DSA + ECDSA/RSA** | IETF LAMPS draft | Hybrid | ~2–2.3 KB | ~3.4–3.6 KB | Draft OIDs | **Phase 2** (once IETF LAMPS Composite OIDs & HSM support finalize) |

> **Recommendation:** Implement **Pure ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)** first in **Dual-Hierarchy mode** (parallel Classical CA + PQC CA), followed by SLH-DSA and Composite signatures in Phase 2.

---

## 3. Codebase Gap Analysis (Verified from Source)

| Component | Current Implementation (Code Reference) | Gap for PQC |
| :--- | :--- | :--- |
| **BouncyCastle** | `pom.xml:26` — `bcpkix-jdk18on` & `bcprov-jdk18on` **`1.78.1`** | `1.78.1` predates final NIST FIPS 204/205 OIDs & `DefaultSignatureAlgorithmIdentifierFinder` support for `ML-DSA-44/65/87`. **Must upgrade to `1.80+` (or `1.81+`).** |
| **PKCS#11 JNI Wrapper** | `pom.xml:117` — `org.xipki:ipkcs11wrapper` **`1.0.9`** | PKCS#11 v2.40/v3.0 only; lacks PKCS#11 v3.2 PQC constants (`CKM_ML_DSA`, `CKA_PARAMETER_SET`, `CK_SIGN_ADDITIONAL_CONTEXT`). **Must upgrade to PKCS#11 v3.2-capable version.** |
| **PKCS#11 Constants** | `Pkcs11Constants.java:41-84` | Only defines `CKK_RSA`, `CKK_EC`, and RSA/ECDSA mechanisms. Needs PKCS#11 v3.2 PQC key types, attributes, parameter sets, and mechanisms. |
| **Mechanism Params** | `Pkcs11Mechanism.java:6-46`, `XiPkiPkcs11Library.java` | Only supports parameterless mechanisms and `CK_RSA_PKCS_PSS_PARAMS`. Needs optional `CK_SIGN_ADDITIONAL_CONTEXT` (hedging + context) for ML-DSA/SLH-DSA. |
| **Key Generation** | `KeyPairStrategies.java:11-14` | Only `EcKeyPairStrategy` and `RsaKeyPairStrategy`. Needs `MlDsaKeyPairStrategy` (and `SlhDsaKeyPairStrategy`). |
| **Signing** | `SignatureStrategies.java:11-15` | Only `EcdsaSignatureStrategy`, `RsaPssSignatureStrategy`, `RsaPkcsSignatureStrategy`. Needs `MlDsaSignatureStrategy` (pure full-message sign, **no JVM pre-hashing**). |
| **Public Key Decoding** | `Pkcs11ObjectStore.java:40-44, 77-103` | Hardcodes `keyType == CKK_EC ? "EC" : "RSA"` and only builds RSA/EC `SubjectPublicKeyInfo`. Must decode `CKK_ML_DSA` (`CKA_PARAMETER_SET` + `CKA_VALUE`) into NIST OID `SubjectPublicKeyInfo`. |
| **ContentSigner** | `Pkcs11ContentSigner.java:15-29` | Uses `DefaultSignatureAlgorithmIdentifierFinder`. Must verify absent `AlgorithmIdentifier` parameters (no `DERNull` per RFC 9881). |
| **OCSP Response & HTTP** | `application.yml` (`max-request-bytes: 10240`) | Request CertIDs remain SHA-1/SHA-256 hashes (unchanged), but PQC-signed OCSP responses grow from ~2 KB to **6–12 KB** (ML-DSA-65 + cert chain). Verify reverse-proxy/Nginx buffers and `max-request-bytes` if signed OCSP requests are used. |
| **Frontend Console** | `ocsp-console` Signer creation / key generation modals | Should render algorithms dynamically from `GET /api/v1/admin/signing-certificates/providers/{id}/capabilities` so `ML-DSA-44/65/87` appear automatically on PQC-capable HSM slots. |

---

## 4. Phased Implementation Plan

### Phase 1 — Dependency & Cryptographic Foundation

1. **Upgrade BouncyCastle** in `ocsp-responder/pom.xml`:
   - Bump `<bouncycastle.version>` from `1.78.1` to `1.80` (or latest `1.81+`).
   - Run the full existing test suite (`mvn test`, 153+ tests) to confirm zero regressions on RSA/ECDSA OCSP signing, CSR generation, and X.509 parsing.
2. **Upgrade `org.xipki:ipkcs11wrapper`** in `ocsp-responder/pom.xml`:
   - Upgrade to the latest PKCS#11 v3.2-compatible release supporting `CKA_PARAMETER_SET`, `CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`, and `CK_SIGN_ADDITIONAL_CONTEXT`.
   - Verify pre-built native JNI libraries remain available for `linux-x86_64`, `linux-aarch64`, `macos-universal`, and `win-x86_64`.

---

### Phase 2 — PKCS#11 v3.2 Engine Extensions

#### 2.1 Add PKCS#11 v3.2 Constants (`Pkcs11Constants.java`)
Add OASIS PKCS#11 v3.2 definitions:
- **Key types:** `CKK_ML_DSA = 0x0000004AL`, `CKK_SLH_DSA = 0x0000004BL`
- **Attributes:** `CKA_PARAMETER_SET = 0x0000061DL`
- **ML-DSA Parameter Sets:** `CKP_ML_DSA_44 = 0x00000001L`, `CKP_ML_DSA_65 = 0x00000002L`, `CKP_ML_DSA_87 = 0x00000003L`
- **Mechanisms:** `CKM_ML_DSA_KEY_PAIR_GEN = 0x0000001CL`, `CKM_ML_DSA = 0x0000001DL`, `CKM_SLH_DSA_KEY_PAIR_GEN = 0x0000002DL`, `CKM_SLH_DSA = 0x0000002EL`
- *(Vendor note)*: If targeting pre-v3.2 HSM firmware (e.g., early Utimaco Quantum Protect or Thales Luna Q-Tech vendor mechanisms in the `CKM_VENDOR_DEFINED = 0x80000000L` range), make the vendor mechanism mapping configurable per `CryptoProvider` or via a dedicated strategy subclass.

#### 2.2 Extend `Pkcs11Mechanism` & `XiPkiPkcs11Library`
- Support parameterless `CKM_ML_DSA` (default hedged mode per PKCS#11 v3.2) and optional `CK_SIGN_ADDITIONAL_CONTEXT` (`hedgingVariant = CKH_HEDGE_PREFERRED`, empty context) for HSMs that require an explicit mechanism parameter struct.

#### 2.3 Implement `MlDsaKeyPairStrategy` (`lu.incert.ocsp.signing.pkcs11.crypto`)
- Implement `KeyPairStrategy`:
  - `keyAlgorithmName()` → `"ML-DSA"`
  - `pkcs11KeyType()` → `CKK_ML_DSA`
  - `keyPairGenMechanism()` → `CKM_ML_DSA_KEY_PAIR_GEN`
  - `supportedKeySizes()` → `List.of(44, 65, 87)` (parameter set identifiers representing ML-DSA-44 / 65 / 87)
  - `defaultSignatureAlgorithm()` → `"ML-DSA-65"`
  - `generate(...)`:
    - Public key template: `CKA_TOKEN=true`, `CKA_VERIFY=true`, `CKA_LABEL`, `CKA_ID`, `CKA_PARAMETER_SET = CKP_ML_DSA_44|65|87`
    - Private key template: `CKA_TOKEN=true`, `CKA_PRIVATE=true`, `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, `CKA_SIGN=true`, `CKA_LABEL`, `CKA_ID`
- Register `new MlDsaKeyPairStrategy()` in `KeyPairStrategies.java`.

#### 2.4 Implement `MlDsaSignatureStrategy` (`lu.incert.ocsp.signing.pkcs11.crypto`)
- Implement `SignatureStrategy`:
  - `keyType()` → `"ML-DSA"`
  - `pkcs11KeyType()` → `CKK_ML_DSA`
  - `supportedAlgorithms()` → `List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")`
  - `requiredMechanism(...)` → `CKM_ML_DSA`
  - `sign(...)`:
    - **Critical:** Do **NOT** pre-hash `data` in the JVM! FIPS 204 Pure ML-DSA computes $\mu = \text{SHAKE256}(\text{tr} \parallel M')$ inside the HSM using the public key hash `tr`. Pass raw DER bytes (`ResponseData` or `CertificationRequestInfo`) directly to `C_SignInit(CKM_ML_DSA)` + `C_Sign(data)`.
- Register `new MlDsaSignatureStrategy()` in `SignatureStrategies.java`.

#### 2.5 Extend `Pkcs11ObjectStore` Public Key Decoding
- Update `listPrivateKeys()` (`Pkcs11ObjectStore.java:40-44`) to map `CKK_ML_DSA` → `"ML-DSA"` (and resolve parameter set `44`/`65`/`87` from `CKA_PARAMETER_SET` on the private or public key object).
- Update `extractSubjectPublicKeyInfo()` (`Pkcs11ObjectStore.java:77-103`) for `CKK_ML_DSA`:
  - Read `CKA_PARAMETER_SET` → map to NIST OID (`NISTObjectIdentifiers.id_ml_dsa_44`, `id_ml_dsa_65`, `id_ml_dsa_87`).
  - Read `CKA_VALUE` → raw ML-DSA public key bytes (1,312 / 1,952 / 2,592 bytes).
  - Return `new SubjectPublicKeyInfo(new AlgorithmIdentifier(oid), rawPublicKeyBytes)` — **with NO `DERNull` parameter** (per RFC 9881).

#### 2.6 Verify `Pkcs11ContentSigner` & `Pkcs11CsrGenerator`
- Confirm `DefaultSignatureAlgorithmIdentifierFinder.find("ML-DSA-65")` in BC `1.80+` returns `AlgorithmIdentifier(id_ml_dsa_65)` with `parameters == null`.
- Confirm `PKCS10CertificationRequestBuilder.build(contentSigner)` produces a valid RFC 9881 ML-DSA CSR verifiable by OpenSSL 3.5+ / BouncyCastle `1.80+`.

---

### Phase 3 — OCSP Responder, Trust Store & Database Verification

1. **Multi-CA Coexistence (Zero Breaking Changes):**
   - `OcspSignerSelector` selects the active signer by **Issuer CA (`issuerNameHash` / `issuerKeyHash`)**.
   - Classical RSA/ECDSA CAs continue using RSA/ECDSA delegated OCSP signers.
   - New PQC Issuing CAs (ML-DSA) are imported into **Trusted CAs** (`trusted_cas`) and paired with ML-DSA delegated OCSP signers (`ocsp_signers`).
   - Both classical and PQC OCSP queries are served simultaneously on `/ocsp`.
2. **Database Schema Verification:**
   - `ocsp_signers.signature_algorithm` (`VARCHAR(64)`): fits `"ML-DSA-65"` / `"SLH-DSA-SHA2-128s"`.
   - `ocsp_keys.key_algorithm` (`VARCHAR(32)`): fits `"ML-DSA"` / `"SLH-DSA"`.
   - `ocsp_signers.certificate_pem` & `trusted_cas.certificate_pem` (`TEXT` in both MariaDB and PostgreSQL): easily stores ML-DSA certificates (~4–8 KB PEM) and SLH-DSA certificates (~15–40 KB PEM).
3. **HTTP & Payload Sizing:**
   - Verify Nginx / Ingress / Spring Boot response buffers accommodate 8–16 KB `BasicOCSPResponse` payloads (ML-DSA-65 signature + delegated signer cert).
   - If supporting PQC-signed OCSP requests in the future, raise `ocsp.responder.max-request-bytes` from `10240` (10 KB) to `32768` (32 KB).
4. **CertID Hash Algorithm (RFC 6960):**
   - `CertID` hashes (`issuerNameHash`, `issuerKeyHash`) remain SHA-256 (or SHA-1 for legacy clients); SHA-256 already provides 128-bit post-quantum collision resistance (Grover's algorithm) and requires no RFC 6960 wire-format change.

---

### Phase 4 — Frontend (`ocsp-console`) Updates

1. **Dynamic Capability-Driven UI:**
   - In the **New OCSP Signer / Generate Key** modal, populate **Key Algorithm**, **Key Size / Parameter Set**, and **Signature Algorithm** directly from `GET /api/v1/admin/signing-certificates/providers/{deviceId}/capabilities`.
   - When the user selects a PQC-enabled HSM slot, `ML-DSA` (`44` / `65` / `87`) and `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` appear automatically; on classical-only SoftHSM2 slots, they remain hidden.
2. **Badge & Certificate Display:**
   - Display parameter set labels cleanly (`ML-DSA-65` instead of `65-bit`) in the Signers table, Signing Certificates page, and Cert Checker results.

---

### Phase 5 — Transition Strategy (Classical → PQC)

```mermaid
flowchart LR
    P1["Phase A: Dual-Hierarchy<br/>(Parallel Classical CA + Pure ML-DSA CA)"] --> P2["Phase B: Hybrid / Composite<br/>(IETF LAMPS Composite ML-DSA + ECDSA)"]
    P2 --> P3["Phase C: Pure PQC Default<br/>(Retire Classical Signers)"]
```

| Stage | Description | Pros | Cons |
| :--- | :--- | :--- | :--- |
| **Phase A — Dual-Hierarchy (Recommended First)** | Run Classical CA (RSA/ECDSA) and PQC CA (ML-DSA-65) in parallel on the same OCSP responder. | Zero impact on legacy TLS/PKI clients; standard FIPS 204 / RFC 9881 OIDs; works today with OpenSSL 3.5 & BC 1.80+. | Requires managing two CA hierarchies during migration. |
| **Phase B — Composite Signatures (Future)** | Single signer key/cert combining ML-DSA + ECDSA/RSA (`draft-ietf-lamps-pq-composite-sigs`). | Single trust chain with hybrid security guarantee. | Draft OIDs still evolving; limited HSM native PKCS#11 support today. |

---

## 5. HSM Vendor PQC Readiness

| HSM Vendor | PQC Support | PKCS#11 Interface | Notes |
| :--- | :--- | :--- | :--- |
| **Utimaco CryptoServer** | **Quantum Protect** (ML-DSA, SLH-DSA, LMS/XMSS) | PKCS#11 R3 + Quantum Protect module | Already compatible with your `docker-compose.utimaco.yml` mount pattern once PQC-licensed firmware/simulator is used. |
| **Thales SafeNet Luna** | **Luna 7.8+ / Quantum-Ready FW** (ML-DSA, SLH-DSA, ML-KEM) | `libCryptoki2_64.so` / `cryptoki.dll` | Works via the exact Thales Luna integration steps once PQC firmware is enabled on the partition. |
| **SoftHSM2 / Kryoptic** | SoftHSM2 (no native ML-DSA); **Kryoptic** / **OpenSSL 3.5 PKCS#11** (native ML-DSA) | Standard PKCS#11 v3.2 `.so` | Use **Kryoptic** (Rust PKCS#11 v3.2 software token) in Docker for CI/CD automated PQC integration testing! |

---

## 6. Verification & Testing Plan

1. **Unit Tests (Fake `Pkcs11LibraryPort`):**
   - `MlDsaKeyPairStrategyTest`: verify `CKA_PARAMETER_SET` (`44`/`65`/`87`) template generation.
   - `MlDsaSignatureStrategyTest`: verify raw message bytes (unhashed) are passed to `C_Sign(CKM_ML_DSA)`.
   - `Pkcs11ObjectStorePqcTest`: verify `CKK_ML_DSA` → `SubjectPublicKeyInfo` ASN.1 encoding with absent algorithm parameters.
   - `Pkcs11ContentSignerPqcTest`: verify BC `1.80+` `BasicOCSPRespBuilder` + `PKCS10CertificationRequestBuilder` produce valid ML-DSA signatures and pass `ContentVerifierProvider` verification.
2. **Integration Tests (Docker + Kryoptic PKCS#11 v3.2 or Utimaco Quantum Protect):**
   - Generate ML-DSA-65 key pair on token → export CSR → issue delegated OCSP signer cert from an ML-DSA-65 test CA → upload & activate signer.
   - Issue OCSP query with **OpenSSL 3.5+** (`openssl ocsp -issuer pqc-ca.pem -cert leaf.pem -url http://localhost:8080/ocsp -CAfile pqc-ca.pem`) and assert `Response verify OK`.
3. **Coexistence Regression Test:**
   - Send simultaneous RSA-2048, ECDSA P-256, and ML-DSA-65 OCSP queries to `/ocsp` and verify each routes to its own Issuer CA signer with zero cross-contamination.
4. **Performance Benchmark:**
   - Measure TPS and p99 latency delta (ML-DSA-65 vs RSA-2048 vs ECDSA P-256) and HTTP response payload sizes under JMeter load.

