# Incert OCSP Responder: Functional Documentation

| | |
| :--- | :--- |
| **Audience** | Business owners, PKI officers, operators, auditors, integrators |
| **Scope** | What the application does, how it implements **RFC 6960**, how the **Signer** works, and why it was designed this way |
| **Version** | 1.0, verified against branch `refactor/monolith-rabbitmq` |
| **Companion document** | *Commercial & Technical Architecture* (`docs/solution-architecture/`) |

---

## 1. Purpose of the Application

When a browser, a VPN gateway, or a signing application receives an X.509 certificate, it needs to know one thing before trusting it: **has this certificate been revoked?**

The **Online Certificate Status Protocol (OCSP)**, defined in **RFC 6960**, answers that question in real time. The client sends a small request that identifies a certificate. A trusted server (the **OCSP Responder**) returns a **digitally signed** answer: `good`, `revoked`, or `unknown`.

**Incert OCSP Responder** is that trusted server. It provides:

1. **A public RFC 6960 endpoint** that answers certificate-status questions, signed by a key that never leaves a **Hardware Security Module (HSM)**.
2. **A Signer management module** (similar to EJBCA "OCSP Key Bindings") to create, certify, activate, roll over and deactivate the signing keys.
3. **Real-time revocation synchronisation** with the organisation's **KMS / Certificate Authority**, delivered over **RabbitMQ**.
4. **An Administration Console** (web UI) secured by **Keycloak** or by built-in accounts, with role-based access.

> **In one sentence:** the KMS decides *who is revoked*; the OCSP Responder publishes that decision to the world, signed by an HSM, in the exact format required by RFC 6960.

---

## 2. The Big Picture

<!-- fig:context -->
```mermaid
flowchart LR
    RP["Relying Party<br/>(browser, gateway, app)"] -- "OCSP request<br/>RFC 6960" --> R["OCSP Responder"]
    R -- "signed OCSP response" --> RP
    KMS["KMS / CA<br/>(single source of truth)"] -- "revocation events" --> MQ["RabbitMQ"]
    MQ --> R
    R <--> DB[("MariaDB<br/>status store")]
    R -- "sign (PKCS#11)" --> HSM["HSM<br/>private keys"]
    ADM["Administrator"] --> UI["Admin Console"] --> R
    UI -. "login (OIDC)" .-> KC["Keycloak"]
```

### 2.1 Actors and Components

| Symbol | Component | Role in the solution | Why it is needed |
| :--- | :--- | :--- | :--- |
| Laptop | **Relying Party** | Asks "is certificate X still valid?" | It is the consumer of the service |
| Red shield | **KMS / CA** | Issues and revokes certificates; publishes every status change | It is the **only** source of truth for revocation |
| Orange rabbit | **RabbitMQ** | Carries status events from the KMS to the responder (mTLS, port 5671) | Decouples the KMS from internet traffic; nothing is lost if one side restarts |
| Blue server | **OCSP Responder** | Parses requests, reads the status, builds and signs RFC 6960 responses | The core of the solution |
| Teal cylinder | **MariaDB** | Stores the replicated revocation status, signers, keys, tokens, users | Every answer is read from here (no cache) |
| Amber chip | **HSM (PKCS#11)** | Holds the private signing keys and performs the signatures | Keys can never be copied or stolen from disk |
| Grey key | **Keycloak** | Authenticates administrators (OIDC) and provides their roles | Centralised corporate identity (optional) |
| Person | **Administrator / Operator / Auditor** | Manages signers, tokens, trusted CAs, users | Human governance of the service |

---

## 3. Key Concepts (Glossary for Non-Specialists)

| Term | Plain-language meaning |
| :--- | :--- |
| **Certificate** | A digital ID card binding a public key to an identity, signed by a CA. |
| **Certificate Authority (CA) / KMS** | The organisation/system that issues certificates and can revoke them. |
| **Revocation** | Cancelling a certificate before its expiry date (e.g. stolen key). |
| **OCSP** | Online protocol to ask "is this certificate revoked?" (RFC 6960). |
| **CertID** | How a request identifies a certificate: hash algorithm, issuer name hash, issuer key hash, serial number. |
| **OCSP Signer** | The identity that signs the answers: one or more keys, their certificates, and the HSM tokens that hold them. |
| **Crypto Token** | A slot/partition inside an HSM, protected by a PIN, that contains keys. |
| **Delegated Responder Certificate** | A certificate issued by the CA to the responder, carrying the `id-kp-OCSPSigning` purpose. It authorises the responder to speak for that CA. |
| **Nonce** | A random value sent by the client and echoed in the response, to prevent replay. |

---

## 4. RFC 6960: How the Application Implements the Standard

### 4.1 What the Client Sends (OCSP Request)

| RFC 6960 element | Meaning | How the application handles it |
| :--- | :--- | :--- |
| **Transport** (Appendix A) | HTTP `POST` with `application/ocsp-request`, or `GET /{base64}` | Both supported: `POST /ocsp` and `GET /ocsp/{base64Request}` |
| **requestList** (§4.1.1) | One or more `CertID`s | 1 to 10 CertIDs accepted (`OCSP_MAX_CERT_IDS`). More, or zero, gives `malformedRequest` |
| **CertID** (§4.1.1) | `hashAlgorithm`, `issuerNameHash`, `issuerKeyHash`, `serialNumber` | Used as the exact lookup key in the status store |
| **Nonce extension** (§4.4.1, RFC 8954) | Anti-replay random value | Validated (1 to 32 octets) and echoed in the response |
| **Request size** | Not limited by RFC | Limited to 10 KB to protect the service (`OCSP_MAX_REQUEST_BYTES`) |
| **Signed request** (§4.1.2, optional) | Client may sign its request | Not required. Requests are processed anonymously, which is the standard public-OCSP practice |

### 4.2 Processing Rules (Decision Flow)

<!-- fig:decision -->
```mermaid
flowchart TD
    A["Request received"] --> B{"Valid ASN.1?<br/>1-10 CertIDs?<br/>Nonce 1-32 bytes?"}
    B -- No --> M["malformedRequest (1)<br/>unsigned"]
    B -- Yes --> C{"All CertIDs from the<br/>same Issuing CA?"}
    C -- No --> U["unauthorized (6)<br/>unsigned"]
    C -- Yes --> D{"Active signer authorised<br/>for this CA? (key + EKU)"}
    D -- No --> U
    D -- Yes --> E{"Signer key usable?<br/>(token unlocked)"}
    E -- No --> T["tryLater (3)<br/>unsigned"]
    E -- Yes --> F["Read status of each CertID<br/>in MariaDB (no cache)"]
    F --> G["good / revoked / unknown"]
    G --> H["Build BasicOCSPResponse<br/>sign in HSM"]
    H --> S["successful (0)<br/>signed"]
```

### 4.3 What the Responder Returns (OCSP Response Content)

| RFC 6960 field | Value produced by the application | Why |
| :--- | :--- | :--- |
| **responseStatus** (§4.2.1) | `successful (0)` or an error code (see 4.4) | Tells the client whether a signed answer follows |
| **responderID** (§4.2.2.3) | `byName`: Subject DN of the signer certificate | Lets the client identify which certificate signed the response |
| **producedAt** | Current time | Signing time of the response |
| **certID** (per answer) | Echo of the requested CertID | Binds each answer to its question |
| **certStatus** (§4.2.1) | `good`, `revoked` (+ time + reason) or `unknown` | The actual answer |
| **thisUpdate** | Current time | "This status is correct as of now". Always fresh because there is no cache |
| **nextUpdate** | `thisUpdate + 24 h` (`OCSP_NEXT_UPDATE_WINDOW`) | Tells clients how long they may reuse the response |
| **responseExtensions → nonce** | Echo of the client nonce | Anti-replay (§4.4.1) |
| **signatureAlgorithm** | Configured per signer: RSA, RSA-PSS or ECDSA with SHA-256/384/512 | Matches the key type and the organisation's crypto policy |
| **signature** | Computed **inside the HSM** | The private key never leaves the hardware |
| **certs** | Signer certificate (and chain) | Lets the client verify the delegated responder (§4.2.2.2) |

### 4.4 Response Status Codes

| Code | Name | When the application returns it | Signed? |
| :--- | :--- | :--- | :--- |
| 0 | **successful** | A valid request with an authorised and available signer | Yes |
| 1 | **malformedRequest** | Invalid DER, no CertID, more than 10 CertIDs, invalid nonce length, oversized request | No |
| 2 | **internalError** | Unexpected failure (for example an HSM error during signing) | No |
| 3 | **tryLater** | The service is up but cannot sign: no signer configured, or the HSM token is deactivated (locked) | No |
| 5 | **sigRequired** | Not used: signed requests are not mandated | n/a |
| 6 | **unauthorized** | No active signer is authorised for the requested CA, or the request mixes several CAs | No |

> RFC 6960 §2.3 requires error responses to be **unsigned**. The application follows this, so error paths never touch the HSM. This also protects the HSM from abusive traffic.

### 4.5 Certificate Status Values

| Status | Meaning | Source in the application |
| :--- | :--- | :--- |
| **good** | The certificate is known and not revoked | Status row present in MariaDB with `GOOD` |
| **revoked** | The certificate was revoked | Status row with `REVOKED`, plus `revocationTime` and RFC 5280 `CRLReason` (keyCompromise, cACompromise, superseded, cessationOfOperation, certificateHold, ...) |
| **unknown** | The responder has no record of this certificate | No row found, or row marked `UNKNOWN` |

> **Why `unknown` and not `good` for unrecorded serials?** Answering `good` for a certificate the responder has never heard of would be a security hole (a forged certificate would look valid). The application only says `good` when the KMS has explicitly published the certificate.

### 4.6 Authorised Responder: the Heart of RFC 6960 Compliance

RFC 6960 §2.6 and §4.2.2.2 say a response is only trustworthy if it is signed by:
- the CA itself, **or**
- a **delegated responder** whose certificate is **issued by that CA** and contains the Extended Key Usage **`id-kp-OCSPSigning`** (OID 1.3.6.1.5.5.7.3.9).

The application enforces this in three places:

1. **At certificate import:** a signer certificate without `id-kp-OCSPSigning` is rejected, and its public key must match the key generated in the HSM.
2. **At request time (key-first matching):** the responder compares the request's `issuerKeyHash` (then `issuerNameHash`) with the issuer of each active signer certificate. Only a signer issued by the same CA is selected.
3. **When nothing matches:** the response is `unauthorized (6)`. The application never signs with a "default" key for a CA it does not represent.

<!-- fig:authorized -->
```mermaid
flowchart LR
    CA["Issuing CA X"] -- "issues (EKU id-kp-OCSPSigning)" --> SC["Signer certificate"]
    CA -- issues --> EE["End-entity certificate"]
    RP["Relying Party"] -- "CertID(issuer = CA X)" --> R["Responder"]
    R -- "match issuerKeyHash" --> SC
    SC -- "key in HSM" --> HSM["HSM"]
    R -- "response signed by delegated signer" --> RP
```

### 4.7 RFC 6960 Compliance Summary

| RFC section | Requirement | Status |
| :--- | :--- | :--- |
| §2.1 / §4.1 | Request syntax (OCSPRequest, CertID) | Implemented |
| §2.2 / §4.2 | Response syntax, good / revoked / unknown | Implemented |
| §2.3 | Unsigned error responses | Implemented |
| §2.4 | thisUpdate, nextUpdate, producedAt semantics | Implemented |
| §2.6 / §4.2.2.2 | Delegated responder with `id-kp-OCSPSigning`, issued by the CA | Implemented (import and runtime) |
| §4.2.2.3 | ResponderID | Implemented (`byName`) |
| §4.4.1 + RFC 8954 | Nonce extension | Implemented (1 to 32 octets, echoed) |
| Appendix A | HTTP POST and GET | Implemented |
| §4.1.2 | Signed requests (`sigRequired`) | Not enforced (optional in the RFC) |
| §4.4.2 to §4.4.7 | CRL references, archive cutoff, service locator, preferred algorithms, extended revoke | Not implemented (optional extensions) |

---

## 5. Why the Solution Was Designed This Way

| Design decision | Why | Trade-off accepted |
| :--- | :--- | :--- |
| **No cache, ever.** Every status is read from MariaDB on every request | A revocation becomes visible **immediately**. There is no "stale good" window, and nothing to invalidate across several nodes. Audits are simpler | Higher database load. It is handled with indexes, connection pooling and, in future, read replicas, never with a cache |
| **One single KMS** as the only source of truth | One authority, no conflicting statuses, a simple trust model | The KMS is a single point of failure for *new* revocations. Existing answers keep working from MariaDB |
| **RabbitMQ between KMS and responder** (no direct HTTP call) | The KMS stays in its protected zone and never receives internet-driven traffic. Messages are durable, retried, and dead-lettered | Asynchronous: there is a delay of milliseconds before a revocation is visible |
| **Idempotent inbox + reconciliation** | A message delivered twice, or out of order, never corrupts the status. Missing messages can be detected and replayed | An extra table (`inbox_event`) to maintain |
| **Private keys only in an HSM (PKCS#11)** | Keys cannot be extracted or copied. This is required by eIDAS / ETSI / WebTrust-style policies | HSM throughput limits signing speed. Mitigated with ECDSA keys and the `prehashInJvm` option |
| **Strict `unauthorized` instead of a fallback key** | RFC 6960 §4.2.2.2 compliance. Clients would reject a wrongly signed answer anyway | A misconfigured CA gets `unauthorized` until a matching signer is activated |
| **Unsigned error responses** | RFC 6960 §2.3. Also protects the HSM from abusive traffic | None |
| **Multi-key signers** | Key rollover with **zero downtime**: the new key is staged while the old one keeps signing | More objects to manage. The topology view makes this visible |
| **Keycloak or built-in accounts** | Fits both corporate SSO environments and isolated deployments | Two modes to document and test |

---

## 6. The Signer: Functional Description

### 6.1 The Signer Model

A **Signer** is the identity that signs OCSP answers for one Issuing CA. It brings together four objects:

<!-- fig:signer-model -->
```mermaid
flowchart LR
    S["OCSP Signer<br/>name, algorithm, prehashInJvm"] --> T1["Crypto Token A<br/>PRIMARY"]
    S --> T2["Crypto Token B<br/>FAILOVER"]
    T1 --> K1["Key #1 (ACTIVE)"]
    T1 --> K2["Key #2 (READY, next)"]
    T2 --> K3["Key #3 (standby)"]
    K1 --> C1["Certificate (valid)"]
    K2 --> C2["Certificate (valid)"]
    K3 --> C3["Awaiting certificate"]
```

| Object | Description | Where it lives |
| :--- | :--- | :--- |
| **Signer** | Name, signature algorithm, key type/size, `prehashInJvm` option, status | MariaDB (`ocsp_signers`) |
| **Crypto Token** | An HSM slot linked to the signer, with a role (`PRIMARY` or `FAILOVER`) | HSM + MariaDB (`crypto_devices`, `ocsp_signer_tokens`) |
| **Key** | A key pair generated in a token. Only **one key is active** per signer at a time | Private part in the HSM; metadata in MariaDB (`ocsp_keys`) |
| **Certificate** | The delegated responder certificate issued by the KMS/CA for a key | MariaDB (`ocsp_keys`) |

### 6.2 Signer Lifecycle

<!-- fig:lifecycle -->
```mermaid
stateDiagram-v2
    [*] --> DRAFT: Create signer
    DRAFT --> CSR_GENERATED: Generate key + CSR in HSM
    CSR_GENERATED --> CERT_IMPORTED: Import certificate from CA
    CERT_IMPORTED --> ACTIVE: Activate
    ACTIVE --> TOKEN_LOCKED: Token deactivated
    TOKEN_LOCKED --> ACTIVE: Token re-activated (PIN)
    ACTIVE --> INACTIVE: Deactivate signer
    INACTIVE --> ACTIVE: Re-activate
    ACTIVE --> EXPIRED: Certificate notAfter reached
```

| Status | Meaning for the business | Does it sign? |
| :--- | :--- | :--- |
| **DRAFT** | Created, no key yet | No |
| **CSR READY** (`CSR_GENERATED`) | Key generated in the HSM. The CSR is waiting to be sent to the CA | No |
| **CERT IMPORTED** | Certificate received and verified; ready to go live | No |
| **ACTIVE** | Live: answers OCSP requests for its CA | **Yes** |
| **TOKEN DEACTIVATED** (`TOKEN_LOCKED`) | The HSM token was locked by an operator | No (`tryLater`) |
| **INACTIVE** | Switched off by an operator | No |
| **EXPIRED** | The signer certificate expired | No |

### 6.3 Key Statuses (inside a Signer)

| Key status | Meaning |
| :--- | :--- |
| **ACTIVE** | The key currently used to sign. Exactly one per signer |
| **READY** | Certificate imported; can be promoted instantly (the next key in a rollover) |
| **CSR PENDING** | Key generated; waiting for its certificate |
| **STANDBY** (`INACTIVE`) | Previous or spare key, not used |
| **EXPIRED** | Its certificate is past `notAfter` |
| **UNAVAILABLE** | Its token is locked or the key cannot be found in the HSM |

### 6.4 Main Use Cases

**UC-1: Put a new Signer into service**
1. *Signers → New Signer*: give a name and choose the **algorithm** (RSA 2048/3072/4096, EC P-256/P-384/P-521, with SHA-256/384/512, PKCS#1 v1.5 or PSS) and the **prehashInJvm** option.
2. **Link one or more HSM tokens** (first is PRIMARY, others FAILOVER).
3. **Generate Key & CSR**. If the signer has several tokens, **choose the target token** first. The key pair is created *inside* the HSM (non-extractable).
4. Download the CSR and submit it to the **KMS/CA**, which issues a certificate with `id-kp-OCSPSigning`.
5. **Import the certificate**. The application checks that the public key matches and that the EKU is present. No HSM call is needed for this step.
6. **Activate**. The signer starts answering immediately, on all nodes.

**UC-2: Zero-downtime key rollover**

<!-- fig:rollover -->
```mermaid
sequenceDiagram
    participant Op as Operator
    participant S as Signer
    participant HSM
    participant CA as KMS / CA
    Note over S: Key #1 ACTIVE (signing)
    Op->>S: Generate next key + CSR
    S->>HSM: Create key #2
    Op->>CA: Submit CSR #2
    CA-->>Op: Certificate #2
    Op->>S: Import certificate #2 (key #2 = READY)
    Note over S: Key #1 still signing, no interruption
    Op->>S: Activate key #2
    Note over S: Key #2 ACTIVE, key #1 STANDBY
```

**UC-3: Re-use an existing key.** Keys already present in an HSM token (discovered via *Sync keys*) can be **attached** to a signer without generating new key material.

**UC-4: Link or unlink a token.** A token can be added to a signer (for example a failover partition) or removed, from the *View Signer* page.

**UC-5: Deactivate a token or a signer, choosing the scope.**

| Scope | Effect | Typical use |
| :--- | :--- | :--- |
| **This node only** (`THIS_NODE`) | Only the node you are connected to stops signing. Its health check returns 503, so the load balancer drains it | Maintenance of one server, HSM client upgrade |
| **All nodes** (`ALL_NODES`) | A RabbitMQ broadcast tells every node to stop or start using the token/signer | Security incident, planned decommissioning |

<!-- fig:scope -->
```mermaid
flowchart LR
    OP["Operator: deactivate token<br/>scope = ALL_NODES"] --> N1["Node 1"]
    N1 -- "broadcast" --> F["RabbitMQ<br/>ocsp.cluster.control (fanout)"]
    F --> N2["Node 2"]
    F --> N3["Node 3"]
    N1 & N2 & N3 --> H["/ocsp/health = 503<br/>LB drains traffic"]
```

**UC-6: Choose where hashing happens (`prehashInJvm`).**
- **Off (default):** the HSM hashes and signs (`CKM_SHA256_RSA_PKCS`, `CKM_ECDSA_SHA256`, ...).
- **On:** the application computes the SHA-2 digest and sends only the digest (32 to 64 bytes) to the HSM. This means less data on the HSM link and higher throughput, useful with network HSMs.

**UC-7: Monitor certificate expiry.** A daily job (midnight) checks all active signer certificates and raises an alert **3 days** before expiry. It can also be run on demand from the *Signing Validity* page.

### 6.5 Token Failover

If the PRIMARY token of a signer is unavailable, the application can use the FAILOVER token of the **same** signer, provided that a valid key and certificate exist there. Both tokens belong to the **same HSM infrastructure**. There is no second KMS.

### 6.6 The Signer Topology View

The *View Signer* page draws the signer as a 4-column graph: **Signer → Tokens → Keys → Certificates**.
- **Solid green arrow:** active and healthy path.
- **Orange dashed arrow:** token deactivated (locked).
- Cyan / teal: CSR pending / certificate ready.
- Clicking a token or key opens its actions (activate, import certificate, delete...).

---

## 7. Revocation Propagation: From the KMS to the Relying Party

<!-- fig:propagation -->
```mermaid
sequenceDiagram
    participant KMS as KMS / CA
    participant MQ as RabbitMQ
    participant R as OCSP Responder
    participant DB as MariaDB
    participant RP as Relying Party
    KMS->>MQ: CertificateStatusChanged (REVOKED, reason, time)
    MQ->>R: deliver (mTLS)
    R->>DB: already processed? (inbox_event)
    R->>DB: update revocation_status (atomic)
    Note over R,DB: 3 retries, then dead-letter queue
    RP->>R: OCSP request for this certificate
    R->>DB: read status (no cache)
    R-->>RP: revoked (signed)
```

| Guarantee | How |
| :--- | :--- |
| **No duplicate effect** | Every event has a unique ID stored in `inbox_event` |
| **No out-of-order overwrite** | An older event never overwrites a newer status (timestamp guard) |
| **No silent loss** | 3 retries with backoff, then a dead-letter queue (`ocsp.certificate.status.dlq`) |
| **Detect and repair gaps** | The KMS publishes a manifest; *Inbox Audit → Verify* compares it with the inbox and *Replay* asks the KMS to resend missing events |
| **Immediate visibility** | The next OCSP request reads the new status directly (no cache) |

---

## 8. Security and Access

<!-- fig:auth -->
```mermaid
flowchart LR
    U["Administrator"] --> C["Admin Console"]
    C -- "Mode KEYCLOAK" --> KC["Keycloak (OIDC/JWT)"]
    C -- "Mode SELF_MANAGEMENT" --> L["Built-in users<br/>+ optional client certificate (mTLS)"]
    KC --> API["Admin API<br/>role checks"]
    L --> API
    P["Public OCSP clients"] --> O["/ocsp (no login, per RFC 6960)"]
```

| Role | What the user can do |
| :--- | :--- |
| **ADMIN** | Everything, including users, HSM providers/tokens, activation and deactivation, trusted CAs |
| **AGENT / OPERATOR** | Day-to-day operations: dashboard, revocations, inbox replay, cert check, CSR generation, certificate import, validity checks, renewals |
| **AUDITOR** | Read-only: dashboard, revocations, inbox, cert check, signers, tokens, trusted CAs |

Other protections:
- **Port isolation:** public OCSP on port 8080; console and APIs on a separate admin port.
- **HSM PINs** are never stored. A token stays locked after restart until an operator activates it.
- **Protocol limits** (size, number of CertIDs, nonce length) protect against abusive requests.

---

## 9. Administration Console: Page Guide

| Page | Purpose |
| :--- | :--- |
| **Dashboard** | Live KPIs: requests, statuses, signer and HSM health |
| **Signers** | List, create, activate and deactivate signers; generate CSRs |
| **View Signer** | Topology graph, keys, tokens, certificate import, rollover |
| **HSM Devices** | PKCS#11 providers, slots, token initialisation, activate/deactivate (scope), sync keys |
| **Signing Certificates / Validity** | Certificate inventory and expiry monitoring |
| **Revocation Feed** | Latest status changes received from the KMS |
| **Inbox Audit** | Received events, statistics, reconciliation verify and replay |
| **Cert Checker / OCSP Client** | Built-in RFC 6960 test client, with an explanation when the answer is `unknown` |
| **Trusted CAs** | CAs accepted for administrator client-certificate login |
| **Users** | Accounts, roles, client certificates (admin only) |

---

## 10. Recommendations

| # | Suggestion | Benefit |
| :--- | :--- | :--- |
| 1 | Publish this document in the Antora site (`/docs`) next to the operator guide | One place for business and operators |
| 2 | Add a one-page **Operator Runbook**: "rollover a key", "lock a token on one node", "replay missing events" | Faster, safer operations |
| 3 | Add an **audit log table** for admin actions (who activated or deactivated what, and when) | Compliance evidence for eIDAS / ETSI audits |
| 4 | Add a **four-eyes approval** for sensitive actions (token activation, key generation) | Dual control, as expected in key ceremonies |
| 5 | Show the RFC 6960 **response details** (responderID, thisUpdate/nextUpdate, nonce) in the Cert Checker page | Easier troubleshooting for integrators |

