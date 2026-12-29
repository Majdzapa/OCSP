# Feature Guide: Thales / SafeNet Luna HSM Integration

> **Document Type:** Feature Implementation & Integration Guide  
> **Target Baseline:** `ocsp-responder` v2.0.0-SNAPSHOT (`feature/utimaco-postgres-local`)  
> **Code Changes Required:** **None** (Configuration, Client Trust & DB Registration only)  
> **Supported Coexistence:** Runs simultaneously alongside SoftHSM2, `p11-kit`, and Utimaco CryptoServer R3 in the same JVM.

---

## 1. Executive Summary & Architecture Fit

The Incert OCSP Responder uses a **two-layer Open-Closed HSM architecture** that already supports Thales/SafeNet Luna HSMs without modifying any Java code:

1. **Multi-Library Reference-Counted Registry** (`Pkcs11ModuleRegistry.java:23-56`):
   - Loads each vendor's PKCS#11 Cryptoki shared library (`.so` / `.dll`) independently, keyed by canonical path.
   - Calls `C_Initialize(CKF_OS_LOCKING_OK)` once per vendor library and `C_Finalize` only when the last device using that library is closed.
   - Allows `libsofthsm2.so`, `libcs_pkcs11_R3.so` (Utimaco), and `libCryptoki2_64.so` (Thales Luna) to operate **side by side** inside one responder instance.
2. **Database-Driven Provider & Device Model** (`DatabaseCryptoProviderLoader.java:30-66`, `Pkcs11jDeviceAdapterFactory.java:32-40`):
   - `hsm.mode=DATABASE` (or its alias `PKCS11J`) loads provider drivers from `crypto_providers` and partitions/slots from `crypto_devices`.
   - Every provider defaults to `wrapper_type = 'PKCS11J'`, which instantiates `Pkcs11jCryptoProviderAdapter` backed by `org.xipki:ipkcs11wrapper`.
   - Devices boot in **`LOCKED`** state (Pattern 2: zero persisted PINs) and are unlocked at runtime via the Admin Console or REST API.
3. **Allowlist Security Guard** (`LibraryPathAllowlist.java:18-107`):
   - Prevents arbitrary `dlopen()` RCE by permitting only native libraries inside `hsm.allowed-library-dirs`.
   - `/usr/safenet` is **already included** by default in `HsmProperties.java:40`, `application.yml:175`, `application-dev.yml:171`, and `docker-compose.yml:205`.

```mermaid
flowchart LR
    Admin[PKI Admin / Console] -->|1. Register Provider & Device| DB[(PostgreSQL / MariaDB)]
    Admin -->|2. Activate with transient PIN| App[ocsp-responder JVM]
    App --> Reg[Pkcs11ModuleRegistry]
    Reg -->|libsofthsm2.so| Soft[SoftHSM2]
    Reg -->|libcs_pkcs11_R3.so| Uti[Utimaco R3]
    Reg -->|libCryptoki2_64.so / cryptoki.dll| LunaLib[Luna Client Cryptoki]
    LunaLib -->|NTLS / STC TLS Tunnel| LunaHSM[(Thales Luna HSM Partition)]
```

---

## 2. Prerequisites

Before configuring the OCSP Responder, obtain and verify the following from your HSM administrator:

| Item | Linux / Docker | Windows (Local Dev) |
| :--- | :--- | :--- |
| **Luna Client Package** | Luna HSM Client 10.x+ (Linux `x86_64`) | Luna HSM Client 10.x+ (Windows `x64`) |
| **PKCS#11 Library** | `/usr/safenet/lunaclient/lib/libCryptoki2_64.so` | `C:\Program Files\SafeNet\LunaClient\cryptoki.dll` |
| **Client Config File** | `/usr/safenet/lunaclient/etc/Chrystoki.conf` (or `/etc/Chrystoki.conf`) | `C:\Program Files\SafeNet\LunaClient\crystoki.ini` |
| **Config Env Var** | `ChrystokiConfigurationPath=/usr/safenet/lunaclient/etc` *(directory, NOT file path)* | Auto-discovered via install dir (or set `ChrystokiConfigurationPath`) |
| **Network Link** | NTLS (TCP `1792`) or STC tunnel established with Luna appliance / Luna Cloud HSM (DPoD) | Same |
| **Partition Role & PIN** | **Crypto Officer (CO)** PIN (required for key generation `C_GenerateKeyPair`) or **Crypto User (CU)** PIN (signing only with pre-existing keys) | Same |

---

## 3. Step-by-Step Integration Plan

### Step 1 — Establish NTLS / STC Trust Between Client and Luna HSM

On the host (or build machine preparing client certs for Docker/Kubernetes):

```bash
# 1. Generate client NTLS certificate & private key
/usr/safenet/lunaclient/bin/vtl createCert -n <ocsp-client-hostname>

# 2. Fetch Luna HSM server certificate
scp admin@<luna-hsm-ip>:server.pem /usr/safenet/lunaclient/cert/server/

# 3. Register Luna server on the client
/usr/safenet/lunaclient/bin/vtl addServer -n <luna-hsm-ip> -c /usr/safenet/lunaclient/cert/server/server.pem

# 4. Copy client cert to Luna appliance and assign partition (on LunaSH)
scp /usr/safenet/lunaclient/cert/client/<ocsp-client-hostname>.pem admin@<luna-hsm-ip>:
# On LunaSH:
#   lunash:> client register -client ocsp-responder -hostname <ocsp-client-hostname>
#   lunash:> client assignPartition -client ocsp-responder -partition <partition-name>

# 5. Verify slot visibility
/usr/safenet/lunaclient/bin/vtl verify
/usr/safenet/lunaclient/bin/lunacm -c "slot list"
```

Confirm that `lunacm` lists your partition with a valid **Slot ID** and **Token Label**.

---

### Step 2 — Configure Allowlist & Runtime Environment

#### Scenario A: Local Host (Windows or Linux)

1. Update `ocsp-responder/src/main/resources/application-local.yml` (`hsm.allowed-library-dirs`) to include the SafeNet directory:
   - **Linux:** add `/usr/safenet`
   - **Windows:** add `C:/Program Files/SafeNet` (normalizes cleanly for `C:\Program Files\SafeNet\LunaClient\cryptoki.dll` via `LibraryPathAllowlist.normalizeWindows()`).
2. Keep `hsm.mode: DATABASE` and `hsm.enabled: true`.
3. For `hsm.default-wrapper-path`:
   - Leave blank (recommended) to use `org.xipki:ipkcs11wrapper`'s built-in OS/arch JNI bridge, **or** keep your existing `pkcs11wrapper.dll` / `libpkcs11wrapper.so` — the same JNI wrapper works for SoftHSM, Utimaco, and Luna simultaneously.
   - **Important:** `XiPkiPkcs11Library.java:63-66` enforces one JNI wrapper binary per JVM. Therefore, leave `libraryWrapperPath` **blank** on all providers so they share `hsm.default-wrapper-path` (or the built-in loader).
4. Set `ChrystokiConfigurationPath` if your `Chrystoki.conf` is in a non-default directory:
   ```bash
   export ChrystokiConfigurationPath=/usr/safenet/lunaclient/etc
   ```

#### Scenario B: Docker Compose Overlay (`docker-compose.luna.yml`)

Create a dedicated overlay file (following the exact pattern of `docker-compose.utimaco.yml`):

```yaml
# docker-compose.luna.yml
services:
  ocsp-responder:
    # Uncomment on Apple Silicon / ARM64 Macs (libCryptoki2_64.so is linux/amd64)
    # platform: linux/amd64
    hostname: ocsp-responder # Must match NTLS client CN / registered Luna client
    environment:
      ChrystokiConfigurationPath: /usr/safenet/lunaclient/etc
    volumes:
      - ./ocsp-responder/src/main/resources/luna/lib:/usr/safenet/lunaclient/lib:ro
      - ./ocsp-responder/src/main/resources/luna/etc:/usr/safenet/lunaclient/etc:ro
      - ./ocsp-responder/src/main/resources/luna/cert:/usr/safenet/lunaclient/cert:ro
```

> **Path consistency inside `Chrystoki.conf`:** Every path inside `Chrystoki.conf` (`LibUNIX64`, `ClientPrivKeyFile`, `ClientCertFile`, `ServerCAFile`, `CertsPath`, `ServerName00`) must reference the **container paths** (`/usr/safenet/lunaclient/...`), not the host paths.

Start with Luna alone or stacked with Utimaco:

```bash
# Base stack + Luna
docker compose -f docker-compose.yml -f docker-compose.luna.yml up -d

# Base stack + Utimaco + Luna simultaneously
docker compose -f docker-compose.yml -f docker-compose.utimaco.yml -f docker-compose.luna.yml up -d
```

#### Scenario C: Kubernetes Deployment

1. Store `Chrystoki.conf` in a `ConfigMap` (`luna-chrystoki-conf`).
2. Store NTLS client private key, client certificate, and Luna server certificate in a Kubernetes `Secret` (`luna-ntls-certs`).
3. Bake or mount `libCryptoki2_64.so` (via initContainer or custom base image) into `/usr/safenet/lunaclient/lib`.
4. Set `ChrystokiConfigurationPath=/usr/safenet/lunaclient/etc` in the `ocsp-responder` Deployment `env`.
5. Keep `HSM_ALLOWED_LIBRARY_DIRS` containing `/usr/safenet` (already present by default).

---

### Step 3 — Register the Luna Crypto Provider

Using **Admin Console → HSM Devices & Slots → PKCS#11 Providers → New Provider**, or via REST API (`POST /api/v1/admin/crypto-providers` with `ADMIN` role):

```json
{
  "code": "luna",
  "name": "Thales SafeNet Luna HSM",
  "wrapperType": "PKCS11J",
  "libraryPath": "/usr/safenet/lunaclient/lib/libCryptoki2_64.so",
  "libraryWrapperPath": "",
  "enabled": true
}
```

*(On Windows local host, set `"libraryPath": "C:\\Program Files\\SafeNet\\LunaClient\\cryptoki.dll"`.)*

---

### Step 4 — Discover Slots & Register the Luna Partition

1. Trigger live PKCS#11 slot discovery:
   - UI: Click **Discover Slots** on the `luna` provider row.
   - API: `GET /api/v1/admin/crypto-providers/{providerId}/slots`
2. Verify the response lists your assigned Luna partition (`slotId`, `tokenLabel`, `manufacturerId`, `model`).
3. Register the partition as a `CryptoDevice` (`POST /api/v1/admin/crypto-devices`):

```json
{
  "deviceId": "luna-ocsp-primary",
  "providerId": 3,
  "tokenLabel": "<discovered-partition-label>",
  "slotId": 0,
  "slotListIndex": 0,
  "poolSize": 4,
  "prehashInJvm": false,
  "defaultDevice": false,
  "enabled": true
}
```

- The device is created in **`LOCKED`** state (no PIN is ever stored in the database).
- Choose `poolSize` carefully (typically `4`–`8`) according to the Luna partition's concurrent session limit (`partition showInfo`).

---

### Step 5 — Unlock (Activate) the Luna Device at Runtime

1. UI: Click **Activate** on `luna-ocsp-primary` and enter the Partition PIN.
2. API:
   ```bash
   POST /api/v1/admin/crypto-devices/luna-ocsp-primary/activate
   Content-Type: application/json
   Authorization: Bearer <admin-jwt>

   { "pin": "<partition-co-or-cu-pin>" }
   ```
3. `Pkcs11SessionPool` opens the configured pool of R/W sessions, calls `C_Login(CKU_USER, pin)`, immediately zeroes the `char[]` buffer in memory, and transitions the device to **`ACTIVE`**.

---

### Step 6 — Create / Bind an OCSP Signer & Validate

1. Query live slot capabilities (`GET /api/v1/admin/signing-certificates/providers/luna-ocsp-primary/capabilities`) to verify supported key types and signing mechanisms (`RSA`, `EC`, `SHA256withRSA`, `SHA256withECDSA`, `SHA256withRSAandMGF1`, etc.).
2. In **OCSP Signers → New OCSP Signer**:
   - Select Crypto Token `luna-ocsp-primary`.
   - Generate a new HSM key pair (requires CO PIN) or bind an existing key label.
   - Export the PKCS#10 CSR, have the Issuing CA sign it with `id-kp-OCSPSigning` (`1.3.6.1.5.5.7.3.9`) and `id-pkix-ocsp-nocheck` (`1.3.6.1.5.5.7.48.1.5`), and upload the certificate.
3. Activate the signer and validate end-to-end with `openssl ocsp` or the **Cert Checker** page.

---

## 4. Luna-Specific Gotchas & Troubleshooting

| Symptom / Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| `Discover Slots` returns empty `[]` or `CKR_GENERAL_ERROR` | `ChrystokiConfigurationPath` unset/wrong, NTLS port `1792` blocked, or cert paths inside `Chrystoki.conf` don't match container mounts | Check `vtl verify` / `lunacm` inside container; verify `ChrystokiConfigurationPath` points to the **directory**, not the file. |
| `UnsatisfiedLinkError` loading `libCryptoki2_64.so` | Missing OS runtime libs (`libstdc++6`, `libssl`) or `arm64`/`amd64` mismatch | Run `ldd /usr/safenet/lunaclient/lib/libCryptoki2_64.so`; set `platform: linux/amd64` on Apple Silicon. |
| `CKR_USER_TYPE_INVALID` or `C_GenerateKeyPair` fails with `CKR_USER_NOT_LOGGED_IN` | Logged in with Crypto User (CU) PIN instead of Crypto Officer (CO) PIN, or partition is in PED/read-only mode | Use CO PIN when generating keys on Luna; CU PIN is sufficient if keys are pre-provisioned externally. |
| `CKR_MECHANISM_INVALID` | Partition is in **FIPS 140-2/3 mode** (`AllowNonFIPSAlgorithms=0`) and a non-FIPS mechanism (e.g. SHA-1 or RSA-1024) was requested | Use RSA ≥ 2048-bit or ECDSA P-256/P-384 with SHA-256/SHA-384. |
| `PKCS#11 JNI wrapper already loaded from ...` | Provider specified a different `libraryWrapperPath` than another already-loaded provider | Leave `libraryWrapperPath` blank on all providers so they share the single JVM JNI wrapper. |
| `libraryPath ... is outside hsm.allowed-library-dirs` | Running `local` profile without `/usr/safenet` or `C:/Program Files/SafeNet` in `hsm.allowed-library-dirs` | Add the directory to `HSM_ALLOWED_LIBRARY_DIRS` or `application-local.yml`. |

---

## 5. Validation Checklist

- [ ] `vtl verify` / `lunacm` succeeds from the target host or container.
- [ ] `GET /api/v1/admin/crypto-providers/{id}/slots` returns the Luna partition.
- [ ] `POST /api/v1/admin/crypto-devices/luna-ocsp-primary/activate` transitions device to `ACTIVE`.
- [ ] `GET /api/v1/admin/signing-certificates/providers/luna-ocsp-primary/capabilities` lists Luna hardware mechanisms.
- [ ] Key pair generated (or existing key bound), CSR exported, CA-signed cert imported, signer activated.
- [ ] `openssl ocsp` returns `Response verify OK` signed by the Luna key.
- [ ] Existing SoftHSM2 / Utimaco signers continue signing concurrently without interference.

