# Incert OCSP Responder — Apache JMeter Stress Test Suite

Dockerized **Apache JMeter 5.6.3 + BouncyCastle 1.78.1** stress-testing suite for the RFC 6960 OCSP Responder. Runs directly on the `ocsp-net` Docker network with zero local JMeter installation required.

---

## What It Tests

1. **High-Throughput Binary DER `POST /ocsp`** (`application/ocsp-request` → `application/ocsp-response`)
   - Dynamically constructs real ASN.1 DER `OCSPRequest` payloads per request using compiled Groovy + BouncyCastle (`cacheKey=true`).
   - Generates a fresh cryptographic **16-byte RFC 8954 Nonce** on every request and verifies byte-for-byte Nonce echo in `BasicOCSPResp`.
   - Supports multi-CertID batching (`BATCH_SIZE=1..10`) per RFC 6960 §4.1.1.
2. **Concurrent RFC 6960 `GET /ocsp/{base64url}`**
   - Encodes DER `OCSPRequest` + Nonce as unpadded URL-safe Base64 and validates full `BasicOCSPResp` status and Nonce echo.
3. **Realistic Certificate Status Distribution (`GOOD` / `REVOKED` / `UNKNOWN`)**
   - Automatically seeds thousands of certificates into MariaDB `revocation_status` across **all active OCSP Signers**:
     - **70% `GOOD`**
     - **20% `REVOKED`** (`KEY_COMPROMISE`, `CESSATION_OF_OPERATION`, `AFFILIATION_CHANGED`, `SUPERSEDED`)
     - **10% `UNKNOWN`** (unregistered serials)
   - Asserts every response's `SingleResp.getCertStatus()` matches the expected status from `targets.csv`, plus sampled cryptographic signature verification (`VERIFY_SIG_RATE`).
4. **Malformed DER Guardrail Thread Group**
   - Injects corrupt ASN.1 DER bytes and asserts the responder cleanly returns `OCSPResp.MALFORMED_REQUEST (1)` without HTTP 500 errors or thread starvation.
5. **Observability Correlation**
   - Injects `X-Correlation-Id: jmeter-(post|get)-<uuid>` headers so load-test spans and RED metrics (`ocsp.responder.handle`, `ocsp.hsm.sign`, `ocsp.status.lookup`) are immediately visible in **Jaeger** (`http://localhost:16686`) and **Prometheus** (`http://localhost:9091`).

---

## Quick Start

Ensure the Docker stack is up (`docker compose up -d`), then run:

```bash
# Quick 10-second smoke run (~3,000 - 6,000 OCSP requests)
./perf/jmeter/run-stress-test.sh --profile smoke

# Default standard stress test (50 POST + 15 GET threads, 30s)
./perf/jmeter/run-stress-test.sh

# Heavy stress test (100 POST + 30 GET threads, 60s, 5,000 seeded certs)
./perf/jmeter/run-stress-test.sh --profile heavy

# Extreme stress test (180 POST + 40 GET threads, 120s, 10,000 seeded certs)
./perf/jmeter/run-stress-test.sh --profile extreme
```

### Custom Parameters

Override any parameter via environment variables:

```bash
POST_THREADS=80 \
GET_THREADS=20 \
DURATION=60 \
RAMP_UP=10 \
BATCH_SIZE=1 \
NONCE=true \
VERIFY_SIG_RATE=0.10 \
SEED_COUNT=5000 \
./perf/jmeter/run-stress-test.sh
```

To run a **fixed number of requests** instead of time-bound duration, set `LOOPS` (with a high `DURATION` ceiling):

```bash
# Exact 50 * 500 = 25,000 POST requests + 15 * 500 = 7,500 GET requests
POST_THREADS=50 GET_THREADS=15 LOOPS=500 DURATION=3600 ./perf/jmeter/run-stress-test.sh
```

---

## Viewing the HTML Dashboard Report

Every run generates a standalone interactive JMeter HTML Dashboard Report:

```bash
open perf/jmeter/results/latest/report/index.html
```

