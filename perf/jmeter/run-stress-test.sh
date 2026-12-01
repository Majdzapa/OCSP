#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Incert OCSP Responder — Dockerized JMeter 5.6.3 Stress Test Runner
# =============================================================================
# Features:
#   1. Builds cached `ocsp/jmeter:5.6.3` image (JMeter 5.6.3 + BouncyCastle 1.78.1)
#   2. Ensures at least one SoftHSM token & OCSP Signer is ACTIVE on `ocsp-responder`
#      (auto-unlocks SoftHSM token or bootstraps a dedicated Stress-Test Signer if needed)
#   3. Seeds thousands of realistic certificates (70% GOOD, 20% REVOKED, 10% UNKNOWN)
#      into MariaDB `revocation_status` across all active OCSP Signers
#   4. Executes high-concurrency RFC 6960 binary DER POST /ocsp + GET /ocsp/{b64}
#      with dynamic Nonce generation & cryptographic response assertions
#   5. Generates an interactive JMeter HTML Dashboard Report + CLI SLA summary
#
# Usage:
#   ./perf/jmeter/run-stress-test.sh                      # standard profile (~15k-30k reqs)
#   ./perf/jmeter/run-stress-test.sh --profile smoke      # quick 10s smoke (~3k-6k reqs)
#   ./perf/jmeter/run-stress-test.sh --profile heavy      # 130 threads / 60s (~40k-80k reqs)
#   ./perf/jmeter/run-stress-test.sh --profile extreme    # 220 threads / 120s (100k+ reqs)
#   POST_THREADS=80 GET_THREADS=20 DURATION=45 BATCH_SIZE=1 ./perf/jmeter/run-stress-test.sh
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORK_DIR="${SCRIPT_DIR}/work"
RESULTS_BASE="${SCRIPT_DIR}/results"

PROFILE="standard"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile|-p)
            PROFILE="$2"
            shift 2
            ;;
        --help|-h)
            sed -n '15,23p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

case "${PROFILE}" in
    smoke)
        DEFAULT_POST_THREADS=12
        DEFAULT_GET_THREADS=4
        DEFAULT_MALFORMED_THREADS=1
        DEFAULT_RAMP_UP=2
        DEFAULT_DURATION=10
        DEFAULT_SEED_COUNT=600
        ;;
    standard)
        DEFAULT_POST_THREADS=50
        DEFAULT_GET_THREADS=15
        DEFAULT_MALFORMED_THREADS=2
        DEFAULT_RAMP_UP=5
        DEFAULT_DURATION=30
        DEFAULT_SEED_COUNT=2000
        ;;
    heavy)
        DEFAULT_POST_THREADS=100
        DEFAULT_GET_THREADS=30
        DEFAULT_MALFORMED_THREADS=2
        DEFAULT_RAMP_UP=8
        DEFAULT_DURATION=60
        DEFAULT_SEED_COUNT=5000
        ;;
    extreme)
        DEFAULT_POST_THREADS=180
        DEFAULT_GET_THREADS=40
        DEFAULT_MALFORMED_THREADS=2
        DEFAULT_RAMP_UP=12
        DEFAULT_DURATION=120
        DEFAULT_SEED_COUNT=10000
        ;;
    *)
        echo "Unsupported profile '${PROFILE}'. Choose: smoke | standard | heavy | extreme" >&2
        exit 1
        ;;
esac

POST_THREADS="${POST_THREADS:-${DEFAULT_POST_THREADS}}"
GET_THREADS="${GET_THREADS:-${DEFAULT_GET_THREADS}}"
MALFORMED_THREADS="${MALFORMED_THREADS:-${DEFAULT_MALFORMED_THREADS}}"
RAMP_UP="${RAMP_UP:-${DEFAULT_RAMP_UP}}"
DURATION="${DURATION:-${DEFAULT_DURATION}}"
LOOPS="${LOOPS:--1}"
MALFORMED_LOOPS="${MALFORMED_LOOPS:-25}"
BATCH_SIZE="${BATCH_SIZE:-1}"
NONCE="${NONCE:-true}"
VERIFY_SIG_RATE="${VERIFY_SIG_RATE:-0.05}"
SEED_COUNT="${SEED_COUNT:-${DEFAULT_SEED_COUNT}}"

RESPONDER_LOCAL_URL="${RESPONDER_LOCAL_URL:-http://localhost:8080}"
DOCKER_NETWORK="${DOCKER_NETWORK:-ocsp-net}"
TARGET_HOST="${TARGET_HOST:-ocsp-responder}"
TARGET_PORT="${TARGET_PORT:-8080}"
ADMIN_USER="${ADMIN_USERNAME:-admin}"
ADMIN_PASS="${ADMIN_PASSWORD:-changeme}"
HSM_PIN="${HSM_PIN:-1234}"
MARIADB_CONTAINER="${MARIADB_CONTAINER:-ocsp-mariadb}"
MARIADB_USER="${MARIADB_USER:-ocsp_app}"
MARIADB_PASS="${MARIADB_PASSWORD:-changeme}"
MARIADB_DB="${MARIADB_DB:-ocsp}"
MAX_ERROR_PCT="${MAX_ERROR_PCT:-0.5}"

JMETER_IMAGE="ocsp/jmeter:5.6.3"
RUN_ID="$(date +%Y%m%d-%H%M%S)-${PROFILE}"
RUN_DIR="${RESULTS_BASE}/${RUN_ID}"

mkdir -p "${WORK_DIR}" "${RUN_DIR}"

BLUE='\033[0;34m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

info() { echo -e "${BLUE}[JMETER]${NC} $1"; }
ok()   { echo -e "${GREEN}[  OK  ]${NC} $1"; }
warn() { echo -e "${YELLOW}[ WARN ]${NC} $1"; }
fail() { echo -e "${RED}[ FAIL ]${NC} $1" >&2; exit 1; }

# -----------------------------------------------------------------------------
# 1. Build Dockerized JMeter 5.6.3 + BouncyCastle Image
# -----------------------------------------------------------------------------
info "Ensuring Docker image ${JMETER_IMAGE} is built..."
docker build -t "${JMETER_IMAGE}" "${SCRIPT_DIR}"
ok "Image ${JMETER_IMAGE} ready"

# -----------------------------------------------------------------------------
# 2. Verify Responder Reachability & Authenticate Admin API
# -----------------------------------------------------------------------------
info "Checking OCSP Responder at ${RESPONDER_LOCAL_URL}..."
curl -sf "${RESPONDER_LOCAL_URL}/actuator/health" >/dev/null \
    || fail "ocsp-responder is not reachable at ${RESPONDER_LOCAL_URL}. Run 'docker compose up -d' first."

AUTH_CFG=$(curl -sf "${RESPONDER_LOCAL_URL}/api/v1/auth/config")
AUTH_MODE=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("authMode","SELF_MANAGEMENT"))' <<< "${AUTH_CFG}")

BEARER_TOKEN=""
if [[ "${AUTH_MODE}" == "KEYCLOAK" ]]; then
    KC_TOKEN_RES=$(curl -sf -X POST "http://localhost:8081/realms/incert/protocol/openid-connect/token" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=password&client_id=ocsp-console&username=${ADMIN_USER}&password=${ADMIN_PASS}" || true)
    BEARER_TOKEN=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("access_token",""))' <<< "${KC_TOKEN_RES}" 2>/dev/null || true)
else
    LOGIN_RES=$(curl -sf -X POST "${RESPONDER_LOCAL_URL}/api/v1/auth/login" \
        -H "Content-Type: application/json" \
        -d "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}")
    BEARER_TOKEN=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("accessToken",""))' <<< "${LOGIN_RES}")
fi

[[ -n "${BEARER_TOKEN}" ]] || fail "Failed to obtain admin Bearer token (authMode=${AUTH_MODE})"
AUTH_HEADER="Authorization: Bearer ${BEARER_TOKEN}"

# -----------------------------------------------------------------------------
# 3. Ensure HSM Token is Unlocked & At Least One Active OCSP Signer Exists
# -----------------------------------------------------------------------------
DEVICES_JSON=$(curl -sf -H "${AUTH_HEADER}" "${RESPONDER_LOCAL_URL}/api/v1/admin/crypto-devices")
LOCKED_DEVICES=$(python3 -c '
import json, sys
devs = json.load(sys.stdin)
for d in devs:
    if d.get("enabled", True) and d.get("activationState") != "ACTIVE":
        print(d["deviceId"])
' <<< "${DEVICES_JSON}")

for DEV_ID in ${LOCKED_DEVICES}; do
    info "Unlocking HSM Crypto Token '${DEV_ID}'..."
    curl -sf -X POST -H "${AUTH_HEADER}" -H "Content-Type: application/json" \
        "${RESPONDER_LOCAL_URL}/api/v1/admin/crypto-devices/${DEV_ID}/activate" \
        -d "{\"pin\":\"${HSM_PIN}\"}" >/dev/null || warn "Could not auto-unlock token '${DEV_ID}'"
done

SIGNERS_JSON=$(curl -sf -H "${AUTH_HEADER}" "${RESPONDER_LOCAL_URL}/api/v1/admin/signers")
ACTIVE_SIGNER_COUNT=$(python3 -c '
import json, sys
signers = json.load(sys.stdin)
active = [s for s in signers if s.get("status") == "ACTIVE" and s.get("hasCertificate")]
print(len(active))
' <<< "${SIGNERS_JSON}")

if [[ "${ACTIVE_SIGNER_COUNT}" -eq 0 ]]; then
    info "No ACTIVE OCSP Signer detected — bootstrapping dedicated Stress-Test Issuing CA & Signer..."
    DEVICES_JSON=$(curl -sf -H "${AUTH_HEADER}" "${RESPONDER_LOCAL_URL}/api/v1/admin/crypto-devices")
    PRIMARY_TOKEN=$(python3 -c '
import json, sys
devs = [d["deviceId"] for d in json.load(sys.stdin) if d.get("activationState") == "ACTIVE"]
print(devs[0] if devs else "")
' <<< "${DEVICES_JSON}")
    [[ -n "${PRIMARY_TOKEN}" ]] || fail "No ACTIVE HSM Crypto Token available. Configure/unlock a token first."

    # Generate Stress-Test Issuing CA (with RFC 5280 SHA-1 SKI)
    CA_KEY="${WORK_DIR}/stress-ca.key.pem"
    CA_CERT="${WORK_DIR}/stress-ca.crt.pem"
    openssl genrsa -out "${CA_KEY}" 2048 2>/dev/null
    cat > "${WORK_DIR}/ca-ext.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
C = LU
O = Incert Stress Test PKI
CN = Incert Stress Test Issuing CA
[v3_ca]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
    openssl req -new -x509 -days 365 -key "${CA_KEY}" -out "${CA_CERT}" -config "${WORK_DIR}/ca-ext.cnf" 2>/dev/null

    # Create isolated OCSP Signer
    CREATE_SIGNER_RES=$(curl -sf -X POST -H "${AUTH_HEADER}" -H "Content-Type: application/json" \
        "${RESPONDER_LOCAL_URL}/api/v1/admin/signers" \
        -d "{
            \"name\": \"JMeter Stress Test OCSP Signer\",
            \"subjectDn\": \"CN=Incert JMeter OCSP Responder,O=Incert Stress Test PKI,C=LU\",
            \"keyAlgorithm\": \"RSA\",
            \"keySize\": 2048,
            \"signatureAlgorithm\": \"SHA256withRSA\",
            \"tokenDeviceIds\": [\"${PRIMARY_TOKEN}\"]
        }")
    SIGNER_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<< "${CREATE_SIGNER_RES}")

    # Generate HSM keypair & PKCS#10 CSR
    CSR_RES=$(curl -sf -X POST -H "${AUTH_HEADER}" -H "Content-Type: application/json" \
        "${RESPONDER_LOCAL_URL}/api/v1/admin/signers/${SIGNER_ID}/csr" \
        -d "{\"reuseExistingKey\": false, \"tokenDeviceId\": \"${PRIMARY_TOKEN}\"}")
    python3 -c 'import json,sys; print(json.load(sys.stdin)["csrPem"])' <<< "${CSR_RES}" > "${WORK_DIR}/stress-signer.csr.pem"

    # Sign OCSP Responder CSR with Issuing CA (includes AKI + id-kp-OCSPSigning + id-pkix-ocsp-nocheck)
    cat > "${WORK_DIR}/ocsp-signer-ext.cnf" <<EOF
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
1.3.6.1.5.5.7.48.1.5 = ASN1:NULL
EOF
    openssl x509 -req -in "${WORK_DIR}/stress-signer.csr.pem" \
        -CA "${CA_CERT}" -CAkey "${CA_KEY}" -CAcreateserial \
        -out "${WORK_DIR}/stress-signer.crt.pem" -days 180 -sha256 \
        -extfile "${WORK_DIR}/ocsp-signer-ext.cnf" 2>/dev/null

    CERT_PEM_JSON=$(python3 -c 'import json,sys; print(json.dumps(open(sys.argv[1]).read()))' "${WORK_DIR}/stress-signer.crt.pem")
    curl -sf -X POST -H "${AUTH_HEADER}" -H "Content-Type: application/json" \
        "${RESPONDER_LOCAL_URL}/api/v1/admin/signers/${SIGNER_ID}/cert" \
        -d "{\"certificatePem\": ${CERT_PEM_JSON}, \"signatureAlgorithm\": \"SHA256withRSA\", \"activateImmediately\": true}" >/dev/null

    SIGNERS_JSON=$(curl -sf -H "${AUTH_HEADER}" "${RESPONDER_LOCAL_URL}/api/v1/admin/signers")
    ok "Bootstrapped and activated Stress-Test Signer #${SIGNER_ID} on token '${PRIMARY_TOKEN}'"
fi

# -----------------------------------------------------------------------------
# 4. Extract Exact RFC 6960 Issuer Hashes Across All Active Signers
# -----------------------------------------------------------------------------
rm -f "${WORK_DIR}"/active-signer-*.pem "${WORK_DIR}/issuers.txt"
python3 - "${SIGNERS_JSON}" "${WORK_DIR}" <<'PY'
import json, sys, os
signers = json.loads(sys.argv[1])
work_dir = sys.argv[2]
idx = 0
for s in signers:
    if s.get("status") == "ACTIVE":
        pem = (s.get("certificate") or {}).get("certificatePem")
        if pem:
            idx += 1
            with open(os.path.join(work_dir, f"active-signer-{idx}.pem"), "w") as f:
                f.write(pem)
print(f"Exported {idx} active signer certificate(s)")
PY

touch "${WORK_DIR}/issuers.txt"
for PEM_FILE in "${WORK_DIR}"/active-signer-*.pem; do
    REL_PEM="/jmeter/work/$(basename "${PEM_FILE}")"
    HASH_PAIR=$(docker run --rm --entrypoint java \
        -v "${SCRIPT_DIR}:/jmeter:ro" \
        "${JMETER_IMAGE}" \
        -cp "/opt/apache-jmeter-5.6.3/lib/*:/opt/apache-jmeter-5.6.3/lib/ext/*" \
        groovy.ui.GroovyMain /jmeter/groovy/ExtractIssuerHashes.groovy "${REL_PEM}")
    echo "${HASH_PAIR}" >> "${WORK_DIR}/issuers.txt"
done

ISSUER_COUNT=$(wc -l < "${WORK_DIR}/issuers.txt" | tr -d ' ')
[[ "${ISSUER_COUNT}" -gt 0 ]] || fail "Could not extract issuer hashes from active OCSP signers"
ok "Extracted RFC 6960 CertID issuer hashes for ${ISSUER_COUNT} active signer(s)"

# -----------------------------------------------------------------------------
# 5. Bulk-Seed Certificate Status Pool (70% GOOD, 20% REVOKED, 10% UNKNOWN)
# -----------------------------------------------------------------------------
info "Generating ${SEED_COUNT} certificate targets (70% GOOD / 20% REVOKED / 10% UNKNOWN)..."
python3 - "${WORK_DIR}/issuers.txt" "${SEED_COUNT}" "${WORK_DIR}/seed.sql" "${WORK_DIR}/targets.csv" <<'PY'
import sys, random

with open(sys.argv[1]) as f:
    issuers = [line.strip().split(",") for line in f if "," in line]

total = int(sys.argv[2])
sql_path = sys.argv[3]
csv_path = sys.argv[4]

reasons = ["KEY_COMPROMISE", "CESSATION_OF_OPERATION", "AFFILIATION_CHANGED", "SUPERSEDED"]
rows_csv = []
sql_values = []
unknown_serials = []

for i in range(1, total + 1):
    name_hash, key_hash = issuers[(i - 1) % len(issuers)]
    bucket = i % 10
    # Deterministic positive 16-hex-char serial in stress-test range 0x57E5500000000000+
    if bucket < 7:
        status = "GOOD"
        serial_hex = f"{0x57e5500000000000 + i:016x}"
        event_id = f"jmeter-seed-good-{i:07d}"
        sql_values.append(
            f"(UNHEX('{name_hash}'), UNHEX('{key_hash}'), UNHEX('{serial_hex}'), "
            f"'GOOD', NULL, NULL, UTC_TIMESTAMP(6), '{event_id}', UTC_TIMESTAMP(6), 1)"
        )
    elif bucket < 9:
        status = "REVOKED"
        serial_hex = f"{0x57e5500000000000 + i:016x}"
        reason = reasons[i % len(reasons)]
        event_id = f"jmeter-seed-rev-{i:07d}"
        sql_values.append(
            f"(UNHEX('{name_hash}'), UNHEX('{key_hash}'), UNHEX('{serial_hex}'), "
            f"'REVOKED', UTC_TIMESTAMP(6), '{reason}', UTC_TIMESTAMP(6), '{event_id}', UTC_TIMESTAMP(6), 1)"
        )
    else:
        status = "UNKNOWN"
        serial_hex = f"{0x57e55f0000000000 + i:016x}"
        unknown_serials.append(f"UNHEX('{serial_hex}')")

    rows_csv.append(f"{name_hash},{key_hash},{serial_hex},{status}")

# Shuffle CSV rows so threads hit an interleaved mix of GOOD / REVOKED / UNKNOWN & Signers
random.seed(42)
random.shuffle(rows_csv)

with open(csv_path, "w") as cf:
    cf.write("issuerNameHashHex,issuerKeyHashHex,serialHex,expectedStatus\n")
    for r in rows_csv:
        cf.write(r + "\n")

with open(sql_path, "w") as sf:
    sf.write("START TRANSACTION;\n")
    chunk_size = 500
    for start in range(0, len(sql_values), chunk_size):
        chunk = ",\n".join(sql_values[start:start + chunk_size])
        sf.write(
            "INSERT INTO revocation_status "
            "(issuer_name_hash, issuer_key_hash, serial_number, status, revocation_time, revocation_reason, "
            "this_update, source_event_id, updated_at, sequence) VALUES\n"
            + chunk
            + "\nON DUPLICATE KEY UPDATE status=VALUES(status), revocation_time=VALUES(revocation_time), "
              "revocation_reason=VALUES(revocation_reason), updated_at=UTC_TIMESTAMP(6);\n"
        )
    if unknown_serials:
        for start in range(0, len(unknown_serials), chunk_size):
            in_list = ",".join(unknown_serials[start:start + chunk_size])
            sf.write(f"DELETE FROM revocation_status WHERE serial_number IN ({in_list});\n")
    sf.write("COMMIT;\n")
PY

docker exec -i "${MARIADB_CONTAINER}" mariadb -u"${MARIADB_USER}" -p"${MARIADB_PASS}" "${MARIADB_DB}" < "${WORK_DIR}/seed.sql"
ok "Seeded ${SEED_COUNT} certificate targets into MariaDB & ${WORK_DIR}/targets.csv"

# -----------------------------------------------------------------------------
# 6. Run Apache JMeter Stress Test in Non-GUI Mode on Docker Network `ocsp-net`
# -----------------------------------------------------------------------------
info "Starting JMeter Stress Test [profile=${PROFILE}]"
info "  Target      : http://${TARGET_HOST}:${TARGET_PORT}/ocsp (network: ${DOCKER_NETWORK})"
info "  Concurrency : ${POST_THREADS} POST threads + ${GET_THREADS} GET threads + ${MALFORMED_THREADS} Guardrail threads"
info "  Schedule    : duration=${DURATION}s, rampUp=${RAMP_UP}s, loops=${LOOPS}, batchSize=${BATCH_SIZE}, nonce=${NONCE}"

docker run --rm \
    --network "${DOCKER_NETWORK}" \
    --shm-size=256m \
    -v "${SCRIPT_DIR}:/jmeter" \
    "${JMETER_IMAGE}" \
    -n \
    -t /jmeter/ocsp-stress-test.jmx \
    -l "/jmeter/results/${RUN_ID}/results.jtl" \
    -j "/jmeter/results/${RUN_ID}/jmeter.log" \
    -e -o "/jmeter/results/${RUN_ID}/report" \
    -Jhost="${TARGET_HOST}" \
    -Jport="${TARGET_PORT}" \
    -JpostThreads="${POST_THREADS}" \
    -JgetThreads="${GET_THREADS}" \
    -JmalformedThreads="${MALFORMED_THREADS}" \
    -JrampUp="${RAMP_UP}" \
    -Jduration="${DURATION}" \
    -Jloops="${LOOPS}" \
    -JmalformedLoops="${MALFORMED_LOOPS}" \
    -JbatchSize="${BATCH_SIZE}" \
    -Jnonce="${NONCE}" \
    -JverifySigRate="${VERIFY_SIG_RATE}" \
    -JtargetsCsv="/jmeter/work/targets.csv"

ln -sfn "${RUN_DIR}" "${RESULTS_BASE}/latest"

# -----------------------------------------------------------------------------
# 7. Print Executive Benchmark Table & Enforce SLA Gate
# -----------------------------------------------------------------------------
echo ""
python3 - "${RUN_DIR}/report/statistics.json" "${MAX_ERROR_PCT}" <<'PY'
import json, sys

stats_path = sys.argv[1]
max_err_pct = float(sys.argv[2])

with open(stats_path) as f:
    data = json.load(f)

header = f"{'Sampler':<34} {'Samples':>9} {'Err %':>7} {'TPS (req/s)':>12} {'Avg ms':>8} {'P50 ms':>8} {'P95 ms':>8} {'P99 ms':>8}"
print("=" * len(header))
print(" INCERT OCSP RESPONDER — JMETER STRESS TEST SUMMARY")
print("=" * len(header))
print(header)
print("-" * len(header))

keys = sorted([k for k in data.keys() if k != "Total"]) + (["Total"] if "Total" in data else [])
for k in keys:
    row = data[k]
    if k == "Total":
        print("-" * len(header))
    print(
        f"{k:<34} "
        f"{int(row['sampleCount']):>9,d} "
        f"{row['errorPct']:>6.2f}% "
        f"{row['throughput']:>12.2f} "
        f"{row['meanResTime']:>8.2f} "
        f"{row['medianResTime']:>8.2f} "
        f"{row['pct2ResTime']:>8.2f} "
        f"{row['pct3ResTime']:>8.2f}"
    )
print("=" * len(header))

total = data.get("Total", {})
err_pct = float(total.get("errorPct", 100.0))
if err_pct > max_err_pct:
    print(f"\n[SLA FAILED] Error rate {err_pct:.2f}% exceeded threshold {max_err_pct:.2f}%", file=sys.stderr)
    sys.exit(2)
PY

echo ""
ok "HTML Dashboard Report : ${RUN_DIR}/report/index.html"
ok "Latest Symlink        : ${RESULTS_BASE}/latest/report/index.html"
ok "Jaeger Traces & SPM   : http://localhost:16686 (service: ocsp-responder)"
ok "Prometheus Metrics    : http://localhost:9091"

