package lu.incert.ocsp.signing.pkcs11.crypto;

import lu.incert.ocsp.signing.pkcs11.Pkcs11Constants;
import lu.incert.ocsp.signing.pkcs11.Pkcs11LibraryPort;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Mechanism;

import java.util.List;

/**
 * Pure NIST FIPS 204 ML-DSA signing strategy ({@code ML-DSA-44}, {@code ML-DSA-65}, {@code ML-DSA-87})
 * backed by PKCS#11 v3.2 {@code CKM_ML_DSA}.
 * <p>
 * Per FIPS 204, Pure ML-DSA computes {@code SHAKE256(tr || M')} inside the HSM using the token's
 * public key hash {@code tr}; therefore the raw DER message bytes are always sent directly to
 * {@code C_Sign} without JVM pre-hashing.
 */
public final class MlDsaSignatureStrategy implements SignatureStrategy {

    private static final List<String> ALGORITHMS = List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");

    @Override
    public String keyType() {
        return "ML-DSA";
    }

    @Override
    public long pkcs11KeyType() {
        return Pkcs11Constants.CKK_ML_DSA;
    }

    @Override
    public List<String> supportedAlgorithms() {
        return ALGORITHMS;
    }

    @Override
    public long requiredMechanism(String signatureAlgorithm, boolean prehashInJvm) {
        return Pkcs11Constants.CKM_ML_DSA;
    }

    @Override
    public List<Long> alternateMechanisms(String signatureAlgorithm, boolean prehashInJvm) {
        return List.of(
                Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN,
                Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN_S64
        );
    }

    @Override
    public boolean supports(String signatureAlgorithm) {
        return "ML-DSA-44".equalsIgnoreCase(signatureAlgorithm)
                || "ML-DSA-65".equalsIgnoreCase(signatureAlgorithm)
                || "ML-DSA-87".equalsIgnoreCase(signatureAlgorithm);
    }

    @Override
    public byte[] sign(
            Pkcs11LibraryPort library,
            long session,
            long keyHandle,
            String signatureAlgorithm,
            byte[] data,
            boolean prehashInJvm) {
        return sign(library, session, keyHandle, signatureAlgorithm, data, prehashInJvm, Pkcs11Constants.CKM_ML_DSA);
    }

    @Override
    public byte[] sign(
            Pkcs11LibraryPort library,
            long session,
            long keyHandle,
            String signatureAlgorithm,
            byte[] data,
            boolean prehashInJvm,
            long resolvedMechanism) {
        // FIPS 204 Pure ML-DSA: always sign raw message bytes inside the HSM (never pre-hash in JVM).
        boolean isUtimacoVdm = resolvedMechanism == Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN
                || resolvedMechanism == Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN_S64;
        Pkcs11Mechanism mech = isUtimacoVdm
                ? Pkcs11Mechanism.of(resolvedMechanism, utimacoSignParams(signatureAlgorithm))
                : Pkcs11Mechanism.of(resolvedMechanism);
        library.cSignInit(session, mech, keyHandle);
        return library.cSign(session, data);
    }

    /**
     * Utimaco Quantum Protect VDM ({@code 0xC0A53001} -> {@code vdx_ml_dsa_sign} in {@code ml.so})
     * accepts an 8-byte big-endian parameter block: {@code uint32 flags (0x00000100 = Pure ML-DSA)}
     * followed by {@code uint32 parameterSet (1=ML-DSA-44, 2=ML-DSA-65, 3=ML-DSA-87)}.
     */
    static byte[] utimacoSignParams(String signatureAlgorithm) {
        long paramSet;
        if ("ML-DSA-44".equalsIgnoreCase(signatureAlgorithm)) {
            paramSet = Pkcs11Constants.CKP_ML_DSA_44;
        } else if ("ML-DSA-65".equalsIgnoreCase(signatureAlgorithm)) {
            paramSet = Pkcs11Constants.CKP_ML_DSA_65;
        } else if ("ML-DSA-87".equalsIgnoreCase(signatureAlgorithm)) {
            paramSet = Pkcs11Constants.CKP_ML_DSA_87;
        } else {
            throw new IllegalArgumentException("Unsupported ML-DSA signature algorithm: " + signatureAlgorithm);
        }
        return new byte[]{
                0x00, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, (byte) paramSet
        };
    }
}

