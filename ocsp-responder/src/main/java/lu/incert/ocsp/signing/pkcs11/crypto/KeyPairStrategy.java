package lu.incert.ocsp.signing.pkcs11.crypto;

import lu.incert.ocsp.signing.pkcs11.MechanismInfo;
import lu.incert.ocsp.signing.pkcs11.Pkcs11LibraryPort;

import java.util.List;

/**
 * Self-describing Open-Closed strategy for generating an asymmetric keypair on a PKCS#11 token.
 */
public interface KeyPairStrategy {

    /** Canonical key algorithm name (e.g. {@code RSA}, {@code EC}, {@code ML-DSA}). */
    String keyAlgorithmName();

    /** Corresponding PKCS#11 {@code CKK_*} constant. */
    long pkcs11KeyType();

    /** PKCS#11 {@code CKM_*_KEY_PAIR_GEN} mechanism required on the HSM slot. */
    long keyPairGenMechanism();

    /** Optional vendor-defined fallback keypair generation mechanisms (e.g. Utimaco Quantum Protect {@code 0xC0A50001}). */
    default List<Long> alternateKeyPairGenMechanisms() {
        return List.of();
    }

    /** Optional vendor-defined fallback key types (e.g. Utimaco Quantum Protect {@code 0xC0A59001}). */
    default List<Long> alternatePkcs11KeyTypes() {
        return List.of();
    }

    /** Supported key sizes / curves / parameter sets (filtered further by live HSM {@code C_GetMechanismInfo}). */
    List<Integer> supportedKeySizes();

    /** Evaluates whether {@code keySize} is compatible with the live HSM mechanism bounds. */
    default boolean supportsKeySize(MechanismInfo info, int keySize) {
        return info != null && info.supportsKeySize(keySize);
    }

    boolean supports(String keyAlgorithm);

    String defaultSignatureAlgorithm();

    long[] generate(Pkcs11LibraryPort library, long session, String keyLabel, byte[] keyId, int keySize);

    /** Generates a keypair using an explicitly resolved mechanism code (standard or vendor VDM). */
    default long[] generate(Pkcs11LibraryPort library, long session, String keyLabel, byte[] keyId, int keySize, long resolvedMechanism) {
        return generate(library, session, keyLabel, keyId, keySize);
    }

    /**
     * Generates a throw-away <b>session</b> keypair (CKA_TOKEN=false) used to functionally probe whether the
     * HSM accepts {@code resolvedMechanism}. Returns {@code null} when the strategy does not support probing.
     */
    default long[] generateEphemeral(Pkcs11LibraryPort library, long session, int keySize, long resolvedMechanism) {
        return null;
    }
}

