package lu.incert.ocsp.signing.pkcs11.crypto;

import lu.incert.ocsp.signing.pkcs11.Pkcs11LibraryPort;

import java.util.List;

/**
 * Self-describing Open-Closed strategy for signing data with a private key handle inside a PKCS#11 token.
 */
public interface SignatureStrategy {

    /** Compatible canonical key algorithm ({@code RSA}, {@code EC}, etc.). */
    String keyType();

    /** Corresponding PKCS#11 {@code CKK_*} constant required on the private key handle. */
    long pkcs11KeyType();

    /** Canonical signature algorithm names implemented by this strategy. */
    List<String> supportedAlgorithms();

    /** PKCS#11 {@code CKM_*} mechanism required on the HSM slot for {@code signatureAlgorithm}. */
    long requiredMechanism(String signatureAlgorithm, boolean prehashInJvm);

    /** Optional vendor-defined fallback signing mechanisms (e.g. Utimaco Quantum Protect {@code 0xC0A53001}). */
    default List<Long> alternateMechanisms(String signatureAlgorithm, boolean prehashInJvm) {
        return List.of();
    }

    boolean supports(String signatureAlgorithm);

    byte[] sign(
            Pkcs11LibraryPort library,
            long session,
            long keyHandle,
            String signatureAlgorithm,
            byte[] data,
            boolean prehashInJvm
    );

    /** Signs using an explicitly resolved mechanism code (standard or vendor VDM). */
    default byte[] sign(
            Pkcs11LibraryPort library,
            long session,
            long keyHandle,
            String signatureAlgorithm,
            byte[] data,
            boolean prehashInJvm,
            long resolvedMechanism) {
        return sign(library, session, keyHandle, signatureAlgorithm, data, prehashInJvm);
    }
}

