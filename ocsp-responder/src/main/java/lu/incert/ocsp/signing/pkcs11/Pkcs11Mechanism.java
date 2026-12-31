package lu.incert.ocsp.signing.pkcs11;

/**
 * PKCS#11 {@code CK_MECHANISM} descriptor supporting parameterless mechanisms, {@code CK_RSA_PKCS_PSS_PARAMS},
 * and opaque byte-array mechanism parameters (e.g. Utimaco Quantum Protect VDM parameter structs).
 */
public record Pkcs11Mechanism(
        long mechanismType,
        boolean pss,
        long pssHashAlg,
        long pssMgf,
        long pssSaltLen,
        byte[] rawParams
) {
    public Pkcs11Mechanism(long mechanismType, boolean pss, long pssHashAlg, long pssMgf, long pssSaltLen) {
        this(mechanismType, pss, pssHashAlg, pssMgf, pssSaltLen, null);
    }

    public static Pkcs11Mechanism of(long mechanismType) {
        return new Pkcs11Mechanism(mechanismType, false, 0L, 0L, 0L, null);
    }

    public static Pkcs11Mechanism of(long mechanismType, byte[] rawParams) {
        return new Pkcs11Mechanism(mechanismType, false, 0L, 0L, 0L, rawParams);
    }

    public static Pkcs11Mechanism rsaPssSha256() {
        return new Pkcs11Mechanism(
                Pkcs11Constants.CKM_SHA256_RSA_PKCS_PSS,
                true,
                Pkcs11Constants.CKM_SHA256,
                Pkcs11Constants.CKG_MGF1_SHA256,
                32L
        );
    }

    public static Pkcs11Mechanism rsaPssSha384() {
        return new Pkcs11Mechanism(
                Pkcs11Constants.CKM_SHA384_RSA_PKCS_PSS,
                true,
                Pkcs11Constants.CKM_SHA384,
                Pkcs11Constants.CKG_MGF1_SHA384,
                48L
        );
    }

    public static Pkcs11Mechanism rsaPssSha512() {
        return new Pkcs11Mechanism(
                Pkcs11Constants.CKM_SHA512_RSA_PKCS_PSS,
                true,
                Pkcs11Constants.CKM_SHA512,
                Pkcs11Constants.CKG_MGF1_SHA512,
                64L
        );
    }
}

