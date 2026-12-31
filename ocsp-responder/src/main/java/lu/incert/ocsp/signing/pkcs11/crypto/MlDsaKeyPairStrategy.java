package lu.incert.ocsp.signing.pkcs11.crypto;

import lu.incert.ocsp.signing.pkcs11.MechanismInfo;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Attribute;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Constants;
import lu.incert.ocsp.signing.pkcs11.Pkcs11LibraryPort;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Mechanism;

import java.util.List;
import java.util.Locale;

/**
 * Generates non-extractable Post-Quantum NIST FIPS 204 ML-DSA ({@code ML-DSA-44}, {@code ML-DSA-65},
 * {@code ML-DSA-87}) keypairs inside a PKCS#11 v3.2 token via {@code CKM_ML_DSA_KEY_PAIR_GEN} and
 * {@code CKA_PARAMETER_SET}.
 */
public final class MlDsaKeyPairStrategy implements KeyPairStrategy {

    /** Parameter set identifiers representing ML-DSA-44, ML-DSA-65, and ML-DSA-87. */
    private static final List<Integer> SUPPORTED_PARAMETER_SETS = List.of(44, 65, 87);

    @Override
    public String keyAlgorithmName() {
        return "ML-DSA";
    }

    @Override
    public long pkcs11KeyType() {
        return Pkcs11Constants.CKK_ML_DSA;
    }

    @Override
    public long keyPairGenMechanism() {
        return Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN;
    }

    @Override
    public List<Long> alternateKeyPairGenMechanisms() {
        return List.of(
                Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN,
                Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN_S64
        );
    }

    @Override
    public List<Long> alternatePkcs11KeyTypes() {
        return List.of(Pkcs11Constants.CKK_UTIMACO_ML_DSA);
    }

    @Override
    public List<Integer> supportedKeySizes() {
        return SUPPORTED_PARAMETER_SETS;
    }

    @Override
    public boolean supportsKeySize(MechanismInfo info, int keySize) {
        if (info == null || !SUPPORTED_PARAMETER_SETS.contains(keySize)) {
            return false;
        }
        long min = info.minKeySize();
        long max = info.maxKeySize();
        // PKCS#11 v3.2 tokens typically report 0/0 for parameterized PQC mechanisms,
        // or 1..3 (CKP_ML_DSA_* enum values), or 44..87, or 1312..2592 (public key bytes).
        if (min <= 0 && max <= 0) {
            return true;
        }
        long ckp = toParameterSet(keySize);
        if (min <= ckp && (max <= 0 || ckp <= max)) {
            return true;
        }
        if (min <= keySize && (max <= 0 || keySize <= max)) {
            return true;
        }
        long pubKeyBytes = publicKeySizeBytes(keySize);
        return min <= pubKeyBytes && (max <= 0 || pubKeyBytes <= max);
    }

    @Override
    public boolean supports(String keyAlgorithm) {
        if (keyAlgorithm == null) {
            return false;
        }
        String norm = keyAlgorithm.trim().toUpperCase(Locale.ROOT);
        return "ML-DSA".equals(norm)
                || "MLDSA".equals(norm)
                || "ML-DSA-44".equals(norm)
                || "ML-DSA-65".equals(norm)
                || "ML-DSA-87".equals(norm);
    }

    @Override
    public String defaultSignatureAlgorithm() {
        return "ML-DSA-65";
    }

    @Override
    public long[] generate(Pkcs11LibraryPort library, long session, String keyLabel, byte[] keyId, int keySize) {
        return generate(library, session, keyLabel, keyId, keySize, Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN);
    }

    @Override
    public long[] generate(Pkcs11LibraryPort library, long session, String keyLabel, byte[] keyId, int keySize, long resolvedMechanism) {
        return generateKeyPair(library, session, keyLabel, keyId, keySize, resolvedMechanism, true);
    }

    @Override
    public long[] generateEphemeral(Pkcs11LibraryPort library, long session, int keySize, long resolvedMechanism) {
        return generateKeyPair(library, session, "probe", new byte[]{0x70}, keySize, resolvedMechanism, false);
    }

    private long[] generateKeyPair(
            Pkcs11LibraryPort library, long session, String keyLabel, byte[] keyId, int keySize,
            long resolvedMechanism, boolean persistent) {
        long parameterSet = toParameterSet(keySize);
        boolean isUtimacoVdm = resolvedMechanism == Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN
                || resolvedMechanism == Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN_S64;

        List<Pkcs11Attribute> pubTemplate = isUtimacoVdm
                ? List.of(
                        Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_TOKEN, persistent),
                        Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_VERIFY, true),
                        Pkcs11Attribute.ofString(Pkcs11Constants.CKA_LABEL, keyLabel),
                        Pkcs11Attribute.ofBytes(Pkcs11Constants.CKA_ID, keyId)
                )
                : List.of(
                        Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_TOKEN, persistent),
                        Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_VERIFY, true),
                        Pkcs11Attribute.ofString(Pkcs11Constants.CKA_LABEL, keyLabel),
                        Pkcs11Attribute.ofBytes(Pkcs11Constants.CKA_ID, keyId),
                        Pkcs11Attribute.ofUlong(Pkcs11Constants.CKA_PARAMETER_SET, parameterSet)
                );
        List<Pkcs11Attribute> privTemplate = List.of(
                Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_TOKEN, persistent),
                Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_PRIVATE, true),
                Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_SENSITIVE, true),
                Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_EXTRACTABLE, false),
                Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_SIGN, true),
                Pkcs11Attribute.ofString(Pkcs11Constants.CKA_LABEL, keyLabel),
                Pkcs11Attribute.ofBytes(Pkcs11Constants.CKA_ID, keyId)
        );
        // Utimaco Quantum Protect VDM (0xC0A50001 -> vdx_ml_dsa_gen_key in ml.so) reads a 1-byte
        // parameter set (0x01=ML-DSA-44, 0x02=ML-DSA-65, 0x03=ML-DSA-87) when ulParameterLen == 1.
        // Any other length falls through to mldsa_keygen_scanf("u4u4v2*") and fails with 0xB083000C.
        Pkcs11Mechanism mech = isUtimacoVdm
                ? Pkcs11Mechanism.of(resolvedMechanism, new byte[]{(byte) parameterSet})
                : Pkcs11Mechanism.of(resolvedMechanism);
        return library.cGenerateKeyPair(session, mech, pubTemplate, privTemplate);
    }

    public static long toParameterSet(int keySize) {
        return switch (keySize) {
            case 44 -> Pkcs11Constants.CKP_ML_DSA_44;
            case 65 -> Pkcs11Constants.CKP_ML_DSA_65;
            case 87 -> Pkcs11Constants.CKP_ML_DSA_87;
            default -> throw new IllegalArgumentException(
                    "Unsupported ML-DSA parameter set: " + keySize + ". Supported: " + SUPPORTED_PARAMETER_SETS);
        };
    }

    public static int fromParameterSet(long ckp) {
        if (ckp == Pkcs11Constants.CKP_ML_DSA_44) {
            return 44;
        }
        if (ckp == Pkcs11Constants.CKP_ML_DSA_65) {
            return 65;
        }
        if (ckp == Pkcs11Constants.CKP_ML_DSA_87) {
            return 87;
        }
        throw new IllegalArgumentException("Unknown PKCS#11 CKP_ML_DSA parameter set: " + ckp);
    }

    public static int publicKeySizeBytes(int keySize) {
        return switch (keySize) {
            case 44 -> 1312;
            case 65 -> 1952;
            case 87 -> 2592;
            default -> throw new IllegalArgumentException("Unsupported ML-DSA parameter set: " + keySize);
        };
    }
}

