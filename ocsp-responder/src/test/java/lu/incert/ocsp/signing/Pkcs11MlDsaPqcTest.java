package lu.incert.ocsp.signing;

import lu.incert.ocsp.signing.hsm.SigningAlgorithm;
import lu.incert.ocsp.signing.pkcs11.KeyMetadata;
import lu.incert.ocsp.signing.pkcs11.MechanismInfo;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Attribute;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Constants;
import lu.incert.ocsp.signing.pkcs11.Pkcs11ContentSigner;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Engine;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Exception;
import lu.incert.ocsp.signing.pkcs11.Pkcs11LibraryPort;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Mechanism;
import lu.incert.ocsp.signing.pkcs11.Pkcs11Provider;
import lu.incert.ocsp.signing.pkcs11.Pkcs11ProviderConfig;
import lu.incert.ocsp.signing.pkcs11.TokenInfo;
import lu.incert.ocsp.signing.pkcs11.crypto.MlDsaKeyPairStrategy;
import lu.incert.ocsp.signing.pkcs11.crypto.MlDsaSignatureStrategy;
import lu.incert.ocsp.signing.port.ProviderCapabilities;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end cryptographic verification of Post-Quantum NIST FIPS 204 ML-DSA (PKCS#11 v3.2)
 * key generation, live capability introspection, RFC 9881 SubjectPublicKeyInfo decoding,
 * PKCS#10 CSR signing, and RFC 6960 BasicOCSPResp signing using real BouncyCastle 1.82 ML-DSA keys.
 */
class Pkcs11MlDsaPqcTest {

    @BeforeAll
    static void registerBouncyCastle() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    void mlDsaCapabilitiesAndKeySizeBoundsSupportAllPkcs11v32Conventions() {
        MlDsaKeyPairStrategy strategy = new MlDsaKeyPairStrategy();
        assertThat(strategy.supportedKeySizes()).containsExactly(44, 65, 87);
        assertThat(strategy.supports("ML-DSA")).isTrue();
        assertThat(strategy.supports("MLDSA")).isTrue();
        assertThat(strategy.supports("ML-DSA-65")).isTrue();

        // 0/0 convention
        assertThat(strategy.supportsKeySize(new MechanismInfo(Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN, 0, 0, Pkcs11Constants.CKF_GENERATE_KEY_PAIR), 65)).isTrue();
        // 1..3 CKP_ML_DSA enum convention
        assertThat(strategy.supportsKeySize(new MechanismInfo(Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN, 1, 3, Pkcs11Constants.CKF_GENERATE_KEY_PAIR), 87)).isTrue();
        // 44..87 parameter set convention
        assertThat(strategy.supportsKeySize(new MechanismInfo(Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN, 44, 87, Pkcs11Constants.CKF_GENERATE_KEY_PAIR), 44)).isTrue();
        // 1312..2592 public key byte length convention
        assertThat(strategy.supportsKeySize(new MechanismInfo(Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN, 1312, 2592, Pkcs11Constants.CKF_GENERATE_KEY_PAIR), 65)).isTrue();

        // SigningAlgorithm enum integration
        assertThat(SigningAlgorithm.namesForKeyType("ML-DSA")).containsExactly("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");
        assertThat(SigningAlgorithm.defaultForKeyType("ML-DSA")).isEqualTo(SigningAlgorithm.ML_DSA_65);
    }

    @Test
    void liveCapabilitiesExposeMlDsaOnlyWhenSlotAdvertisesPkcs11v32Mechanisms() {
        Pkcs11Engine pqcEngine = new Pkcs11Engine(path -> new FakeMlDsaPkcs11Library(path, true));
        Pkcs11Provider pqcProvider = pqcEngine.register(new Pkcs11ProviderConfig(
                "utimaco-qprotect", "/opt/utimaco/libcs_pkcs11_R3.so", "pqc-token", 0L, 0, "1234".toCharArray(), 2, false));

        ProviderCapabilities pqcCaps = pqcProvider.getCapabilities();
        assertThat(pqcCaps.keyAlgorithms())
                .anySatisfy(k -> {
                    assertThat(k.keyAlgorithm()).isEqualTo("ML-DSA");
                    assertThat(k.supported()).isTrue();
                    assertThat(k.supportedKeySizes()).containsExactly(44, 65, 87);
                    assertThat(k.mechanismName()).isEqualTo("CKM_ML_DSA_KEY_PAIR_GEN");
                });
        assertThat(pqcCaps.supportedSignatureAlgorithms().get("ML-DSA"))
                .containsExactly("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");

        // Classical-only slot must report ML-DSA as unsupported
        Pkcs11Engine classicalEngine = new Pkcs11Engine(path -> new FakeMlDsaPkcs11Library(path, false));
        Pkcs11Provider classicalProvider = classicalEngine.register(new Pkcs11ProviderConfig(
                "softhsm-classic", "/usr/lib/softhsm/libsofthsm2.so", "pqc-token", 0L, 0, "1234".toCharArray(), 2, false));
        ProviderCapabilities classicalCaps = classicalProvider.getCapabilities();
        assertThat(classicalCaps.keyAlgorithms())
                .anySatisfy(k -> {
                    assertThat(k.keyAlgorithm()).isEqualTo("ML-DSA");
                    assertThat(k.supported()).isFalse();
                });
        assertThat(classicalCaps.supportedSignatureAlgorithms()).doesNotContainKey("ML-DSA");

        pqcEngine.close();
        classicalEngine.close();
    }

    @Test
    void fullEndToEndMlDsa65KeyGenCsrAndBasicOcspResponseVerification() throws Exception {
        FakeMlDsaPkcs11Library fakeHsm = new FakeMlDsaPkcs11Library("/opt/utimaco/libcs_pkcs11_R3.so", true);
        try (Pkcs11Engine engine = new Pkcs11Engine(path -> fakeHsm)) {
            Pkcs11Provider provider = engine.register(new Pkcs11ProviderConfig(
                    "pqc-hsm", "/opt/utimaco/libcs_pkcs11_R3.so", "pqc-token", 0L, 0, "1234".toCharArray(), 2, true));

            // 1. Generate ML-DSA-65 keypair and PKCS#10 CSR (auto-resolves ML-DSA-65 signature algorithm)
            String csrPem = provider.generateCsr(
                    "ocsp-mldsa65-signer",
                    "CN=Incert PQC OCSP Responder,O=Incert,C=LU",
                    "ML-DSA",
                    65,
                    null,
                    false);

            assertThat(csrPem).contains("BEGIN CERTIFICATE REQUEST");

            // 2. Parse CSR and verify RFC 9881 SubjectPublicKeyInfo (absent parameters) + signature
            PKCS10CertificationRequest csr;
            try (PEMParser parser = new PEMParser(new StringReader(csrPem))) {
                csr = (PKCS10CertificationRequest) parser.readObject();
            }
            assertThat(csr).isNotNull();
            SubjectPublicKeyInfo spki = csr.getSubjectPublicKeyInfo();
            assertThat(spki.getAlgorithm().getAlgorithm()).isEqualTo(NISTObjectIdentifiers.id_ml_dsa_65);
            assertThat(spki.getAlgorithm().getParameters()).isNull(); // RFC 9881: MUST be absent (no DERNull)
            assertThat(csr.getSignatureAlgorithm().getAlgorithm()).isEqualTo(NISTObjectIdentifiers.id_ml_dsa_65);

            PublicKey publicKey = fakeHsm.lastGeneratedKeyPair.get().getPublic();
            boolean csrValid = csr.isSignatureValid(
                    new JcaContentVerifierProviderBuilder().setProvider("BC").build(publicKey));
            assertThat(csrValid).isTrue();

            // 3. Verify key enumeration reports ML-DSA + parameter set 65
            List<KeyMetadata> keys = provider.listKeys();
            assertThat(keys).hasSize(1);
            assertThat(keys.get(0).keyAlgorithm()).isEqualTo("ML-DSA");
            assertThat(keys.get(0).keySizeBits()).isEqualTo(65);

            // 4. Sign a real RFC 6960 BasicOCSPResp via Pkcs11ContentSigner and verify with BouncyCastle
            Pkcs11ContentSigner contentSigner = provider.createContentSigner("ocsp-mldsa65-signer", "ML-DSA-65");
            assertThat(contentSigner.getAlgorithmIdentifier().getAlgorithm()).isEqualTo(NISTObjectIdentifiers.id_ml_dsa_65);

            BasicOCSPRespBuilder respBuilder = new BasicOCSPRespBuilder(
                    new RespID(spki, new JcaDigestCalculatorProviderBuilder().setProvider("BC").build().get(RespID.HASH_SHA1)));
            BasicOCSPResp ocspResp = respBuilder.build(contentSigner, null, new Date());

            assertThat(ocspResp.getSignatureAlgOID()).isEqualTo(NISTObjectIdentifiers.id_ml_dsa_65);
            assertThat(ocspResp.getSignature().length).isEqualTo(3309); // Exact FIPS 204 ML-DSA-65 signature size
            assertThat(ocspResp.isSignatureValid(
                    new JcaContentVerifierProviderBuilder().setProvider("BC").build(publicKey))).isTrue();

            // 5. Verify raw unhashed DER bytes were passed to C_Sign even though prehashInJvm=true on provider
            assertThat(fakeHsm.lastSignMechanism.get().mechanismType()).isEqualTo(Pkcs11Constants.CKM_ML_DSA);
            assertThat(fakeHsm.lastSignedInput.get().length).isGreaterThan(32); // Not a 32-byte SHA-256 digest!
        }
    }

    @Test
    void utimacoQuantumProtectVdmProbingDetectsAndSignsMlDsaEvenWhenOmittedFromMechanismList() throws Exception {
        // Simulate Utimaco R3 v6 + Quantum Protect a5 ML: C_GetMechanismList AND C_GetMechanismInfo both omit VDM,
        // while C_GenerateKeyPair / C_Sign accept 0xC0A50001 / 0xC0A53001 on *_pqc libraries.
        // Library name is deliberately generic (no "pqc"/"quantum" hint): detection must be purely functional.
        FakeMlDsaPkcs11Library utimacoVdmHsm = new FakeMlDsaPkcs11Library("/opt/vendor/libcustomhsm.so", false, false, true);
        try (Pkcs11Engine engine = new Pkcs11Engine(path -> utimacoVdmHsm)) {
            Pkcs11Provider provider = engine.register(new Pkcs11ProviderConfig(
                    "utimaco-qprotect-vdm", "/opt/vendor/libcustomhsm.so", "pqc-token", 0L, 0, "12345688".toCharArray(), 2, false));

            ProviderCapabilities caps = provider.getCapabilities();
            assertThat(caps.keyAlgorithms())
                    .anySatisfy(k -> {
                        assertThat(k.keyAlgorithm()).isEqualTo("ML-DSA");
                        assertThat(k.supported()).isTrue();
                        assertThat(k.supportedKeySizes()).containsExactly(44, 65, 87);
                        assertThat(k.mechanismName()).contains("0xC0A50001");
                    });
            assertThat(caps.supportedSignatureAlgorithms().get("ML-DSA"))
                    .containsExactly("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");

            String csrPem = provider.generateCsr(
                    "utimaco-mldsa65",
                    "CN=Utimaco Quantum Protect OCSP,O=Incert,C=LU",
                    "ML-DSA",
                    65,
                    "ML-DSA-65",
                    false);
            assertThat(csrPem).contains("BEGIN CERTIFICATE REQUEST");
            assertThat(utimacoVdmHsm.lastSignMechanism.get().mechanismType())
                    .isEqualTo(Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN);
        }
    }

    @Test
    void mlDsaSignatureStrategyNeverPrehashesInJvm() {
        MlDsaSignatureStrategy strategy = new MlDsaSignatureStrategy();
        byte[] message = "raw-ocsp-response-data-payload-longer-than-sha256-digest".getBytes(StandardCharsets.UTF_8);
        AtomicReference<byte[]> captured = new AtomicReference<>();
        Pkcs11LibraryPort stub = new FakeMlDsaPkcs11Library("/tmp/stub.so", true) {
            @Override
            public void cSignInit(long sessionHandle, Pkcs11Mechanism mechanism, long keyHandle) {
                assertThat(mechanism.mechanismType()).isEqualTo(Pkcs11Constants.CKM_ML_DSA);
            }

            @Override
            public byte[] cSign(long sessionHandle, byte[] data) {
                captured.set(data);
                return new byte[3309];
            }
        };

        strategy.sign(stub, 1L, 10L, "ML-DSA-65", message, true);
        assertThat(captured.get()).isEqualTo(message);
    }

    /**
     * In-memory PKCS#11 v3.2 simulator backed by real BouncyCastle 1.82 ML-DSA KeyPairGenerator & Signature.
     */
    private static class FakeMlDsaPkcs11Library implements Pkcs11LibraryPort {
        private final String libraryPath;
        private final boolean advertisePqc;
        private final boolean utimacoVdmPqc;
        private final boolean vdmOperationsOnly;
        private final AtomicLong nextHandle = new AtomicLong(100);
        private final Map<Long, TokenObject> objects = new ConcurrentHashMap<>();
        private final Map<Long, List<Long>> activeFinds = new ConcurrentHashMap<>();
        private final Map<Long, Long> activeSignKey = new ConcurrentHashMap<>();
        final AtomicReference<KeyPair> lastGeneratedKeyPair = new AtomicReference<>();
        final AtomicReference<Pkcs11Mechanism> lastSignMechanism = new AtomicReference<>();
        final AtomicReference<byte[]> lastSignedInput = new AtomicReference<>();

        FakeMlDsaPkcs11Library(String libraryPath, boolean advertisePqc) {
            this(libraryPath, advertisePqc, false);
        }

        FakeMlDsaPkcs11Library(String libraryPath, boolean advertisePqc, boolean utimacoVdmPqc) {
            this(libraryPath, advertisePqc, utimacoVdmPqc, false);
        }

        FakeMlDsaPkcs11Library(String libraryPath, boolean advertisePqc, boolean utimacoVdmPqc, boolean vdmOperationsOnly) {
            this.libraryPath = libraryPath;
            this.advertisePqc = advertisePqc;
            this.utimacoVdmPqc = utimacoVdmPqc;
            this.vdmOperationsOnly = vdmOperationsOnly;
        }

        private record TokenObject(long objClass, long keyType, String label, long paramSet, byte[] rawPublicKey, PrivateKey privateKey) {}

        @Override public String getLibraryPath() { return libraryPath; }
        @Override public long cInitialize(long flags) { return Pkcs11Constants.CKR_OK; }
        @Override public long cFinalize() { return Pkcs11Constants.CKR_OK; }
        @Override public long[] cGetSlotList(boolean tokenPresent) { return new long[]{0L}; }

        @Override
        public TokenInfo cGetTokenInfo(long slotId) {
            return new TokenInfo(slotId, "pqc-token", "IncertTestHSM", "QProtect-Sim", "SN-001", Pkcs11Constants.CKF_TOKEN_INITIALIZED);
        }

        @Override public void cInitToken(long slotId, char[] soPin, String label) {}
        @Override public void cInitPin(long sessionHandle, char[] userPin) {}
        @Override public long cOpenSession(long slotId, long flags) { return nextHandle.incrementAndGet(); }
        @Override public void cCloseSession(long sessionHandle) {}
        @Override public void cCloseAllSessions(long slotId) {}
        @Override public long cLogin(long sessionHandle, long userType, char[] pin) { return Pkcs11Constants.CKR_OK; }
        @Override public long cLogout(long sessionHandle) { return Pkcs11Constants.CKR_OK; }

        @Override
        public long[] cGetMechanismList(long slotId) {
            if (advertisePqc) {
                return new long[]{
                        Pkcs11Constants.CKM_RSA_PKCS_KEY_PAIR_GEN,
                        Pkcs11Constants.CKM_SHA256_RSA_PKCS,
                        Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN,
                        Pkcs11Constants.CKM_ML_DSA
                };
            }
            return new long[]{
                    Pkcs11Constants.CKM_RSA_PKCS_KEY_PAIR_GEN,
                    Pkcs11Constants.CKM_SHA256_RSA_PKCS
            };
        }

        @Override
        public MechanismInfo cGetMechanismInfo(long slotId, long mechanismCode) {
            if (mechanismCode == Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN) {
                if (!advertisePqc) throw new Pkcs11Exception("C_GetMechanismInfo", Pkcs11Constants.CKR_MECHANISM_INVALID);
                return new MechanismInfo(mechanismCode, 0, 0, Pkcs11Constants.CKF_HW | Pkcs11Constants.CKF_GENERATE_KEY_PAIR);
            }
            if (mechanismCode == Pkcs11Constants.CKM_ML_DSA) {
                if (!advertisePqc) throw new Pkcs11Exception("C_GetMechanismInfo", Pkcs11Constants.CKR_MECHANISM_INVALID);
                return new MechanismInfo(mechanismCode, 0, 0, Pkcs11Constants.CKF_HW | Pkcs11Constants.CKF_SIGN);
            }
            if (mechanismCode == Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN
                    || mechanismCode == Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN_S64) {
                if (!utimacoVdmPqc) throw new Pkcs11Exception("C_GetMechanismInfo", Pkcs11Constants.CKR_MECHANISM_INVALID);
                return new MechanismInfo(mechanismCode, 0, 0, Pkcs11Constants.CKF_HW | Pkcs11Constants.CKF_GENERATE_KEY_PAIR);
            }
            if (mechanismCode == Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN
                    || mechanismCode == Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN_S64) {
                if (!utimacoVdmPqc) throw new Pkcs11Exception("C_GetMechanismInfo", Pkcs11Constants.CKR_MECHANISM_INVALID);
                return new MechanismInfo(mechanismCode, 0, 0, Pkcs11Constants.CKF_HW | Pkcs11Constants.CKF_SIGN);
            }
            if (mechanismCode == Pkcs11Constants.CKM_RSA_PKCS_KEY_PAIR_GEN) {
                return new MechanismInfo(mechanismCode, 2048, 4096, Pkcs11Constants.CKF_HW | Pkcs11Constants.CKF_GENERATE_KEY_PAIR);
            }
            return new MechanismInfo(mechanismCode, 2048, 4096, Pkcs11Constants.CKF_HW | Pkcs11Constants.CKF_SIGN);
        }

        @Override
        public void cFindObjectsInit(long sessionHandle, List<Pkcs11Attribute> template) {
            Long wantedClass = null;
            String wantedLabel = null;
            for (Pkcs11Attribute a : template) {
                if (a.type() == Pkcs11Constants.CKA_CLASS) wantedClass = a.longValue();
                if (a.type() == Pkcs11Constants.CKA_LABEL && a.byteValue() != null) {
                    wantedLabel = new String(a.byteValue(), StandardCharsets.UTF_8);
                }
            }
            List<Long> matches = new ArrayList<>();
            for (Map.Entry<Long, TokenObject> e : objects.entrySet()) {
                TokenObject o = e.getValue();
                if (wantedClass != null && o.objClass() != wantedClass) continue;
                if (wantedLabel != null && !wantedLabel.equals(o.label())) continue;
                matches.add(e.getKey());
            }
            activeFinds.put(sessionHandle, matches);
        }

        @Override
        public long[] cFindObjects(long sessionHandle, int maxCount) {
            List<Long> remaining = activeFinds.remove(sessionHandle);
            if (remaining == null || remaining.isEmpty()) return new long[0];
            return remaining.stream().mapToLong(Long::longValue).toArray();
        }

        @Override public void cFindObjectsFinal(long sessionHandle) { activeFinds.remove(sessionHandle); }

        @Override
        public byte[] cGetAttributeValue(long sessionHandle, long objectHandle, long attributeType) {
            TokenObject obj = objects.get(objectHandle);
            if (obj == null) throw new Pkcs11Exception("C_GetAttributeValue", Pkcs11Constants.CKR_OBJECT_HANDLE_INVALID);
            if (attributeType == Pkcs11Constants.CKA_LABEL) return obj.label().getBytes(StandardCharsets.UTF_8);
            if (attributeType == Pkcs11Constants.CKA_VALUE && obj.rawPublicKey() != null) return obj.rawPublicKey();
            throw new Pkcs11Exception("C_GetAttributeValue", Pkcs11Constants.CKR_ATTRIBUTE_TYPE_INVALID);
        }

        @Override
        public long cGetAttributeUlong(long sessionHandle, long objectHandle, long attributeType) {
            TokenObject obj = objects.get(objectHandle);
            if (obj == null) throw new Pkcs11Exception("C_GetAttributeValue", Pkcs11Constants.CKR_OBJECT_HANDLE_INVALID);
            if (attributeType == Pkcs11Constants.CKA_KEY_TYPE) return obj.keyType();
            if (attributeType == Pkcs11Constants.CKA_PARAMETER_SET || attributeType == Pkcs11Constants.CKA_UTIMACO_ML_DSA_PARAMS) {
                return obj.paramSet();
            }
            throw new Pkcs11Exception("C_GetAttributeValue", Pkcs11Constants.CKR_ATTRIBUTE_TYPE_INVALID);
        }

        @Override
        public long[] cGenerateKeyPair(long sessionHandle, Pkcs11Mechanism mechanism,
                                       List<Pkcs11Attribute> publicKeyTemplate,
                                       List<Pkcs11Attribute> privateKeyTemplate) {
            boolean isUtimacoVdm = mechanism.mechanismType() == Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN;
            boolean isStandard = mechanism.mechanismType() == Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN;
            if ((!isStandard && !isUtimacoVdm)
                    || (isStandard && !advertisePqc)
                    || (isUtimacoVdm && !(utimacoVdmPqc || vdmOperationsOnly))) {
                throw new Pkcs11Exception("C_GenerateKeyPair", Pkcs11Constants.CKR_MECHANISM_INVALID);
            }
            String label = null;
            long ckp = Pkcs11Constants.CKP_ML_DSA_65;
            if (isUtimacoVdm) {
                // Mirror Utimaco ml.so vdx_ml_dsa_gen_key: single-byte pParameter (1=44, 2=65, 3=87)
                if (mechanism.rawParams() == null || mechanism.rawParams().length != 1) {
                    throw new Pkcs11Exception("C_GenerateKeyPair", Pkcs11Constants.CKR_GENERAL_ERROR);
                }
                ckp = mechanism.rawParams()[0] & 0xFFL;
            }
            for (Pkcs11Attribute a : publicKeyTemplate) {
                if (a.type() == Pkcs11Constants.CKA_LABEL) label = new String(a.byteValue(), StandardCharsets.UTF_8);
                if (a.type() == Pkcs11Constants.CKA_UTIMACO_ML_DSA_PARAMS) {
                    throw new Pkcs11Exception("C_GenerateKeyPair", Pkcs11Constants.CKR_ATTRIBUTE_TYPE_INVALID);
                }
                if (a.type() == Pkcs11Constants.CKA_PARAMETER_SET) {
                    if (isUtimacoVdm) {
                        throw new Pkcs11Exception("C_GenerateKeyPair", Pkcs11Constants.CKR_ATTRIBUTE_TYPE_INVALID);
                    }
                    ckp = a.longValue();
                }
            }
            MLDSAParameterSpec spec = (ckp == Pkcs11Constants.CKP_ML_DSA_44) ? MLDSAParameterSpec.ml_dsa_44
                    : (ckp == Pkcs11Constants.CKP_ML_DSA_87 ? MLDSAParameterSpec.ml_dsa_87 : MLDSAParameterSpec.ml_dsa_65);
            try {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA", "BC");
                kpg.initialize(spec);
                KeyPair kp = kpg.generateKeyPair();
                lastGeneratedKeyPair.set(kp);

                SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
                byte[] rawPubKey = spki.getPublicKeyData().getBytes();

                long pubHandle = nextHandle.incrementAndGet();
                long privHandle = nextHandle.incrementAndGet();
                long keyType = isUtimacoVdm ? Pkcs11Constants.CKK_UTIMACO_ML_DSA : Pkcs11Constants.CKK_ML_DSA;
                objects.put(pubHandle, new TokenObject(Pkcs11Constants.CKO_PUBLIC_KEY, keyType, label, ckp, rawPubKey, null));
                objects.put(privHandle, new TokenObject(Pkcs11Constants.CKO_PRIVATE_KEY, keyType, label, ckp, null, kp.getPrivate()));
                return new long[]{pubHandle, privHandle};
            } catch (Exception e) {
                throw new IllegalStateException("Failed generating BC ML-DSA test keypair", e);
            }
        }

        @Override public long cCreateObject(long sessionHandle, List<Pkcs11Attribute> template) { return nextHandle.incrementAndGet(); }

        @Override
        public void cSignInit(long sessionHandle, Pkcs11Mechanism mechanism, long keyHandle) {
            long m = mechanism.mechanismType();
            boolean isUtimacoVdm = m == Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN;
            boolean ok = (m == Pkcs11Constants.CKM_ML_DSA && advertisePqc)
                    || (isUtimacoVdm && (utimacoVdmPqc || vdmOperationsOnly));
            if (!ok) {
                throw new Pkcs11Exception("C_SignInit", Pkcs11Constants.CKR_MECHANISM_INVALID);
            }
            if (isUtimacoVdm) {
                // Mirror Utimaco ml.so vdx_ml_dsa_sign: 8-byte big-endian (flags=0x100, paramSet=1..3)
                byte[] p = mechanism.rawParams();
                TokenObject keyObj = objects.get(keyHandle);
                if (p == null || p.length != 8
                        || p[0] != 0 || p[1] != 0 || p[2] != 1 || p[3] != 0
                        || p[4] != 0 || p[5] != 0 || p[6] != 0
                        || keyObj == null || (p[7] & 0xFFL) != keyObj.paramSet()) {
                    throw new Pkcs11Exception("C_Sign", Pkcs11Constants.CKR_GENERAL_ERROR);
                }
            }
            lastSignMechanism.set(mechanism);
            activeSignKey.put(sessionHandle, keyHandle);
        }

        @Override
        public byte[] cSign(long sessionHandle, byte[] data) {
            lastSignedInput.set(data);
            Long keyHandle = activeSignKey.remove(sessionHandle);
            TokenObject obj = objects.get(keyHandle);
            if (obj == null || obj.privateKey() == null) {
                throw new Pkcs11Exception("C_Sign", Pkcs11Constants.CKR_KEY_HANDLE_INVALID);
            }
            try {
                Signature sig = Signature.getInstance("ML-DSA", "BC");
                sig.initSign(obj.privateKey());
                sig.update(data);
                return sig.sign();
            } catch (Exception e) {
                throw new IllegalStateException("Failed signing with BC ML-DSA test key", e);
            }
        }

        @Override public void close() {}
    }
}
