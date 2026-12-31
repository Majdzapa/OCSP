package lu.incert.ocsp.signing.pkcs11;

import lu.incert.ocsp.signing.pkcs11.crypto.KeyPairStrategies;
import lu.incert.ocsp.signing.pkcs11.crypto.KeyPairStrategy;
import lu.incert.ocsp.signing.pkcs11.crypto.Pkcs11CsrGenerator;
import lu.incert.ocsp.signing.pkcs11.crypto.SignatureStrategies;
import lu.incert.ocsp.signing.pkcs11.crypto.SignatureStrategy;
import lu.incert.ocsp.signing.port.ProviderCapabilities;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Facade for a single unlocked PKCS#11 HSM slot/token, composing {@link Pkcs11SessionPool},
 * {@link Pkcs11ObjectStore}, and Open-Closed keygen/signing strategies.
 */
public final class Pkcs11Provider implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(Pkcs11Provider.class);

    private final Pkcs11ProviderConfig config;
    private final Pkcs11LibraryPort library;
    private final Pkcs11ObjectStore objectStore;
    private final KeyPairStrategies keyPairStrategies;
    private final SignatureStrategies signatureStrategies;
    private final long slotId;
    private final TokenInfo initialTokenInfo;
    private final Pkcs11SessionPool sessionPool;
    private final Runnable onCloseCallback;
    private volatile Map<Long, MechanismInfo> cachedMechanisms;
    private final ConcurrentHashMap<String, CachedPrivateKey> cachedKeyHandles = new ConcurrentHashMap<>();

    Pkcs11Provider(
            Pkcs11ProviderConfig config,
            Pkcs11LibraryPort library,
            KeyPairStrategies keyPairStrategies,
            SignatureStrategies signatureStrategies,
            Runnable onCloseCallback,
            Runnable onLoggedOut) {
        this.config = config;
        this.library = library;
        this.objectStore = new Pkcs11ObjectStore(library);
        this.keyPairStrategies = keyPairStrategies;
        this.signatureStrategies = signatureStrategies;
        this.onCloseCallback = onCloseCallback;

        TokenResolution resolved = resolveSlot(library, config);
        this.slotId = resolved.slotId();
        this.initialTokenInfo = resolved.tokenInfo();
        char[] pinCopy = config.pinCopy();
        Runnable clearAndNotifyLogout = () -> {
            cachedKeyHandles.clear();
            if (onLoggedOut != null) {
                onLoggedOut.run();
            }
        };
        try {
            this.sessionPool = new Pkcs11SessionPool(library, slotId, pinCopy, config.poolSize(), clearAndNotifyLogout);
        } finally {
            Arrays.fill(pinCopy, '\0');
            config.wipePin();
        }
        log.info("Registered PKCS#11 provider '{}' (library={}, wrapper={}, token='{}', slotId={}, poolSize={})",
                config.providerId(), config.libraryPath(), config.libraryWrapperPath(),
                initialTokenInfo.label(), slotId, config.poolSize());
    }

    public String getProviderId() { return config.providerId(); }
    public String getLibraryPath() { return config.libraryPath(); }
    public String getLibraryWrapperPath() { return config.libraryWrapperPath(); }
    public String getTokenLabel() { return initialTokenInfo.label(); }
    public long getSlotId() { return slotId; }
    public TokenInfo getTokenInfo() { return library.cGetTokenInfo(slotId); }

    public List<KeyMetadata> listKeys() {
        return sessionPool.withSession(objectStore::listPrivateKeys);
    }

    public List<String> listKeyLabels() {
        return listKeys().stream().map(KeyMetadata::keyLabel).distinct().toList();
    }

    /**
     * Introspects the HSM slot's live PKCS#11 mechanisms ({@code C_GetMechanismList} + {@code C_GetMechanismInfo})
     * against all registered {@link KeyPairStrategy} and {@link SignatureStrategy} implementations.
     */
    public ProviderCapabilities getCapabilities() {
        Map<Long, MechanismInfo> mechs = getSlotMechanisms();

        List<ProviderCapabilities.KeyAlgorithmCapability> keyCaps = new ArrayList<>();
        for (KeyPairStrategy ks : keyPairStrategies.all()) {
            long genMech = resolveKeyPairGenMechanism(ks, mechs);
            String mechName = Pkcs11Constants.mechanismName(genMech);
            MechanismInfo info = mechs.get(genMech);
            if (info == null) {
                keyCaps.add(new ProviderCapabilities.KeyAlgorithmCapability(
                        ks.keyAlgorithmName(), false, List.of(), 0L, 0L, mechName,
                        "HSM slot " + slotId + " does not advertise " + mechName));
            } else if (!info.supportsKeyPairGen()) {
                keyCaps.add(new ProviderCapabilities.KeyAlgorithmCapability(
                        ks.keyAlgorithmName(), false, List.of(), info.minKeySize(), info.maxKeySize(), mechName,
                        mechName + " does not report CKF_GENERATE_KEY_PAIR on slot " + slotId));
            } else {
                List<Integer> allowedSizes = ks.supportedKeySizes().stream()
                        .filter(size -> ks.supportsKeySize(info, size))
                        .toList();
                boolean supported = !allowedSizes.isEmpty();
                String unit = "ML-DSA".equals(ks.keyAlgorithmName()) ? "parameter sets" : "bits";
                String reason = supported
                        ? "Supported via " + mechName + " (" + allowedSizes + " " + unit + ")"
                        : "No supported key sizes fall within HSM range [" + info.minKeySize() + ".." + info.maxKeySize() + "]";
                keyCaps.add(new ProviderCapabilities.KeyAlgorithmCapability(
                        ks.keyAlgorithmName(), supported, allowedSizes, info.minKeySize(), info.maxKeySize(), mechName, reason));
            }
        }

        Map<String, List<String>> supportedByKeyType = new LinkedHashMap<>();
        List<ProviderCapabilities.SignatureAlgorithmCapability> sigCaps = new ArrayList<>();
        for (SignatureStrategy ss : signatureStrategies.all()) {
            for (String alg : ss.supportedAlgorithms()) {
                long reqMech = resolveSignatureMechanism(ss, alg, config.prehashInJvm(), mechs);
                String mechName = Pkcs11Constants.mechanismName(reqMech);
                MechanismInfo info = mechs.get(reqMech);
                boolean supported = info != null && info.supportsSign();
                String reason;
                if (info == null) {
                    reason = "HSM slot " + slotId + " does not advertise " + mechName;
                } else if (!info.supportsSign()) {
                    reason = mechName + " does not report CKF_SIGN on slot " + slotId;
                } else {
                    reason = "Supported via " + mechName + (config.prehashInJvm() ? " (JVM pre-hash)" : "");
                    supportedByKeyType.computeIfAbsent(ss.keyType(), k -> new ArrayList<>()).add(alg);
                }
                sigCaps.add(new ProviderCapabilities.SignatureAlgorithmCapability(
                        alg, ss.keyType(), supported, mechName, reason));
            }
        }

        Map<String, List<String>> immutableByType = new LinkedHashMap<>();
        supportedByKeyType.forEach((k, v) -> immutableByType.put(k, List.copyOf(v)));

        return new ProviderCapabilities(
                config.providerId(),
                true,
                "Live PKCS#11 capabilities queried from slot " + slotId + " (" + mechs.size() + " mechanisms)",
                List.copyOf(keyCaps),
                Collections.unmodifiableMap(immutableByType),
                List.copyOf(sigCaps)
        );
    }

    /**
     * Validates a user-selected key algorithm / key size / existing key label and signature algorithm
     * against this HSM slot's live {@code C_GetMechanismList} and {@code C_GetMechanismInfo} before signing.
     */
    public ProviderCapabilities.AlgorithmValidationResult checkAlgorithmSupport(
            String keyLabel,
            String keyAlgorithm,
            Integer keySize,
            String signatureAlgorithm) {
        ProviderCapabilities caps = getCapabilities();
        Map<Long, MechanismInfo> mechs = getSlotMechanisms();

        String resolvedKeyAlg = null;
        Integer resolvedKeySize = keySize;

        // 1. Only query the HSM token for key metadata when keyAlgorithm is NOT already supplied from DB
        if ((keyAlgorithm == null || keyAlgorithm.isBlank()) && keyLabel != null && !keyLabel.isBlank()) {
            String cleanLabel = keyLabel.trim();
            Optional<KeyMetadata> existingKey = listKeys().stream()
                    .filter(k -> cleanLabel.equals(k.keyLabel()))
                    .findFirst();
            if (existingKey.isPresent()) {
                resolvedKeyAlg = existingKey.get().keyAlgorithm();
                if (resolvedKeySize == null) {
                    resolvedKeySize = existingKey.get().keySizeBits();
                }
            }
        }

        // 2. Validate requested keyAlgorithm / keySize when supplied (or when key does not exist yet)
        if (resolvedKeyAlg == null && keyAlgorithm != null && !keyAlgorithm.isBlank()) {
            KeyPairStrategy ks;
            try {
                ks = keyPairStrategies.resolve(keyAlgorithm);
            } catch (IllegalArgumentException e) {
                return new ProviderCapabilities.AlgorithmValidationResult(
                        false, config.providerId(), keyAlgorithm.trim(), resolvedKeySize, signatureAlgorithm,
                        null, List.of(), e.getMessage());
            }
            resolvedKeyAlg = ks.keyAlgorithmName();
            long genMech = resolveKeyPairGenMechanism(ks, mechs);
            String genMechName = Pkcs11Constants.mechanismName(genMech);
            MechanismInfo genInfo = mechs.get(genMech);
            if (genInfo == null || !genInfo.supportsKeyPairGen()) {
                return new ProviderCapabilities.AlgorithmValidationResult(
                        false, config.providerId(), resolvedKeyAlg, resolvedKeySize, signatureAlgorithm,
                        genMechName, List.of(),
                        "Key algorithm '" + resolvedKeyAlg + "' is NOT supported on HSM device '"
                                + config.providerId() + "' (missing " + genMechName + " on slot " + slotId + ")");
            }
            if (resolvedKeySize != null) {
                if (!ks.supportedKeySizes().contains(resolvedKeySize) || !ks.supportsKeySize(genInfo, resolvedKeySize)) {
                    List<Integer> allowed = ks.supportedKeySizes().stream()
                            .filter(size -> ks.supportsKeySize(genInfo, size))
                            .toList();
                    return new ProviderCapabilities.AlgorithmValidationResult(
                            false, config.providerId(), resolvedKeyAlg, resolvedKeySize, signatureAlgorithm,
                            genMechName, caps.supportedSignatureAlgorithms().getOrDefault(resolvedKeyAlg, List.of()),
                            "Key size " + resolvedKeySize + " for " + resolvedKeyAlg
                                    + " is NOT supported on HSM device '" + config.providerId()
                                    + "' (supported: " + allowed + ")");
                }
            }
        }

        // 3. Validate signatureAlgorithm if provided
        if (signatureAlgorithm == null || signatureAlgorithm.isBlank()) {
            List<String> compatible = resolvedKeyAlg != null
                    ? caps.supportedSignatureAlgorithms().getOrDefault(resolvedKeyAlg, List.of())
                    : caps.signatureAlgorithms().stream()
                            .filter(ProviderCapabilities.SignatureAlgorithmCapability::supported)
                            .map(ProviderCapabilities.SignatureAlgorithmCapability::algorithm)
                            .toList();
            if (resolvedKeyAlg == null) {
                return new ProviderCapabilities.AlgorithmValidationResult(
                        false, config.providerId(), null, resolvedKeySize, null, null, compatible,
                        "Select a key algorithm or signing algorithm to verify support");
            }
            boolean hasAny = !compatible.isEmpty();
            return new ProviderCapabilities.AlgorithmValidationResult(
                    hasAny, config.providerId(), resolvedKeyAlg, resolvedKeySize, null,
                    null, compatible,
                    hasAny ? "Key algorithm '" + resolvedKeyAlg + "' is supported on device '" + config.providerId() + "'"
                           : "No signing algorithms are supported for " + resolvedKeyAlg + " on device '" + config.providerId() + "'");
        }

        String trimmedSig = signatureAlgorithm.trim();
        SignatureStrategy strategy;
        try {
            strategy = signatureStrategies.resolve(trimmedSig);
        } catch (IllegalArgumentException e) {
            List<String> compatible = resolvedKeyAlg != null
                    ? caps.supportedSignatureAlgorithms().getOrDefault(resolvedKeyAlg, List.of())
                    : List.of();
            return new ProviderCapabilities.AlgorithmValidationResult(
                    false, config.providerId(), resolvedKeyAlg, resolvedKeySize, trimmedSig, null, compatible,
                    e.getMessage());
        }

        String targetKeyType = resolvedKeyAlg != null ? resolvedKeyAlg : strategy.keyType();
        List<String> compatible = caps.supportedSignatureAlgorithms().getOrDefault(targetKeyType, List.of());
        long reqMech = resolveSignatureMechanism(strategy, trimmedSig, config.prehashInJvm(), mechs);
        String reqMechName = Pkcs11Constants.mechanismName(reqMech);

        if (resolvedKeyAlg != null && !strategy.keyType().equalsIgnoreCase(resolvedKeyAlg)) {
            return new ProviderCapabilities.AlgorithmValidationResult(
                    false, config.providerId(), resolvedKeyAlg, resolvedKeySize, trimmedSig, reqMechName, compatible,
                    "Signature algorithm '" + trimmedSig + "' requires a " + strategy.keyType()
                            + " key, but key/selection is " + resolvedKeyAlg + ". Compatible algorithms: " + compatible);
        }

        MechanismInfo mechInfo = mechs.get(reqMech);
        if (mechInfo == null || !mechInfo.supportsSign()) {
            return new ProviderCapabilities.AlgorithmValidationResult(
                    false, config.providerId(), targetKeyType, resolvedKeySize, trimmedSig, reqMechName, compatible,
                    "Signature algorithm '" + trimmedSig + "' requires PKCS#11 mechanism " + reqMechName
                            + ", which is NOT supported by HSM device '" + config.providerId()
                            + "' (slot " + slotId + "). Supported for " + targetKeyType + ": " + compatible);
        }

        return new ProviderCapabilities.AlgorithmValidationResult(
                true, config.providerId(), targetKeyType, resolvedKeySize, trimmedSig, reqMechName, compatible,
                "Supported on HSM device '" + config.providerId() + "' via " + reqMechName
                        + (mechInfo.isHardware() ? " (hardware)" : ""));
    }

    public SubjectPublicKeyInfo generateKeyPair(String keyLabel, String keyAlgorithm, int keySize) {
        String cleanLabel = requireNonBlank(keyLabel, "keyLabel");
        KeyPairStrategy strategy = keyPairStrategies.resolve(keyAlgorithm);
        long resolvedGenMech = assertKeyPairSupported(strategy, keySize);
        long cachedKeyType = (resolvedGenMech == Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN
                || resolvedGenMech == Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN_S64)
                ? Pkcs11Constants.CKK_UTIMACO_ML_DSA
                : strategy.pkcs11KeyType();
        return sessionPool.withRwSession(session -> {
            if (objectStore.findByClassAndLabel(session, Pkcs11Constants.CKO_PRIVATE_KEY, cleanLabel).isPresent()) {
                throw new IllegalArgumentException(
                        "Key label '" + cleanLabel + "' already exists on provider '" + config.providerId() + "'");
            }
            byte[] keyId = cleanLabel.getBytes(StandardCharsets.UTF_8);
            long[] pair = strategy.generate(library, session, cleanLabel, keyId, keySize, resolvedGenMech);
            cachedKeyHandles.put(cleanLabel, new CachedPrivateKey(pair[1], cachedKeyType));
            log.info("Generated {} ({}) keypair '{}' on provider '{}' via {} (pubHandle={}, privHandle={})",
                    strategy.keyAlgorithmName(), keySize, cleanLabel, config.providerId(),
                    Pkcs11Constants.mechanismName(resolvedGenMech), pair[0], pair[1]);
            return objectStore.extractSubjectPublicKeyInfo(session, pair[0]);
        });
    }

    public SubjectPublicKeyInfo getPublicKey(String keyLabel) {
        return sessionPool.withSession(session -> objectStore.readPublicKey(session, keyLabel, config.providerId()));
    }

    public String generateCsr(String keyLabel, String subjectDn, String keyAlgorithm, int keySize, boolean reuseExistingKey) {
        return generateCsr(keyLabel, subjectDn, keyAlgorithm, keySize, null, reuseExistingKey);
    }

    public String generateCsr(
            String keyLabel,
            String subjectDn,
            String keyAlgorithm,
            int keySize,
            String signatureAlgorithm,
            boolean reuseExistingKey) {
        String cleanLabel = requireNonBlank(keyLabel, "Key label");
        String cleanDn = requireNonBlank(subjectDn, "Subject DN");

        SubjectPublicKeyInfo spki;
        String resolvedSigAlg;

        if (reuseExistingKey) {
            spki = sessionPool.withSession(session -> {
                if (objectStore.findByClassAndLabel(session, Pkcs11Constants.CKO_PRIVATE_KEY, cleanLabel).isEmpty()) {
                    throw new IllegalArgumentException(
                            "Existing private key '" + cleanLabel + "' not found on provider '" + config.providerId() + "'");
                }
                return objectStore.readPublicKey(session, cleanLabel, config.providerId());
            });
            var spkiOid = spki.getAlgorithm().getAlgorithm();
            String existingKeyType;
            String defaultExistingSig = signatureAlgorithm;
            if (org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_ml_dsa_44.equals(spkiOid)) {
                existingKeyType = "ML-DSA";
                if (defaultExistingSig == null || defaultExistingSig.isBlank()) defaultExistingSig = "ML-DSA-44";
            } else if (org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_ml_dsa_65.equals(spkiOid)) {
                existingKeyType = "ML-DSA";
                if (defaultExistingSig == null || defaultExistingSig.isBlank()) defaultExistingSig = "ML-DSA-65";
            } else if (org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_ml_dsa_87.equals(spkiOid)) {
                existingKeyType = "ML-DSA";
                if (defaultExistingSig == null || defaultExistingSig.isBlank()) defaultExistingSig = "ML-DSA-87";
            } else if (X9ObjectIdentifiers.id_ecPublicKey.equals(spkiOid)) {
                existingKeyType = "EC";
            } else {
                existingKeyType = "RSA";
            }
            resolvedSigAlg = resolveAndVerifyCsrSignatureAlgorithm(existingKeyType, defaultExistingSig);
        } else {
            KeyPairStrategy strategy = keyPairStrategies.resolve(keyAlgorithm);
            assertKeyPairSupported(strategy, keySize);
            // For ML-DSA, auto-match the exact parameter set variant (ML-DSA-44/65/87) when signatureAlgorithm is blank
            String effectiveSig = signatureAlgorithm;
            if ((effectiveSig == null || effectiveSig.isBlank()) && "ML-DSA".equals(strategy.keyAlgorithmName())) {
                effectiveSig = "ML-DSA-" + keySize;
            }
            // Validate CSR signing algorithm BEFORE generating the keypair so we never leave an orphan key
            resolvedSigAlg = resolveAndVerifyCsrSignatureAlgorithm(strategy.keyAlgorithmName(), effectiveSig);
            spki = generateKeyPair(cleanLabel, strategy.keyAlgorithmName(), keySize);
        }

        return Pkcs11CsrGenerator.generatePem(cleanDn, spki, createContentSigner(cleanLabel, resolvedSigAlg));
    }

    public void importCertificate(String keyLabel, X509CertificateHolder certHolder) {
        if (keyLabel == null || keyLabel.isBlank() || certHolder == null) {
            throw new IllegalArgumentException("keyLabel and certificate are required");
        }
        String cleanLabel = keyLabel.trim();

        sessionPool.withRwSession(session -> {
            if (objectStore.findByClassAndLabel(session, Pkcs11Constants.CKO_PRIVATE_KEY, cleanLabel).isEmpty()) {
                throw new IllegalArgumentException(
                        "Private key '" + cleanLabel + "' not found on provider '" + config.providerId() + "'");
            }

            Optional<Long> existingPub = objectStore.findByClassAndLabel(session, Pkcs11Constants.CKO_PUBLIC_KEY, cleanLabel);
            if (existingPub.isPresent()) {
                verifyMatchingPublicKey(objectStore.extractSubjectPublicKeyInfo(session, existingPub.get()), certHolder, cleanLabel);
            }

            try {
                List<Pkcs11Attribute> template = List.of(
                        Pkcs11Attribute.ofUlong(Pkcs11Constants.CKA_CLASS, Pkcs11Constants.CKO_CERTIFICATE),
                        Pkcs11Attribute.ofUlong(Pkcs11Constants.CKA_CERTIFICATE_TYPE, Pkcs11Constants.CKC_X_509),
                        Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_TOKEN, true),
                        Pkcs11Attribute.ofBool(Pkcs11Constants.CKA_PRIVATE, false),
                        Pkcs11Attribute.ofString(Pkcs11Constants.CKA_LABEL, cleanLabel),
                        Pkcs11Attribute.ofBytes(Pkcs11Constants.CKA_ID, cleanLabel.getBytes(StandardCharsets.UTF_8)),
                        Pkcs11Attribute.ofBytes(Pkcs11Constants.CKA_SUBJECT, certHolder.getSubject().getEncoded()),
                        Pkcs11Attribute.ofBytes(Pkcs11Constants.CKA_VALUE, certHolder.getEncoded())
                );
                long handle = library.cCreateObject(session, template);
                log.info("Stored X.509 certificate (serial={}, objHandle={}) in token '{}' under keyLabel='{}'",
                        certHolder.getSerialNumber().toString(16), handle, initialTokenInfo.label(), cleanLabel);
                return handle;
            } catch (Pkcs11Exception e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalStateException("Failed to encode X.509 certificate for token import", e);
            }
        });
    }

    public byte[] sign(String keyLabel, String signatureAlgorithm, byte[] data) {
        return sign(keyLabel, signatureAlgorithm, data, null);
    }

    public byte[] sign(String keyLabel, String signatureAlgorithm, byte[] data, Boolean prehashInJvmOverride) {
        String cleanLabel = requireNonBlank(keyLabel, "keyLabel");
        String resolvedAlg = requireNonBlank(signatureAlgorithm, "signatureAlgorithm");
        boolean effectivePrehash = prehashInJvmOverride != null ? prehashInJvmOverride : config.prehashInJvm();
        SignatureStrategy strategy = signatureStrategies.resolve(resolvedAlg);
        long resolvedSignMech = assertSignatureMechanismSupported(strategy, resolvedAlg, effectivePrehash);

        return sessionPool.withSession(session -> {
            CachedPrivateKey cached = cachedKeyHandles.get(cleanLabel);
            if (cached != null) {
                validateCachedKeyType(cached.pkcs11KeyType(), strategy, resolvedAlg, cleanLabel);
                try {
                    return strategy.sign(library, session, cached.handle(), resolvedAlg, data, effectivePrehash, resolvedSignMech);
                } catch (Pkcs11Exception e) {
                    if (e.getErrorCode() == Pkcs11Constants.CKR_OBJECT_HANDLE_INVALID
                            || e.getErrorCode() == Pkcs11Constants.CKR_KEY_HANDLE_INVALID) {
                        cachedKeyHandles.remove(cleanLabel);
                    } else {
                        throw e;
                    }
                }
            }
            CachedPrivateKey resolved = resolveAndCachePrivateKey(session, cleanLabel);
            validateCachedKeyType(resolved.pkcs11KeyType(), strategy, resolvedAlg, cleanLabel);
            return strategy.sign(library, session, resolved.handle(), resolvedAlg, data, effectivePrehash, resolvedSignMech);
        });
    }

    private CachedPrivateKey resolveAndCachePrivateKey(long session, String cleanLabel) {
        long keyHandle = objectStore.findByClassAndLabel(session, Pkcs11Constants.CKO_PRIVATE_KEY, cleanLabel)
                .orElseThrow(() -> new IllegalStateException(
                        "Private key '" + cleanLabel + "' not found on provider '" + config.providerId() + "'"));
        long actualKeyType = library.cGetAttributeUlong(session, keyHandle, Pkcs11Constants.CKA_KEY_TYPE);
        CachedPrivateKey entry = new CachedPrivateKey(keyHandle, actualKeyType);
        cachedKeyHandles.put(cleanLabel, entry);
        return entry;
    }

    private void validateCachedKeyType(
            long actualKeyType,
            SignatureStrategy strategy,
            String resolvedAlg,
            String cleanLabel) {
        boolean matches = actualKeyType == strategy.pkcs11KeyType()
                || (strategy.pkcs11KeyType() == Pkcs11Constants.CKK_ML_DSA
                        && actualKeyType == Pkcs11Constants.CKK_UTIMACO_ML_DSA);
        if (!matches) {
            throw new IllegalArgumentException(
                    "Cannot sign with algorithm '" + resolvedAlg + "' (requires " + strategy.keyType()
                            + " key): HSM private key '" + cleanLabel + "' on provider '" + config.providerId()
                            + "' has key type " + Pkcs11Constants.keyTypeName(actualKeyType));
        }
    }

    public Pkcs11ContentSigner createContentSigner(String keyLabel, String signatureAlgorithm) {
        return new Pkcs11ContentSigner(this, keyLabel, signatureAlgorithm);
    }

    @Override
    public void close() {
        cachedMechanisms = null;
        cachedKeyHandles.clear();
        try {
            sessionPool.close();
        } finally {
            if (onCloseCallback != null) {
                onCloseCallback.run();
            }
        }
    }

    private Map<Long, MechanismInfo> getSlotMechanisms() {
        Map<Long, MechanismInfo> cached = this.cachedMechanisms;
        if (cached != null) {
            return cached;
        }
        long[] codes = library.cGetMechanismList(slotId);
        Map<Long, MechanismInfo> loaded = new HashMap<>();
        List<String> vendorMechs = new ArrayList<>();
        List<String> allHexCodes = new ArrayList<>();
        if (codes != null) {
            for (long code : codes) {
                allHexCodes.add(String.format("0x%08x", code));
                try {
                    MechanismInfo info = library.cGetMechanismInfo(slotId, code);
                    loaded.put(code, info);
                    if ((code & 0x80000000L) != 0L) {
                        vendorMechs.add(String.format("0x%08x(min=%d,max=%d,flags=0x%x,keygen=%s,sign=%s)",
                                code, info.minKeySize(), info.maxKeySize(), info.flags(),
                                info.supportsKeyPairGen(), info.supportsSign()));
                    }
                } catch (RuntimeException e) {
                    log.debug("C_GetMechanismInfo failed for {} on slot {}: {}",
                            Pkcs11Constants.mechanismName(code), slotId, e.getMessage());
                }
            }
        }
        // Actively probe PQC / Utimaco Quantum Protect VDM mechanisms that some HSM libraries
        // (e.g. Utimaco R3 v6 + a5 ML) support dynamically without listing in C_GetMechanismList.
        long[] pqcProbeCodes = {
                Pkcs11Constants.CKM_ML_DSA_KEY_PAIR_GEN,
                Pkcs11Constants.CKM_ML_DSA,
                Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN,
                Pkcs11Constants.CKM_UTIMACO_ML_DSA_KEY_PAIR_GEN_S64,
                Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN,
                Pkcs11Constants.CKM_UTIMACO_ML_DSA_SIGN_S64
        };
        List<String> probedPqc = new ArrayList<>();
        List<String> probedPqcErrors = new ArrayList<>();
        for (long probeCode : pqcProbeCodes) {
            if (!loaded.containsKey(probeCode)) {
                try {
                    MechanismInfo info = library.cGetMechanismInfo(slotId, probeCode);
                    if (info != null && (info.supportsKeyPairGen() || info.supportsSign() || info.flags() != 0L)) {
                        loaded.put(probeCode, info);
                        probedPqc.add(String.format("%s(min=%d,max=%d,flags=0x%x,keygen=%s,sign=%s)",
                                Pkcs11Constants.mechanismName(probeCode), info.minKeySize(), info.maxKeySize(),
                                info.flags(), info.supportsKeyPairGen(), info.supportsSign()));
                    } else {
                        probedPqcErrors.add(Pkcs11Constants.mechanismName(probeCode) + "=flags:0");
                    }
                } catch (RuntimeException e) {
                    probedPqcErrors.add(Pkcs11Constants.mechanismName(probeCode) + "=" + e.getMessage());
                }
            }
        }
        log.info("HSM provider '{}' slot {} advertised {} PKCS#11 mechanisms: {}",
                config.providerId(), slotId, allHexCodes.size(), allHexCodes);
        if (!vendorMechs.isEmpty()) {
            log.info("HSM provider '{}' slot {} vendor-defined (0x8000xxxx) mechanisms ({}): {}",
                    config.providerId(), slotId, vendorMechs.size(), vendorMechs);
        }
        if (!probedPqc.isEmpty()) {
            log.info("HSM provider '{}' slot {} probed PQC mechanisms ({}): {}",
                    config.providerId(), slotId, probedPqc.size(), probedPqc);
        }
        if (!probedPqcErrors.isEmpty()) {
            log.info("HSM provider '{}' slot {} PQC probe misses: {}",
                    config.providerId(), slotId, probedPqcErrors);
        }
        // Functional probe (vendor/library agnostic): some HSM libraries accept vendor-defined mechanisms in
        // C_GenerateKeyPair / C_Sign while hiding them from C_GetMechanismList / C_GetMechanismInfo.
        // When a strategy has no advertised mechanism, try each candidate with a throw-away session key.
        probeFunctionalMechanisms(loaded);
        Map<Long, MechanismInfo> unmodifiable = Collections.unmodifiableMap(loaded);
        this.cachedMechanisms = unmodifiable;
        return unmodifiable;
    }

    private void probeFunctionalMechanisms(Map<Long, MechanismInfo> loaded) {
        for (KeyPairStrategy ks : keyPairStrategies.all()) {
            List<Long> genCandidates = new ArrayList<>();
            genCandidates.add(ks.keyPairGenMechanism());
            genCandidates.addAll(ks.alternateKeyPairGenMechanisms());
            boolean alreadySupported = genCandidates.stream().anyMatch(m -> {
                MechanismInfo i = loaded.get(m);
                return i != null && i.supportsKeyPairGen();
            });
            if (alreadySupported || ks.alternateKeyPairGenMechanisms().isEmpty()) {
                continue;
            }
            int probeSize = ks.supportedKeySizes().get(0);
            long session;
            try {
                session = library.cOpenSession(slotId, Pkcs11Constants.CKF_RW_SESSION | Pkcs11Constants.CKF_SERIAL_SESSION);
            } catch (RuntimeException e) {
                log.info("HSM provider '{}' slot {} functional probe skipped for {}: cannot open session ({})",
                        config.providerId(), slotId, ks.keyAlgorithmName(), e.getMessage());
                continue;
            }
            try {
                for (long genMech : genCandidates) {
                    long[] pair;
                    try {
                        pair = ks.generateEphemeral(library, session, probeSize, genMech);
                    } catch (RuntimeException e) {
                        log.info("HSM provider '{}' slot {} functional probe {} via {} failed: {}",
                                config.providerId(), slotId, ks.keyAlgorithmName(),
                                Pkcs11Constants.mechanismName(genMech), e.getMessage());
                        continue;
                    }
                    if (pair == null || pair.length < 2) {
                        break;
                    }
                    loaded.put(genMech, new MechanismInfo(genMech, 0L, 0L,
                            Pkcs11Constants.CKF_HW | Pkcs11Constants.CKF_GENERATE_KEY_PAIR));
                    log.info("HSM provider '{}' slot {} functional probe: {} keygen accepted via {}",
                            config.providerId(), slotId, ks.keyAlgorithmName(), Pkcs11Constants.mechanismName(genMech));
                    probeSignMechanisms(loaded, ks, session, pair[1]);
                    break;
                }
            } finally {
                try {
                    library.cCloseSession(session); // destroys the ephemeral session keys
                } catch (RuntimeException ignored) {
                    // best effort
                }
            }
        }
    }

    private void probeSignMechanisms(Map<Long, MechanismInfo> loaded, KeyPairStrategy ks, long session, long privHandle) {
        byte[] probeData = new byte[]{0x01, 0x02, 0x03, 0x04};
        for (SignatureStrategy ss : signatureStrategies.all()) {
            if (!ss.keyType().equalsIgnoreCase(ks.keyAlgorithmName())) {
                continue;
            }
            for (String alg : ss.supportedAlgorithms()) {
                List<Long> signCandidates = new ArrayList<>();
                signCandidates.add(ss.requiredMechanism(alg, false));
                signCandidates.addAll(ss.alternateMechanisms(alg, false));
                boolean advertised = signCandidates.stream().anyMatch(m -> {
                    MechanismInfo i = loaded.get(m);
                    return i != null && i.supportsSign();
                });
                if (advertised) {
                    continue;
                }
                for (long signMech : signCandidates) {
                    try {
                        ss.sign(library, session, privHandle, alg, probeData, false, signMech);
                        loaded.put(signMech, new MechanismInfo(signMech, 0L, 0L,
                                Pkcs11Constants.CKF_HW | Pkcs11Constants.CKF_SIGN));
                        log.info("HSM provider '{}' slot {} functional probe: {} sign accepted via {}",
                                config.providerId(), slotId, alg, Pkcs11Constants.mechanismName(signMech));
                        break;
                    } catch (RuntimeException e) {
                        log.info("HSM provider '{}' slot {} functional probe: {} sign via {} failed: {}",
                                config.providerId(), slotId, alg, Pkcs11Constants.mechanismName(signMech), e.getMessage());
                    }
                }
            }
        }
    }

    private static long resolveKeyPairGenMechanism(KeyPairStrategy strategy, Map<Long, MechanismInfo> mechs) {
        long primary = strategy.keyPairGenMechanism();
        MechanismInfo primaryInfo = mechs.get(primary);
        if (primaryInfo != null && primaryInfo.supportsKeyPairGen()) {
            return primary;
        }
        for (long alt : strategy.alternateKeyPairGenMechanisms()) {
            MechanismInfo altInfo = mechs.get(alt);
            if (altInfo != null && altInfo.supportsKeyPairGen()) {
                return alt;
            }
        }
        return primary;
    }

    private static long resolveSignatureMechanism(
            SignatureStrategy strategy,
            String signatureAlgorithm,
            boolean prehashInJvm,
            Map<Long, MechanismInfo> mechs) {
        long primary = strategy.requiredMechanism(signatureAlgorithm, prehashInJvm);
        MechanismInfo primaryInfo = mechs.get(primary);
        if (primaryInfo != null && primaryInfo.supportsSign()) {
            return primary;
        }
        for (long alt : strategy.alternateMechanisms(signatureAlgorithm, prehashInJvm)) {
            MechanismInfo altInfo = mechs.get(alt);
            if (altInfo != null && altInfo.supportsSign()) {
                return alt;
            }
        }
        return primary;
    }

    private long assertKeyPairSupported(KeyPairStrategy strategy, int keySize) {
        Map<Long, MechanismInfo> mechs = getSlotMechanisms();
        long genMech = resolveKeyPairGenMechanism(strategy, mechs);
        String mechName = Pkcs11Constants.mechanismName(genMech);
        MechanismInfo info = mechs.get(genMech);
        if (info == null || !info.supportsKeyPairGen()) {
            throw new IllegalArgumentException(
                    "Key algorithm '" + strategy.keyAlgorithmName() + "' is not supported by HSM provider '"
                            + config.providerId() + "' (slot " + slotId + " lacks " + mechName + ")");
        }
        if (!strategy.supportedKeySizes().contains(keySize) || !strategy.supportsKeySize(info, keySize)) {
            List<Integer> allowed = strategy.supportedKeySizes().stream()
                    .filter(size -> strategy.supportsKeySize(info, size))
                    .toList();
            throw new IllegalArgumentException(
                    "Key size " + keySize + " for " + strategy.keyAlgorithmName()
                            + " is not supported by HSM provider '" + config.providerId()
                            + "' (supported: " + allowed + ")");
        }
        return genMech;
    }

    private long assertSignatureMechanismSupported(SignatureStrategy strategy, String signatureAlgorithm) {
        return assertSignatureMechanismSupported(strategy, signatureAlgorithm, config.prehashInJvm());
    }

    private long assertSignatureMechanismSupported(SignatureStrategy strategy, String signatureAlgorithm, boolean prehashInJvm) {
        Map<Long, MechanismInfo> mechs = getSlotMechanisms();
        long reqMech = resolveSignatureMechanism(strategy, signatureAlgorithm, prehashInJvm, mechs);
        String mechName = Pkcs11Constants.mechanismName(reqMech);
        MechanismInfo info = mechs.get(reqMech);
        if (info == null || !info.supportsSign()) {
            throw new IllegalArgumentException(
                    "Signature algorithm '" + signatureAlgorithm + "' is not supported by HSM provider '"
                            + config.providerId() + "' (slot " + slotId + " lacks signing mechanism " + mechName + ")");
        }
        return reqMech;
    }

    private String resolveAndVerifyCsrSignatureAlgorithm(String keyType, String requestedSigAlg) {
        ProviderCapabilities caps = getCapabilities();
        List<String> supportedForType = caps.supportedSignatureAlgorithms().getOrDefault(keyType, List.of());
        if (requestedSigAlg == null || requestedSigAlg.isBlank()) {
            if (supportedForType.isEmpty()) {
                throw new IllegalArgumentException(
                        "No supported signing mechanisms found for " + keyType
                                + " keys on HSM provider '" + config.providerId() + "' (slot " + slotId + ")");
            }
            return supportedForType.get(0);
        }
        String trimmed = requestedSigAlg.trim();
        SignatureStrategy strategy = signatureStrategies.resolve(trimmed);
        if (!strategy.keyType().equalsIgnoreCase(keyType)) {
            throw new IllegalArgumentException(
                    "Signature algorithm '" + trimmed + "' requires a " + strategy.keyType()
                            + " key, but target key is " + keyType + ". Supported: " + supportedForType);
        }
        assertSignatureMechanismSupported(strategy, trimmed);
        return trimmed;
    }

    private static void verifyMatchingPublicKey(
            SubjectPublicKeyInfo tokenSpki,
            X509CertificateHolder certHolder,
            String keyLabel) {
        try {
            if (!Arrays.equals(tokenSpki.getEncoded(), certHolder.getSubjectPublicKeyInfo().getEncoded())) {
                throw new IllegalArgumentException(
                        "Imported certificate public key does not match private key '" + keyLabel + "'");
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Failed comparing certificate public key", e);
        }
    }

    private static TokenResolution resolveSlot(Pkcs11LibraryPort library, Pkcs11ProviderConfig config) {
        if (config.slotId() != null) {
            return new TokenResolution(config.slotId(), library.cGetTokenInfo(config.slotId()));
        }
        long[] slots = library.cGetSlotList(true);
        if (slots == null || slots.length == 0) {
            throw new IllegalStateException("No PKCS#11 tokens present for library " + config.libraryPath());
        }
        if (config.tokenLabel() != null && !config.tokenLabel().isBlank()) {
            String target = config.tokenLabel().trim();
            for (long slot : slots) {
                TokenInfo info = library.cGetTokenInfo(slot);
                if (target.equals(info.label().trim())) {
                    return new TokenResolution(slot, info);
                }
            }
            throw new IllegalStateException(
                    "No PKCS#11 token found with label '" + target + "' in library " + config.libraryPath());
        }
        int idx = config.slotListIndex();
        if (idx < 0 || idx >= slots.length) {
            throw new IllegalStateException(
                    "slotListIndex=" + idx + " out of range for library " + config.libraryPath()
                            + " (" + slots.length + " token slots found)");
        }
        long chosen = slots[idx];
        return new TokenResolution(chosen, library.cGetTokenInfo(chosen));
    }

    private static String requireNonBlank(String value, String label) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(label + " must not be blank");
        }
        return value.trim();
    }

    private record TokenResolution(long slotId, TokenInfo tokenInfo) {}
    private record CachedPrivateKey(long handle, long pkcs11KeyType) {}
}

