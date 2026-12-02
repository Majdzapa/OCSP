package lu.incert.ocsp.signing.hsm;

import lu.incert.ocsp.signing.port.ActivatableCryptoProvider;
import lu.incert.ocsp.signing.port.CryptoProviderPort;
import lu.incert.ocsp.signing.port.DeviceActivationState;
import lu.incert.ocsp.signing.port.DeviceLockedException;
import lu.incert.ocsp.signing.port.ProviderCapabilities;
import lu.incert.ocsp.signing.port.ProviderDeviceInfo;
import lu.incert.ocsp.signing.provider.PkcsProviders;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.operator.ContentSigner;

import java.io.OutputStream;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Multi-device {@link OcspSigner} delegating cryptographic operations to {@link PkcsProviders}
 * and CA-specific certificate matching to {@link CaSignerMatcher}.
 */
@Slf4j
public class MultiProviderOcspSigner implements OcspSigner {

    private final PkcsProviders pkcsProviders;
    private final ObservationRegistry observationRegistry;
    private volatile String activeProviderId;
    private volatile String activeKeyLabel;

    private final AtomicReference<DefaultSignerState> stateRef = new AtomicReference<>();
    private final List<CaSignerMatcher.MatchedSigner<ProviderKeyRef>> registeredSigners = new CopyOnWriteArrayList<>();

    public MultiProviderOcspSigner(PkcsProviders pkcsProviders, String defaultKeyLabel) {
        this(pkcsProviders, defaultKeyLabel, ObservationRegistry.NOOP);
    }

    public MultiProviderOcspSigner(
            PkcsProviders pkcsProviders,
            String defaultKeyLabel,
            ObservationRegistry observationRegistry) {
        this.pkcsProviders = pkcsProviders;
        this.observationRegistry = observationRegistry != null ? observationRegistry : ObservationRegistry.NOOP;
        this.activeProviderId = pkcsProviders.getDefaultProviderId();
        this.activeKeyLabel = defaultKeyLabel != null && !defaultKeyLabel.isBlank()
                ? defaultKeyLabel.trim()
                : "ocsp-signing-key";
    }

    @Override
    public ContentSigner createContentSigner() {
        DefaultSignerState state = requireState();
        return pkcsProviders.getProvider(state.target().providerId())
                .createContentSigner(state.target().keyLabel(), state.algorithm());
    }

    @Override
    public X509CertificateHolder[] getSignerChain() {
        return requireState().chain();
    }

    @Override
    public long signingCertDaysUntilExpiry() {
        DefaultSignerState state = stateRef.get();
        if (state == null || registeredSigners.isEmpty()) {
            return -1;
        }
        return ChronoUnit.DAYS.between(Instant.now(), state.notAfter());
    }

    @Override
    public String type() {
        if (pkcsProviders.listProviderIds().isEmpty()) {
            return "PKCS11J";
        }
        return pkcsProviders.getDefaultProvider().providerType();
    }

    @Override
    public String getDefaultProviderId() {
        return pkcsProviders.getDefaultProviderId();
    }

    @Override
    public List<ProviderDeviceInfo> listProviders() {
        return pkcsProviders.listProviders();
    }

    @Override
    public String getActiveKeyLabel() {
        return activeKeyLabel;
    }

    public String getActiveProviderId() {
        return activeProviderId;
    }

    @Override
    public List<String> listKeyLabels() {
        if (pkcsProviders.listProviderIds().isEmpty()) {
            return List.of();
        }
        try {
            return pkcsProviders.getDefaultProvider().listKeyLabels();
        } catch (DeviceLockedException e) {
            return List.of();
        }
    }

    @Override
    public List<String> listKeyLabels(String providerId) {
        return pkcsProviders.getProvider(providerId).listKeyLabels();
    }

    @Override
    public Map<String, String> getKeyAlgorithms() {
        Map<String, String> merged = new LinkedHashMap<>();
        for (ProviderDeviceInfo info : pkcsProviders.listProviders()) {
            if (info.keyAlgorithms() != null) {
                merged.putAll(info.keyAlgorithms());
            }
        }
        return merged;
    }

    @Override
    public String generateCsr(
            String providerId,
            String keyLabel,
            String subjectDn,
            String keyAlgorithm,
            int keySize,
            boolean reuseExistingKey) {
        return generateCsr(providerId, keyLabel, subjectDn, keyAlgorithm, keySize, null, reuseExistingKey);
    }

    @Override
    public String generateCsr(
            String providerId,
            String keyLabel,
            String subjectDn,
            String keyAlgorithm,
            int keySize,
            String signatureAlgorithm,
            boolean reuseExistingKey) {
        return pkcsProviders.getProvider(providerId)
                .generateCsr(keyLabel, subjectDn, keyAlgorithm, keySize, signatureAlgorithm, reuseExistingKey);
    }

    @Override
    public ProviderCapabilities getProviderCapabilities(String providerId) {
        return pkcsProviders.getProvider(providerId).getCapabilities();
    }

    @Override
    public ProviderCapabilities.AlgorithmValidationResult checkAlgorithmSupport(
            String providerId,
            String keyLabel,
            String keyAlgorithm,
            Integer keySize,
            String signatureAlgorithm) {
        return pkcsProviders.getProvider(providerId)
                .checkAlgorithmSupport(keyLabel, keyAlgorithm, keySize, signatureAlgorithm);
    }

    @Override
    public void importCertificateToToken(String providerId, String keyLabel, X509CertificateHolder certificate) {
        if (keyLabel == null || keyLabel.isBlank() || certificate == null) {
            return;
        }
        pkcsProviders.getProvider(providerId).importCertificate(keyLabel.trim(), certificate);
    }

    @Override
    public synchronized void updateActiveCertificate(
            String providerId,
            String keyLabel,
            X509CertificateHolder certificate,
            String signatureAlgorithm) {
        CryptoProviderPort provider = pkcsProviders.getProvider(providerId);
        String resolvedProviderId = provider.providerId();
        if (keyLabel != null && !keyLabel.isBlank()) {
            this.activeKeyLabel = keyLabel.trim();
        }
        this.activeProviderId = resolvedProviderId;

        if (certificate == null) {
            log.warn("No X.509 certificate passed to updateActiveCertificate for provider='{}', keyLabel='{}'",
                    resolvedProviderId, this.activeKeyLabel);
            return;
        }
        String algorithm = (signatureAlgorithm != null && !signatureAlgorithm.isBlank())
                ? signatureAlgorithm.trim()
                : CaSignerMatcher.detectSignatureAlgorithm(certificate);

        stateRef.set(new DefaultSignerState(
                new ProviderKeyRef(resolvedProviderId, this.activeKeyLabel),
                new X509CertificateHolder[]{certificate},
                algorithm,
                certificate.getNotAfter().toInstant()
        ));
        log.info("Active signing certificate updated: provider={} keyLabel={} algorithm={} notAfter={}",
                resolvedProviderId, this.activeKeyLabel, algorithm, certificate.getNotAfter());
    }

    @Override
    public synchronized void syncRegisteredSigners(List<RegisteredSigner> signers) {
        if (signers == null) {
            return;
        }
        List<CaSignerMatcher.MatchedSigner<ProviderKeyRef>> updated = new ArrayList<>();
        Instant now = Instant.now();
        for (RegisteredSigner rs : signers) {
            try {
                X509CertificateHolder holder = rs.certificate();
                if (holder == null || now.isAfter(holder.getNotAfter().toInstant())) {
                    continue;
                }
                List<String> candidateIds = new ArrayList<>();
                if (rs.providerIds() != null && !rs.providerIds().isEmpty()) {
                    for (String pid : rs.providerIds()) {
                        try {
                            candidateIds.add(pkcsProviders.getProvider(pid).providerId());
                        } catch (Exception ignored) {}
                    }
                }
                if (candidateIds.isEmpty()) {
                    CryptoProviderPort port = pkcsProviders.getProvider(rs.providerId());
                    candidateIds.add(port.providerId());
                }
                updated.add(CaSignerMatcher.MatchedSigner.of(
                        new ProviderKeyRef(candidateIds.get(0), List.copyOf(candidateIds), rs.keyLabel(), rs.prehashInJvm()),
                        holder,
                        rs.signatureAlgorithm(),
                        rs.preferred()));
            } catch (Exception e) {
                log.warn("Failed registering signer (provider='{}', keyLabel='{}'): {}",
                        rs.providerId(), rs.keyLabel(), e.getMessage());
            }
        }
        registeredSigners.clear();
        registeredSigners.addAll(updated);
        log.info("Synchronized {} non-expired signing certificate(s) across PkcsProviders {}",
                registeredSigners.size(), pkcsProviders.listProviderIds());
    }

    @Override
    public SigningSelection selectSigner(CertificateID certId) throws Exception {
        if (registeredSigners.isEmpty()) {
            throw new SignerNotConfiguredException(
                    "No active signing certificate is configured (activate one under Signers / Signing Certificates)");
        }
        if (certId != null) {
            Observation selectObs = Observation.createNotStarted("ocsp.signer.select", observationRegistry).start();
            try (Observation.Scope ignored = selectObs.openScope()) {
                List<CaSignerMatcher.MatchedSigner<ProviderKeyRef>> unlockedCandidates = registeredSigners.stream()
                        .filter(s -> isAnyProviderUnlocked(s.target()))
                        .toList();
                java.util.Optional<CaSignerMatcher.MatchedSigner<ProviderKeyRef>> selectedOpt =
                        CaSignerMatcher.selectBest(unlockedCandidates, certId);
                if (selectedOpt.isEmpty()) {
                    selectedOpt = CaSignerMatcher.selectBest(registeredSigners, certId);
                }
                CaSignerMatcher.MatchedSigner<ProviderKeyRef> selected = selectedOpt
                        .orElseThrow(() -> new UnauthorizedIssuerException(
                                "No active OCSP signing certificate is authorized for the requested Issuing CA (RFC 6960 §4.2.2.2)"));
                ProviderKeyRef ref = selected.target();
                CryptoProviderPort provider = resolveFailoverProvider(ref);
                selectObs.lowCardinalityKeyValue("ocsp.signer.provider_id", provider.providerId())
                        .lowCardinalityKeyValue("ocsp.signer.algorithm", selected.algorithm())
                        .lowCardinalityKeyValue("ocsp.signer.prehash_in_jvm", String.valueOf(ref.prehashInJvm()))
                        .highCardinalityKeyValue("ocsp.signer.key_label", ref.keyLabel());

                ContentSigner delegate = provider.createContentSigner(
                        ref.keyLabel(), selected.algorithm(), ref.prehashInJvm());
                ContentSigner observedSigner = observeContentSigner(
                        delegate, provider.providerId(), ref.keyLabel(), selected.algorithm(), ref.prehashInJvm());
                byte[][] sha1Hashes = CaSignerMatcher.computeSha1IssuerHashes(selected);
                return new SigningSelection(selected.chain(), observedSigner, sha1Hashes[0], sha1Hashes[1]);
            } catch (Exception e) {
                selectObs.error(e);
                throw e;
            } finally {
                selectObs.stop();
            }
        }

        DefaultSignerState fallback = requireState();
        CryptoProviderPort provider = resolveFailoverProvider(fallback.target());
        ContentSigner delegate = provider.createContentSigner(fallback.target().keyLabel(), fallback.algorithm());
        ContentSigner observedSigner = observeContentSigner(
                delegate, provider.providerId(), fallback.target().keyLabel(), fallback.algorithm(), fallback.target().prehashInJvm());
        return new SigningSelection(fallback.chain(), observedSigner);
    }

    private ContentSigner observeContentSigner(
            ContentSigner delegate,
            String providerId,
            String keyLabel,
            String algorithm,
            boolean prehashInJvm) {
        return new ContentSigner() {
            @Override
            public AlgorithmIdentifier getAlgorithmIdentifier() {
                return delegate.getAlgorithmIdentifier();
            }

            @Override
            public OutputStream getOutputStream() {
                return delegate.getOutputStream();
            }

            @Override
            public byte[] getSignature() {
                Observation signObs = Observation.createNotStarted("ocsp.hsm.sign", observationRegistry)
                        .lowCardinalityKeyValue("ocsp.signer.provider_id", providerId)
                        .lowCardinalityKeyValue("ocsp.signer.algorithm", algorithm)
                        .lowCardinalityKeyValue("ocsp.signer.prehash_in_jvm", String.valueOf(prehashInJvm))
                        .highCardinalityKeyValue("ocsp.signer.key_label", keyLabel)
                        .start();
                try (Observation.Scope ignored = signObs.openScope()) {
                    byte[] sig = delegate.getSignature();
                    signObs.highCardinalityKeyValue("ocsp.signature.bytes", String.valueOf(sig != null ? sig.length : 0));
                    return sig;
                } catch (RuntimeException e) {
                    signObs.error(e);
                    throw e;
                } finally {
                    signObs.stop();
                }
            }
        };
    }

    private boolean isAnyProviderUnlocked(ProviderKeyRef ref) {
        List<String> candidates = (ref.providerIds() != null && !ref.providerIds().isEmpty())
                ? ref.providerIds()
                : List.of(ref.providerId());
        for (String pid : candidates) {
            try {
                CryptoProviderPort port = pkcsProviders.getProvider(pid);
                if (port instanceof ActivatableCryptoProvider act) {
                    if (act.activationState() == DeviceActivationState.ACTIVE) {
                        return true;
                    }
                } else if (port.getDeviceInfo().healthy()) {
                    return true;
                }
            } catch (Exception ignored) {}
        }
        return false;
    }

    /**
     * Picks the first unlocked/healthy HSM Vslot from the signer's ordered {@code providerIds}
     * (automatic HA Vslot failover). Falls back to primary Vslot if all are locked.
     */
    private CryptoProviderPort resolveFailoverProvider(ProviderKeyRef ref) {
        List<String> candidates = (ref.providerIds() != null && !ref.providerIds().isEmpty())
                ? ref.providerIds()
                : List.of(ref.providerId());
        for (String pid : candidates) {
            try {
                CryptoProviderPort port = pkcsProviders.getProvider(pid);
                if (port instanceof ActivatableCryptoProvider act) {
                    if (act.activationState() == DeviceActivationState.ACTIVE) {
                        return port;
                    }
                } else if (port.getDeviceInfo().healthy()) {
                    return port;
                }
            } catch (Exception ignored) {}
        }
        return pkcsProviders.getProvider(ref.providerId());
    }

    private DefaultSignerState requireState() {
        DefaultSignerState state = stateRef.get();
        if (state == null) {
            throw new IllegalStateException("No active signing certificate initialized");
        }
        return state;
    }

    private record ProviderKeyRef(String providerId, List<String> providerIds, String keyLabel, boolean prehashInJvm) {
        ProviderKeyRef(String providerId, String keyLabel) {
            this(providerId, List.of(providerId), keyLabel, false);
        }
    }

    private record DefaultSignerState(
            ProviderKeyRef target,
            X509CertificateHolder[] chain,
            String algorithm,
            Instant notAfter
    ) {}
}
