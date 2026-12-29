package lu.incert.ocsp.signing.service;

import lu.incert.ocsp.signing.dto.AddSigningCertificateRequest;
import lu.incert.ocsp.signing.dto.GenerateCsrRequest;
import lu.incert.ocsp.signing.dto.GenerateCsrResponse;
import lu.incert.ocsp.signing.dto.OcspKeyDto;
import lu.incert.ocsp.signing.dto.SignerCertImportRequest;
import lu.incert.ocsp.signing.dto.SignerCsrRequest;
import lu.incert.ocsp.signing.dto.SignerDto;
import lu.incert.ocsp.signing.dto.SignerRequest;
import lu.incert.ocsp.signing.dto.SigningCertificateDto;
import lu.incert.ocsp.signing.entity.CryptoDeviceEntity;
import lu.incert.ocsp.signing.entity.CryptoProviderEntity;
import lu.incert.ocsp.signing.entity.OcspKeyEntity;
import lu.incert.ocsp.signing.entity.OcspSignerEntity;
import lu.incert.ocsp.signing.entity.OcspSignerTokenEntity;
import lu.incert.ocsp.signing.entity.SigningCertificate;
import lu.incert.ocsp.signing.hsm.OcspSigner;
import lu.incert.ocsp.signing.hsm.SigningAlgorithm;
import lu.incert.ocsp.signing.port.DeviceActivationState;
import lu.incert.ocsp.signing.port.ProviderDeviceInfo;
import lu.incert.ocsp.signing.repository.CryptoDeviceRepository;
import lu.incert.ocsp.signing.repository.OcspKeyRepository;
import lu.incert.ocsp.signing.repository.OcspSignerRepository;
import lu.incert.ocsp.signing.repository.SigningCertificateRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Manages first-class OCSP {@code Signer} aggregates ({@code ocsp_signers}), their persisted
 * cryptographic keys ({@code ocsp_keys}), and their ordered PKCS#11 HSM Tokens ({@code ocsp_signer_tokens}).
 * <p>
 * Minimal Token Touch Policy: the hardware PKCS#11 token is ONLY touched during keypair/CSR generation
 * ({@code POST /signers/{id}/csr}) and live OCSP response signing ({@code POST /ocsp}). All UI reads,
 * health checks, and X.509 certificate imports execute against {@code ocsp_keys} in MariaDB with zero
 * PKCS#11 object scans or NVRAM writes.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OcspSignerManagementService {

    private final OcspSignerRepository signerRepository;
    private final OcspKeyRepository keyRepository;
    private final CryptoDeviceRepository deviceRepository;
    private final SigningCertificateRepository signingCertRepository;
    private final SigningCertificateService signingCertificateService;
    private final OcspSigner ocspSigner;

    @Transactional(readOnly = true)
    public List<SignerDto> listAll() {
        Map<String, ProviderDeviceInfo> liveDevices = mapLiveDevices();
        return signerRepository.findAllByOrderByIdAsc().stream()
                .map(s -> toDto(s, liveDevices))
                .toList();
    }

    @Transactional(readOnly = true)
    public List<OcspKeyDto> listKeys() {
        Map<String, ProviderDeviceInfo> liveDevices = mapLiveDevices();
        return keyRepository.findAllByOrderByIdDesc().stream()
                .filter(k -> k.getSigner() != null)
                .map(k -> toKeyDto(k, liveDevices, k.getSigner()))
                .sorted(java.util.Comparator
                        .comparing((OcspKeyDto k) -> k.tokenDeviceCode() != null ? k.tokenDeviceCode() : "")
                        .thenComparingInt(k -> keyStatusRank(k.status()))
                        .thenComparingLong(k -> k.id() != null ? k.id() : Long.MAX_VALUE))
                .toList();
    }

    @Transactional(readOnly = true)
    public SignerDto getById(Long id) {
        OcspSignerEntity entity = requireSigner(id);
        return toDto(entity, mapLiveDevices());
    }

    @Transactional
    public SignerDto createSigner(SignerRequest request) {
        if (request.keyId() != null) {
            throw new IllegalArgumentException(
                    "Attaching an existing key is not permitted: each OCSP Signer creates and owns its own isolated HSM keys via CSR generation.");
        }
        String cleanCode = resolveOrGenerateUuid(request.code());
        if (signerRepository.existsByCode(cleanCode)) {
            throw new IllegalArgumentException("Signer with code '" + cleanCode + "' already exists");
        }

        List<CryptoDeviceEntity> orderedTokens = resolveTokenDevices(request.tokenDeviceIds());

        String cleanKeyLabel = resolveOrGenerateUuid(request.keyLabel());
        if (keyRepository.existsByKeyLabel(cleanKeyLabel)) {
            if (request.keyLabel() != null && !request.keyLabel().isBlank()) {
                throw new IllegalArgumentException(
                        "Key label '" + cleanKeyLabel + "' already exists. Two signers cannot share the same key.");
            }
            cleanKeyLabel = UUID.randomUUID().toString();
        }
        String keyAlg = normalizeKeyAlg(request.keyAlgorithm() != null ? request.keyAlgorithm() : "RSA");
        int keySize = resolveKeySize(keyAlg, request.keySize());
        String sigAlg = validateSignatureAlgForKeyType(request.signatureAlgorithm(), keyAlg);

        OcspSignerEntity signer = OcspSignerEntity.builder()
                .code(cleanCode)
                .name(requireClean(request.name(), "name"))
                .status("DRAFT")
                .subjectDn(requireClean(request.subjectDn(), "subjectDn"))
                .key(null)
                .keyLabel(cleanKeyLabel)
                .keyAlgorithm(keyAlg)
                .keySize(keySize)
                .signatureAlgorithm(sigAlg)
                .prehashInJvm(Boolean.TRUE.equals(request.prehashInJvm()))
                .active(false)
                .build();

        bindTokens(signer, orderedTokens);
        OcspSignerEntity saved = signerRepository.save(signer);
        log.info("Created OCSP Signer '{}' (id={}, keyLabel='{}', key={} {}, sigAlg={}, tokens={})",
                saved.getCode(), saved.getId(),
                saved.getKeyLabel(), saved.getKeyAlgorithm(),
                saved.getKeySize(), saved.getSignatureAlgorithm(),
                orderedTokens.stream().map(CryptoDeviceEntity::getDeviceId).toList());
        return toDto(saved, mapLiveDevices());
    }

    @Transactional
    public SignerDto updateSigner(Long id, SignerRequest request) {
        OcspSignerEntity signer = requireSigner(id);
        String cleanCode = (request.code() != null && !request.code().isBlank())
                ? request.code().trim()
                : signer.getCode();
        signerRepository.findByCode(cleanCode).ifPresent(existing -> {
            if (!existing.getId().equals(id)) {
                throw new IllegalArgumentException("Another signer already uses code '" + cleanCode + "'");
            }
        });

        List<CryptoDeviceEntity> orderedTokens = resolveTokenDevices(request.tokenDeviceIds());

        Set<String> wantedDeviceIds = orderedTokens.stream()
                .map(CryptoDeviceEntity::getDeviceId)
                .collect(Collectors.toSet());
        Set<String> removedDeviceIds = signer.getTokens().stream()
                .map(OcspSignerTokenEntity::getTokenDevice)
                .filter(java.util.Objects::nonNull)
                .map(CryptoDeviceEntity::getDeviceId)
                .filter(devId -> devId != null && !wantedDeviceIds.contains(devId))
                .collect(Collectors.toSet());
        if (!removedDeviceIds.isEmpty()) {
            cleanupRemovedTokensAndKeys(signer, removedDeviceIds);
        }

        OcspKeyEntity linkedKey = signer.getKey();
        if (request.keyId() != null) {
            OcspKeyEntity candidate = keyRepository.findById(request.keyId())
                    .orElseThrow(() -> new IllegalArgumentException("Key not found: " + request.keyId()));
            if (candidate.getSigner() == null || !candidate.getSigner().getId().equals(id)) {
                throw new IllegalArgumentException(
                        "Cannot attach existing key #" + request.keyId() + ": keys cannot be shared or attached from outside this signer.");
            }
            linkedKey = candidate;
        }

        String cleanKeyLabel = linkedKey != null
                ? linkedKey.getKeyLabel()
                : ((request.keyLabel() != null && !request.keyLabel().isBlank())
                        ? request.keyLabel().trim()
                        : signer.getKeyLabel());
        String keyAlg = linkedKey != null
                ? linkedKey.getKeyAlgorithm()
                : normalizeKeyAlg(request.keyAlgorithm() != null ? request.keyAlgorithm() : signer.getKeyAlgorithm());
        int keySize = linkedKey != null
                ? linkedKey.getKeySize()
                : resolveKeySize(keyAlg, request.keySize() != null ? request.keySize() : signer.getKeySize());

        String sigAlg = validateSignatureAlgForKeyType(request.signatureAlgorithm(), keyAlg);

        signer.setCode(cleanCode);
        signer.setName(requireClean(request.name(), "name"));
        signer.setSubjectDn(requireClean(request.subjectDn(), "subjectDn"));
        signer.setKey(linkedKey);
        signer.setKeyLabel(cleanKeyLabel);
        signer.setKeyAlgorithm(keyAlg);
        signer.setKeySize(keySize);
        signer.setSignatureAlgorithm(sigAlg);
        if (request.prehashInJvm() != null) {
            signer.setPrehashInJvm(request.prehashInJvm());
        }
        bindTokens(signer, orderedTokens);

        OcspSignerEntity saved = signerRepository.save(signer);
        if (saved.getSigningCertificateId() != null) {
            signingCertRepository.findById(saved.getSigningCertificateId()).ifPresent(sc -> {
                sc.setProviderId(orderedTokens.get(0).getDeviceId());
                sc.setKeyLabel(saved.getKeyLabel());
                sc.setSignatureAlgorithm(saved.getSignatureAlgorithm());
                signingCertRepository.save(sc);
            });
        }
        return toDto(saved, mapLiveDevices());
    }

    @Transactional
    public void deleteSigner(Long id) {
        OcspSignerEntity signer = requireSigner(id);
        if (signer.isActive()) {
            throw new IllegalStateException("Cannot delete an ACTIVE signer ('" + signer.getCode()
                    + "'). Deactivate it first.");
        }
        List<OcspKeyEntity> ownedKeys = keyRepository.findAllBySigner_IdOrderByIdDesc(id);
        Set<Long> certIds = new java.util.LinkedHashSet<>();
        if (signer.getSigningCertificateId() != null) {
            certIds.add(signer.getSigningCertificateId());
        }
        for (OcspKeyEntity k : ownedKeys) {
            if (k.getSigningCertificateId() != null) {
                certIds.add(k.getSigningCertificateId());
            }
        }
        signer.setKey(null);
        signerRepository.save(signer);
        for (OcspKeyEntity k : ownedKeys) {
            keyRepository.delete(k);
        }
        signerRepository.delete(signer);
        for (Long certId : certIds) {
            signingCertRepository.findById(certId).ifPresent(sc -> {
                if (!sc.isActive()) {
                    signingCertRepository.delete(sc);
                }
            });
        }
        log.info("Deleted OCSP Signer id={}, code='{}' and {} owned key(s)", id, signer.getCode(), ownedKeys.size());
    }

    /**
     * Touches the unlocked PKCS#11 HSM Token to generate a non-extractable keypair (or reuse a linked key),
     * persists the extracted {@link SubjectPublicKeyInfo} once into {@code ocsp_keys}, signs a PKCS#10 CSR,
     * and stores {@code csrPem} on the Signer.
     */
    @Transactional
    public SignerCsrRequest.SignerCsrResponse generateCsr(Long id, SignerCsrRequest request) {
        OcspSignerEntity signer = requireSigner(id);
        Map<String, ProviderDeviceInfo> liveDevices = mapLiveDevices();

        CryptoDeviceEntity targetTokenEntity = resolveTargetTokenEntityForCsr(
                signer, request != null ? request.tokenDeviceId() : null, liveDevices);
        String targetTokenId = targetTokenEntity != null
                ? targetTokenEntity.getDeviceId()
                : ocspSigner.getDefaultProviderId();

        boolean alreadyHasCsr = signer.getCsrPem() != null && !signer.getCsrPem().isBlank();
        OcspKeyEntity existingOwnedKey = (signer.getKey() != null
                && signer.getKey().getSigner() != null
                && signer.getKey().getSigner().getId().equals(signer.getId()))
                ? signer.getKey()
                : null;

        // Reuse ONLY when explicitly requested (reuseExistingKey=true) for a key ALREADY created & owned by THIS signer.
        // Pre-existing or unassigned HSM keys are never attached or reused across signers.
        boolean reuse = request != null && Boolean.TRUE.equals(request.reuseExistingKey()) && existingOwnedKey != null;

        String targetKeyLabel;
        if (reuse) {
            targetKeyLabel = existingOwnedKey.getKeyLabel();
        } else if (alreadyHasCsr || existingOwnedKey != null || keyRepository.existsByKeyLabel(signer.getKeyLabel())) {
            targetKeyLabel = UUID.randomUUID().toString();
        } else {
            targetKeyLabel = signer.getKeyLabel();
        }

        String subjectDn = (request != null && request.subjectDn() != null && !request.subjectDn().isBlank())
                ? request.subjectDn().trim()
                : signer.getSubjectDn();
        String keyAlg = (reuse && existingOwnedKey != null)
                ? existingOwnedKey.getKeyAlgorithm()
                : ((request != null && request.keyAlgorithm() != null && !request.keyAlgorithm().isBlank())
                        ? normalizeKeyAlg(request.keyAlgorithm())
                        : signer.getKeyAlgorithm());
        int keySize = (reuse && existingOwnedKey != null)
                ? existingOwnedKey.getKeySize()
                : ((request != null && request.keySize() != null)
                        ? resolveKeySize(keyAlg, request.keySize())
                        : signer.getKeySize());
        String sigAlg = (request != null && request.signatureAlgorithm() != null && !request.signatureAlgorithm().isBlank())
                ? validateSignatureAlgForKeyType(request.signatureAlgorithm(), keyAlg)
                : signer.getSignatureAlgorithm();

        GenerateCsrResponse csrRes = signingCertificateService.generateCsr(new GenerateCsrRequest(
                targetKeyLabel,
                subjectDn,
                keyAlg,
                keySize,
                reuse,
                targetTokenId,
                sigAlg
        ));

        Instant now = Instant.now();
        OcspKeyEntity persistedKey = reuse ? existingOwnedKey : null;
        if (persistedKey == null) {
            SubjectPublicKeyInfo spki = SigningCertificateService.extractPublicKeyFromCsrPem(csrRes.csrPem());
            if (spki != null) {
                persistedKey = keyRepository.save(OcspKeyEntity.builder()
                        .keyLabel(targetKeyLabel)
                        .ckaIdHex(HexFormat.of().formatHex(targetKeyLabel.getBytes(StandardCharsets.UTF_8)))
                        .tokenDevice(targetTokenEntity)
                        .signer(signer)
                        .keyAlgorithm(keyAlg)
                        .keySize(keySize)
                        .publicKeyPem(SigningCertificateService.toPublicKeyPem(spki))
                        .publicKeySha1(SigningCertificateService.computePublicKeySha1Hex(spki))
                        .csrPem(csrRes.csrPem())
                        .csrGeneratedAt(now)
                        .active(false)
                        .generatedAt(now)
                        .build());
            }
        } else {
            persistedKey.setSigner(signer);
            persistedKey.setCsrPem(csrRes.csrPem());
            persistedKey.setCsrGeneratedAt(now);
            persistedKey = keyRepository.save(persistedKey);
        }

        // EJBCA Zero-Downtime Key Rollover:
        // If the signer is ALREADY ACTIVE and we generated a new keypair (!reuse), keep the currently
        // active key & certificate untouched on the signer while staging the new key as CSR_PENDING!
        if (signer.isActive() && !reuse) {
            log.info("Staged next keypair & CSR for ACTIVE Signer '{}' (id={}) on Token '{}' (nextKeyId={}, keyLabel='{}') without disrupting active signing",
                    signer.getCode(), signer.getId(), targetTokenId,
                    persistedKey != null ? persistedKey.getId() : null, targetKeyLabel);
            return new SignerCsrRequest.SignerCsrResponse(
                    signer.getId(),
                    signer.getCode(),
                    targetTokenId,
                    persistedKey != null ? persistedKey.getId() : null,
                    targetKeyLabel,
                    keyAlg,
                    keySize,
                    persistedKey != null ? persistedKey.getPublicKeySha1() : null,
                    sigAlg,
                    subjectDn,
                    csrRes.csrPem(),
                    now
            );
        }

        // Inactive signer: point the signer to the newly generated key/CSR
        signer.setKey(persistedKey);
        signer.setKeyLabel(targetKeyLabel);
        signer.setSubjectDn(subjectDn);
        signer.setKeyAlgorithm(keyAlg);
        signer.setKeySize(keySize);
        signer.setSignatureAlgorithm(sigAlg);
        signer.setCsrPem(csrRes.csrPem());
        signer.setCsrGeneratedAt(now);
        if (!signer.isActive() && signer.getCertificatePem() == null) {
            signer.setStatus("CSR_GENERATED");
        }
        signerRepository.save(signer);

        log.info("Generated CSR for Signer '{}' (id={}) on Token '{}' (keyId={}, keyLabel='{}', key={} {}, sigAlg={}, reuse={})",
                signer.getCode(), signer.getId(), targetTokenId,
                persistedKey != null ? persistedKey.getId() : null,
                signer.getKeyLabel(), keyAlg, keySize, sigAlg, reuse);

        return new SignerCsrRequest.SignerCsrResponse(
                signer.getId(),
                signer.getCode(),
                targetTokenId,
                persistedKey != null ? persistedKey.getId() : null,
                signer.getKeyLabel(),
                keyAlg,
                keySize,
                persistedKey != null ? persistedKey.getPublicKeySha1() : null,
                sigAlg,
                subjectDn,
                csrRes.csrPem(),
                now
        );
    }

    /**
     * Retrieves the signer's generated CSR from MariaDB (zero HSM calls unless {@code generateIfMissing=true}).
     */
    @Transactional
    public Optional<SignerCsrRequest.SignerCsrResponse> getCsr(Long id, boolean generateIfMissing) {
        OcspSignerEntity signer = requireSigner(id);
        if ((signer.getCsrPem() == null || signer.getCsrPem().isBlank()) && generateIfMissing) {
            return Optional.of(generateCsr(id, null));
        }
        if (signer.getCsrPem() == null || signer.getCsrPem().isBlank()) {
            return Optional.empty();
        }
        String primaryToken = signer.getTokens().isEmpty()
                ? ocspSigner.getDefaultProviderId()
                : signer.getTokens().get(0).getTokenDevice().getDeviceId();
        OcspKeyEntity key = signer.getKey();
        return Optional.of(new SignerCsrRequest.SignerCsrResponse(
                signer.getId(),
                signer.getCode(),
                primaryToken,
                key != null ? key.getId() : null,
                signer.getKeyLabel(),
                signer.getKeyAlgorithm(),
                signer.getKeySize(),
                key != null ? key.getPublicKeySha1() : null,
                signer.getSignatureAlgorithm(),
                signer.getSubjectDn(),
                signer.getCsrPem(),
                signer.getCsrGeneratedAt()
        ));
    }

    /**
     * Returns the signer's imported X.509 certificate from MariaDB (zero HSM calls).
     */
    @Transactional(readOnly = true)
    public Optional<SignerDto.SignerCertificateDto> getCertificate(Long id) {
        OcspSignerEntity signer = requireSigner(id);
        return Optional.ofNullable(buildCertDto(signer));
    }

    /**
     * Imports a CA-signed X.509 certificate into the Signer with ZERO PKCS#11 token calls:
     * public-key ownership is verified directly against {@code ocsp_keys.public_key_pem} in MariaDB,
     * avoiding HSM NVRAM {@code CKO_CERTIFICATE} clutter and working even while tokens are {@code LOCKED}.
     */
    @Transactional
    public SignerDto importCertificate(Long id, SignerCertImportRequest request) {
        OcspSignerEntity signer = requireSigner(id);
        Map<String, ProviderDeviceInfo> liveDevices = mapLiveDevices();
        CryptoDeviceEntity primaryTokenEntity = resolveTargetTokenEntityForCsr(signer, null, liveDevices);
        String primaryTokenId = primaryTokenEntity != null
                ? primaryTokenEntity.getDeviceId()
                : ocspSigner.getDefaultProviderId();

        String sigAlg = (request.signatureAlgorithm() != null && !request.signatureAlgorithm().isBlank())
                ? request.signatureAlgorithm().trim()
                : signer.getSignatureAlgorithm();
        boolean activateNow = Boolean.TRUE.equals(request.activateImmediately());

        String certAlias = signer.getCode();
        if (signer.getSigningCertificateId() != null) {
            signingCertRepository.findById(signer.getSigningCertificateId()).ifPresent(existing -> {
                if (!existing.isActive()) {
                    signingCertRepository.delete(existing);
                    signingCertRepository.flush();
                }
            });
        }
        if (signingCertRepository.existsByAlias(certAlias)) {
            certAlias = signer.getCode() + "-" + (System.currentTimeMillis() % 100000);
        }

        SigningCertificateDto imported = signingCertificateService.addCertificate(new AddSigningCertificateRequest(
                certAlias,
                signer.getKeyLabel(),
                request.certificatePem().trim(),
                false,
                sigAlg,
                primaryTokenId,
                signer.getId()
        ));

        signer.setSignatureAlgorithm(imported.signatureAlgorithm());
        signer.setCertificatePem(imported.certificatePem());
        signer.setCertSubjectDn(imported.subjectDn());
        signer.setCertIssuerDn(imported.issuerDn());
        signer.setCertSerialNumber(imported.serialNumber());
        signer.setCertNotBefore(imported.notBefore());
        signer.setCertNotAfter(imported.notAfter());
        signer.setSigningCertificateId(imported.id());
        signer.setStatus("CERT_IMPORTED");
        signerRepository.save(signer);

        if (signer.getKey() != null) {
            OcspKeyEntity k = signer.getKey();
            k.setSigner(signer);
            k.setCertificatePem(imported.certificatePem());
            k.setCertSubjectDn(imported.subjectDn());
            k.setCertIssuerDn(imported.issuerDn());
            k.setCertSerialNumber(imported.serialNumber());
            k.setCertNotBefore(imported.notBefore());
            k.setCertNotAfter(imported.notAfter());
            k.setSigningCertificateId(imported.id());
            keyRepository.save(k);
        }

        if (activateNow) {
            return activateSigner(signer.getId());
        }
        return toDto(signer, mapLiveDevices());
    }

    /**
     * Imports a CA-signed X.509 certificate onto a specific key owned by the Signer (EJBCA zero-downtime
     * rollover). Zero PKCS#11 calls — public-key ownership is verified directly against {@code ocsp_keys}.
     * If the signer is already active on another key, that active key stays live until {@link #activateKey} is called.
     */
    @Transactional
    public SignerDto importCertificateForKey(Long signerId, Long keyId, SignerCertImportRequest request) {
        OcspSignerEntity signer = requireSigner(signerId);
        OcspKeyEntity key = keyRepository.findById(keyId)
                .orElseThrow(() -> new IllegalArgumentException("Key not found: " + keyId));
        if (key.getSigner() == null || !key.getSigner().getId().equals(signerId)) {
            throw new IllegalArgumentException("Key #" + keyId + " does not belong to signer " + signerId);
        }

        Map<String, ProviderDeviceInfo> liveDevices = mapLiveDevices();
        String tokenDeviceId = key.getTokenDevice() != null
                ? key.getTokenDevice().getDeviceId()
                : (signer.getTokens().isEmpty()
                        ? ocspSigner.getDefaultProviderId()
                        : signer.getTokens().get(0).getTokenDevice().getDeviceId());

        String sigAlg = (request.signatureAlgorithm() != null && !request.signatureAlgorithm().isBlank())
                ? request.signatureAlgorithm().trim()
                : signer.getSignatureAlgorithm();
        boolean activateNow = Boolean.TRUE.equals(request.activateImmediately());

        if (key.getSigningCertificateId() != null) {
            signingCertRepository.findById(key.getSigningCertificateId()).ifPresent(existing -> {
                if (!existing.isActive()) {
                    signingCertRepository.delete(existing);
                    signingCertRepository.flush();
                }
            });
        }

        String certAlias = signer.getCode() + "-k" + key.getId();
        if (signingCertRepository.existsByAlias(certAlias)) {
            certAlias = certAlias + "-" + (System.currentTimeMillis() % 100000);
        }

        // Verify & register SigningCertificate without overwriting an already-active signer's live cert
        boolean mirrorToSignerNow = !signer.isActive() || (signer.getKey() != null && signer.getKey().getId().equals(key.getId()));
        SigningCertificateDto imported = signingCertificateService.addCertificate(new AddSigningCertificateRequest(
                certAlias,
                key.getKeyLabel(),
                request.certificatePem().trim(),
                false,
                sigAlg,
                tokenDeviceId,
                mirrorToSignerNow ? signer.getId() : null
        ));

        key.setCertificatePem(imported.certificatePem());
        key.setCertSubjectDn(imported.subjectDn());
        key.setCertIssuerDn(imported.issuerDn());
        key.setCertSerialNumber(imported.serialNumber());
        key.setCertNotBefore(imported.notBefore());
        key.setCertNotAfter(imported.notAfter());
        key.setSigningCertificateId(imported.id());
        keyRepository.save(key);

        if (mirrorToSignerNow) {
            signer.setKey(key);
            signer.setKeyLabel(key.getKeyLabel());
            signer.setSignatureAlgorithm(imported.signatureAlgorithm());
            signer.setCertificatePem(imported.certificatePem());
            signer.setCertSubjectDn(imported.subjectDn());
            signer.setCertIssuerDn(imported.issuerDn());
            signer.setCertSerialNumber(imported.serialNumber());
            signer.setCertNotBefore(imported.notBefore());
            signer.setCertNotAfter(imported.notAfter());
            signer.setSigningCertificateId(imported.id());
            if (!signer.isActive()) {
                signer.setStatus("CERT_IMPORTED");
            }
            signerRepository.save(signer);
        }

        if (activateNow) {
            return activateKey(signerId, keyId);
        }
        return toDto(signer, liveDevices);
    }

    /**
     * Atomically activates a specific key under the Signer:
     * enforces at most ONE active key per HSM Token (allowing a Signer to have multiple active keys
     * across different HSM tokens simultaneously), and refuses activation if the key's HSM Token is
     * deactivated/LOCKED.
     */
    @Transactional
    public SignerDto activateKey(Long signerId, Long keyId) {
        OcspSignerEntity signer = requireSigner(signerId);
        OcspKeyEntity key = keyRepository.findById(keyId)
                .orElseThrow(() -> new IllegalArgumentException("Key not found: " + keyId));
        if (key.getSigner() == null || !key.getSigner().getId().equals(signerId)) {
            throw new IllegalArgumentException("Key #" + keyId + " does not belong to signer " + signerId);
        }
        if (key.getSigningCertificateId() == null || key.getCertificatePem() == null || key.getCertificatePem().isBlank()) {
            throw new IllegalStateException("Cannot activate key '" + key.getKeyLabel()
                    + "': import a CA-signed X.509 certificate for this key first.");
        }

        Map<String, ProviderDeviceInfo> liveDevices = mapLiveDevices();
        if (!liveDevices.isEmpty()) {
            boolean tokenActive;
            if (key.getTokenDevice() != null) {
                ProviderDeviceInfo info = liveDevices.get(key.getTokenDevice().getDeviceId());
                tokenActive = info != null && DeviceActivationState.ACTIVE.name().equals(info.activationState());
            } else {
                tokenActive = signer.getTokens().stream().anyMatch(t -> {
                    ProviderDeviceInfo info = liveDevices.get(t.getTokenDevice().getDeviceId());
                    return info != null && DeviceActivationState.ACTIVE.name().equals(info.activationState());
                });
            }
            if (!tokenActive) {
                String tokName = key.getTokenDevice() != null ? key.getTokenDevice().getDeviceId() : "bound token";
                throw new IllegalStateException("Cannot activate key '" + key.getKeyLabel()
                        + "': HSM token '" + tokName + "' is deactivated/LOCKED. Activate the token first.");
            }
        }

        SigningCertificateDto activated = signingCertificateService.activate(key.getSigningCertificateId());
        Instant activatedAt = activated.activatedAt() != null ? activated.activatedAt() : Instant.now();

        Long targetTokenId = key.getTokenDevice() != null ? key.getTokenDevice().getId() : null;

        // 1. Deactivate any other active key belonging to THIS SAME Signer on the SAME HSM Token.
        // Keys of this Signer on OTHER HSM tokens AND keys belonging to OTHER Signers (even on the same token)
        // remain ACTIVE so multiple OCSP Signers can be active simultaneously.
        for (OcspKeyEntity sibling : keyRepository.findAllBySigner_IdOrderByIdDesc(signerId)) {
            Long sibTokenId = sibling.getTokenDevice() != null ? sibling.getTokenDevice().getId() : null;
            if (!sibling.getId().equals(key.getId()) && sibling.isActive()
                    && java.util.Objects.equals(targetTokenId, sibTokenId)) {
                sibling.setActive(false);
                keyRepository.save(sibling);
                if (sibling.getSigningCertificateId() != null) {
                    signingCertRepository.findById(sibling.getSigningCertificateId()).ifPresent(sc -> {
                        if (sc.isActive()) {
                            sc.setActive(false);
                            signingCertRepository.save(sc);
                        }
                    });
                }
            }
        }

        // 2. Mark this key & signer ACTIVE
        key.setSigner(signer);
        key.setActive(true);
        key.setActivatedAt(activatedAt);
        keyRepository.save(key);

        signer.setKey(key);
        signer.setKeyLabel(key.getKeyLabel());
        signer.setKeyAlgorithm(key.getKeyAlgorithm());
        signer.setKeySize(key.getKeySize());
        signer.setSignatureAlgorithm(activated.signatureAlgorithm() != null ? activated.signatureAlgorithm() : signer.getSignatureAlgorithm());
        signer.setCertificatePem(key.getCertificatePem());
        signer.setCertSubjectDn(key.getCertSubjectDn());
        signer.setCertIssuerDn(key.getCertIssuerDn());
        signer.setCertSerialNumber(key.getCertSerialNumber());
        signer.setCertNotBefore(key.getCertNotBefore());
        signer.setCertNotAfter(key.getCertNotAfter());
        signer.setSigningCertificateId(key.getSigningCertificateId());
        signer.setActive(true);
        signer.setActivatedAt(activatedAt);
        signer.setStatus("ACTIVE");
        OcspSignerEntity saved = signerRepository.save(signer);

        log.info("Activated Key #{} ('{}') on token '{}' for Signer '{}' (id={})",
                key.getId(), key.getKeyLabel(),
                key.getTokenDevice() != null ? key.getTokenDevice().getDeviceId() : "default",
                saved.getCode(), saved.getId());
        return toDto(saved, liveDevices);
    }

    /**
     * Deactivates a single active key under a Signer while keeping any other active keys on different
     * tokens active. If this was the last active key of the Signer, the Signer transitions to INACTIVE.
     */
    @Transactional
    public SignerDto deactivateKey(Long signerId, Long keyId) {
        OcspSignerEntity signer = requireSigner(signerId);
        OcspKeyEntity key = keyRepository.findById(keyId)
                .orElseThrow(() -> new IllegalArgumentException("Key not found: " + keyId));
        if (key.getSigner() == null || !key.getSigner().getId().equals(signerId)) {
            throw new IllegalArgumentException("Key #" + keyId + " does not belong to signer " + signerId);
        }

        key.setActive(false);
        keyRepository.save(key);

        if (key.getSigningCertificateId() != null) {
            signingCertRepository.findById(key.getSigningCertificateId()).ifPresent(sc -> {
                if (sc.isActive()) {
                    sc.setActive(false);
                    signingCertRepository.save(sc);
                }
            });
        }

        List<OcspKeyEntity> remainingActive = keyRepository.findAllBySigner_IdOrderByIdDesc(signerId).stream()
                .filter(OcspKeyEntity::isActive)
                .toList();

        if (!remainingActive.isEmpty()) {
            OcspKeyEntity primaryActive = remainingActive.get(0);
            signer.setKey(primaryActive);
            signer.setKeyLabel(primaryActive.getKeyLabel());
            signer.setKeyAlgorithm(primaryActive.getKeyAlgorithm());
            signer.setKeySize(primaryActive.getKeySize());
            signer.setCertificatePem(primaryActive.getCertificatePem());
            signer.setCertSubjectDn(primaryActive.getCertSubjectDn());
            signer.setCertIssuerDn(primaryActive.getCertIssuerDn());
            signer.setCertSerialNumber(primaryActive.getCertSerialNumber());
            signer.setCertNotBefore(primaryActive.getCertNotBefore());
            signer.setCertNotAfter(primaryActive.getCertNotAfter());
            signer.setSigningCertificateId(primaryActive.getSigningCertificateId());
            signer.setActive(true);
            signer.setStatus("ACTIVE");
        } else {
            signer.setActive(false);
            signer.setStatus("INACTIVE");
        }

        OcspSignerEntity saved = signerRepository.save(signer);
        signingCertificateService.reloadFromDatabase();
        log.info("Deactivated Key #{} ('{}') on Signer '{}' (id={}, remainingActiveKeys={})",
                key.getId(), key.getKeyLabel(), saved.getCode(), saved.getId(), remainingActive.size());
        return toDto(saved, mapLiveDevices());
    }

    /**
     * Links an existing HSM Crypto Token ({@code crypto_devices}) to this Signer (idempotent).
     */
    @Transactional
    public SignerDto linkTokenToSigner(Long signerId, String deviceId) {
        OcspSignerEntity signer = requireSigner(signerId);
        String cleanDeviceId = requireClean(deviceId, "deviceId");
        CryptoDeviceEntity device = deviceRepository.findByDeviceId(cleanDeviceId)
                .orElseThrow(() -> new IllegalArgumentException("HSM Token / device not found: '" + cleanDeviceId + "'"));

        boolean alreadyLinked = signer.getTokens().stream()
                .anyMatch(t -> t.getTokenDevice() != null
                        && cleanDeviceId.equals(t.getTokenDevice().getDeviceId()));
        if (!alreadyLinked) {
            int nextOrder = signer.getTokens().size();
            signer.getTokens().add(OcspSignerTokenEntity.builder()
                    .signer(signer)
                    .tokenDevice(device)
                    .priorityOrder(nextOrder)
                    .role("TOKEN")
                    .build());
            signer = signerRepository.save(signer);
            log.info("Linked HSM Token '{}' to Signer '{}' (id={}, priorityOrder={})",
                    cleanDeviceId, signer.getCode(), signer.getId(), nextOrder);
        }
        return toDto(signer, mapLiveDevices());
    }

    /**
     * Unlinks an HSM Crypto Token from this Signer and removes all non-active keys owned by this
     * Signer on that token. Blocks if any key of this Signer on that token is currently ACTIVE.
     */
    @Transactional
    public SignerDto unlinkTokenFromSigner(Long signerId, String deviceId) {
        OcspSignerEntity signer = requireSigner(signerId);
        String cleanDeviceId = requireClean(deviceId, "deviceId");
        boolean isLinked = signer.getTokens().stream()
                .anyMatch(t -> t.getTokenDevice() != null
                        && cleanDeviceId.equals(t.getTokenDevice().getDeviceId()));
        if (!isLinked) {
            throw new IllegalArgumentException("HSM Token '" + cleanDeviceId + "' is not linked to signer " + signerId);
        }

        int removedKeys = cleanupRemovedTokensAndKeys(signer, Set.of(cleanDeviceId));

        signer.getTokens().removeIf(t -> t.getTokenDevice() != null
                && cleanDeviceId.equals(t.getTokenDevice().getDeviceId()));
        signer.getTokens().sort(java.util.Comparator.comparingInt(OcspSignerTokenEntity::getPriorityOrder));
        for (int i = 0; i < signer.getTokens().size(); i++) {
            signer.getTokens().get(i).setPriorityOrder(i);
            signer.getTokens().get(i).setRole("TOKEN");
        }
        OcspSignerEntity saved = signerRepository.save(signer);
        log.info("Unlinked HSM Token '{}' from Signer '{}' (id={}, removedKeys={})",
                cleanDeviceId, saved.getCode(), saved.getId(), removedKeys);
        return toDto(saved, mapLiveDevices());
    }

    private int cleanupRemovedTokensAndKeys(OcspSignerEntity signer, Set<String> removedDeviceIds) {
        if (removedDeviceIds == null || removedDeviceIds.isEmpty() || signer.getId() == null) {
            return 0;
        }
        List<OcspKeyEntity> ownedKeys = keyRepository.findAllBySigner_IdOrderByIdDesc(signer.getId());
        boolean anyExplicitActive = ownedKeys.stream().anyMatch(OcspKeyEntity::isActive);

        List<OcspKeyEntity> keysToRemove = ownedKeys.stream()
                .filter(k -> k.getTokenDevice() != null
                        && k.getTokenDevice().getDeviceId() != null
                        && removedDeviceIds.contains(k.getTokenDevice().getDeviceId()))
                .toList();

        for (OcspKeyEntity k : keysToRemove) {
            boolean isKeyActive = k.isActive()
                    || (!anyExplicitActive && signer.isActive()
                            && signer.getKey() != null && signer.getKey().getId().equals(k.getId()));
            if (isKeyActive) {
                String tokId = k.getTokenDevice().getDeviceId();
                throw new IllegalStateException("Cannot unlink HSM Token '" + tokId
                        + "': it holds an ACTIVE key ('" + k.getKeyLabel() + "') of this signer. Deactivate the key first.");
            }
        }

        if (keysToRemove.isEmpty()) {
            return 0;
        }

        Set<Long> removedKeyIds = keysToRemove.stream()
                .map(OcspKeyEntity::getId)
                .filter(java.util.Objects::nonNull)
                .collect(Collectors.toSet());
        List<OcspKeyEntity> remainingKeys = ownedKeys.stream()
                .filter(k -> k.getId() == null || !removedKeyIds.contains(k.getId()))
                .toList();

        boolean currentSignerKeyRemoved = signer.getKey() != null
                && signer.getKey().getId() != null
                && removedKeyIds.contains(signer.getKey().getId());

        if (currentSignerKeyRemoved || remainingKeys.isEmpty()) {
            OcspKeyEntity replacement = remainingKeys.stream()
                    .sorted(java.util.Comparator
                            .comparing(OcspKeyEntity::isActive).reversed()
                            .thenComparing((OcspKeyEntity k) -> k.getCertificatePem() != null && !k.getCertificatePem().isBlank(), java.util.Comparator.reverseOrder())
                            .thenComparing((OcspKeyEntity k) -> k.getCsrPem() != null && !k.getCsrPem().isBlank(), java.util.Comparator.reverseOrder()))
                    .findFirst()
                    .orElse(null);

            signer.setKey(replacement);
            if (replacement != null) {
                signer.setKeyLabel(replacement.getKeyLabel());
                signer.setKeyAlgorithm(replacement.getKeyAlgorithm());
                signer.setKeySize(replacement.getKeySize());
                signer.setCsrPem(replacement.getCsrPem());
                signer.setCsrGeneratedAt(replacement.getCsrGeneratedAt());
                signer.setCertificatePem(replacement.getCertificatePem());
                signer.setCertSubjectDn(replacement.getCertSubjectDn());
                signer.setCertIssuerDn(replacement.getCertIssuerDn());
                signer.setCertSerialNumber(replacement.getCertSerialNumber());
                signer.setCertNotBefore(replacement.getCertNotBefore());
                signer.setCertNotAfter(replacement.getCertNotAfter());
                signer.setSigningCertificateId(replacement.getSigningCertificateId());
                if (!signer.isActive()) {
                    if (replacement.getCertificatePem() != null && !replacement.getCertificatePem().isBlank()) {
                        signer.setStatus("CERT_IMPORTED");
                    } else if (replacement.getCsrPem() != null && !replacement.getCsrPem().isBlank()) {
                        signer.setStatus("CSR_GENERATED");
                    } else {
                        signer.setStatus("DRAFT");
                    }
                }
            } else {
                signer.setCsrPem(null);
                signer.setCsrGeneratedAt(null);
                signer.setCertificatePem(null);
                signer.setCertSubjectDn(null);
                signer.setCertIssuerDn(null);
                signer.setCertSerialNumber(null);
                signer.setCertNotBefore(null);
                signer.setCertNotAfter(null);
                signer.setSigningCertificateId(null);
                signer.setActive(false);
                signer.setStatus("DRAFT");
            }
            signerRepository.save(signer);
        }

        Set<Long> remainingCertIds = remainingKeys.stream()
                .map(OcspKeyEntity::getSigningCertificateId)
                .filter(java.util.Objects::nonNull)
                .collect(Collectors.toSet());

        for (OcspKeyEntity k : keysToRemove) {
            Long scId = k.getSigningCertificateId();
            keyRepository.delete(k);
            if (scId != null && !remainingCertIds.contains(scId)) {
                signingCertRepository.findById(scId).ifPresent(sc -> {
                    if (!sc.isActive()) {
                        signingCertRepository.delete(sc);
                    }
                });
            }
        }
        return keysToRemove.size();
    }

    /**
     * Deletes a non-active (retired or pending) key under a Signer. Active keys cannot be deleted.
     */
    @Transactional
    public void deleteSignerKey(Long signerId, Long keyId) {
        OcspSignerEntity signer = requireSigner(signerId);
        OcspKeyEntity key = keyRepository.findById(keyId)
                .orElseThrow(() -> new IllegalArgumentException("Key not found: " + keyId));
        if (key.getSigner() == null || !key.getSigner().getId().equals(signerId)) {
            throw new IllegalArgumentException("Key #" + keyId + " does not belong to signer " + signerId);
        }
        List<OcspKeyEntity> owned = keyRepository.findAllBySigner_IdOrderByIdDesc(signerId);
        boolean anyExplicitActive = owned.stream().anyMatch(OcspKeyEntity::isActive);
        boolean isKeyActive = key.isActive()
                || (!anyExplicitActive && signer.isActive() && signer.getKey() != null && signer.getKey().getId().equals(key.getId()));
        if (isKeyActive) {
            throw new IllegalStateException("Cannot delete an ACTIVE key ('" + key.getKeyLabel() + "'). Deactivate this key or activate another key on its token first.");
        }
        if (signer.getKey() != null && signer.getKey().getId().equals(key.getId())) {
            OcspKeyEntity replacement = owned.stream()
                    .filter(k -> !k.getId().equals(key.getId()))
                    .sorted((a, b) -> Boolean.compare(b.isActive(), a.isActive()))
                    .findFirst()
                    .orElse(null);
            signer.setKey(replacement);
            signerRepository.save(signer);
        }
        Long scId = key.getSigningCertificateId();
        keyRepository.delete(key);
        if (scId != null) {
            signingCertRepository.findById(scId).ifPresent(sc -> {
                if (!sc.isActive()) {
                    signingCertRepository.delete(sc);
                }
            });
        }
        log.info("Deleted inactive key #{} ('{}') from Signer '{}' (id={})", keyId, key.getKeyLabel(), signer.getCode(), signerId);
    }

    @Transactional
    public SignerDto activateSigner(Long id) {
        OcspSignerEntity signer = requireSigner(id);
        if (signer.getTokens() == null || signer.getTokens().isEmpty()) {
            throw new IllegalStateException("Cannot activate signer '" + signer.getCode()
                    + "': no HSM Crypto Token is linked. Link and unlock a token first.");
        }
        Map<String, ProviderDeviceInfo> liveDevices = mapLiveDevices();
        if (!liveDevices.isEmpty() && signer.getTokens() != null && !signer.getTokens().isEmpty()) {
            boolean anyTokenActive = signer.getTokens().stream().anyMatch(t -> {
                ProviderDeviceInfo info = liveDevices.get(t.getTokenDevice().getDeviceId());
                return info != null && DeviceActivationState.ACTIVE.name().equals(info.activationState());
            });
            if (!anyTokenActive) {
                throw new IllegalStateException("Cannot activate signer '" + signer.getCode()
                        + "': all bound HSM token(s) are deactivated/LOCKED. Unlock a token first.");
            }
        }

        List<OcspKeyEntity> ownedKeys = keyRepository.findAllBySigner_IdOrderByIdDesc(id);
        List<OcspKeyEntity> certKeys = ownedKeys.stream()
                .filter(k -> k.getSigningCertificateId() != null
                        && k.getCertificatePem() != null
                        && !k.getCertificatePem().isBlank())
                .toList();

        if (!certKeys.isEmpty()) {
            // Select at most ONE eligible key per unlocked HSM token (preferring already-active or newest key)
            Map<String, OcspKeyEntity> chosenPerToken = new java.util.LinkedHashMap<>();
            for (OcspKeyEntity k : certKeys) {
                String tokCode = k.getTokenDevice() != null ? k.getTokenDevice().getDeviceId() : "__default__";
                if (!liveDevices.isEmpty() && k.getTokenDevice() != null) {
                    ProviderDeviceInfo info = liveDevices.get(tokCode);
                    if (info == null || !DeviceActivationState.ACTIVE.name().equals(info.activationState())) {
                        continue;
                    }
                }
                OcspKeyEntity existingChoice = chosenPerToken.get(tokCode);
                if (existingChoice == null || (!existingChoice.isActive() && k.isActive())) {
                    chosenPerToken.put(tokCode, k);
                }
            }
            if (!chosenPerToken.isEmpty()) {
                SignerDto result = null;
                for (OcspKeyEntity chosen : chosenPerToken.values()) {
                    result = activateKey(id, chosen.getId());
                }
                return result;
            }
        }

        if (signer.getSigningCertificateId() == null || signer.getCertificatePem() == null) {
            throw new IllegalStateException("Cannot activate signer '" + signer.getCode()
                    + "': import a CA-signed certificate first (POST /signers/" + id + "/cert)");
        }

        SigningCertificateDto activated = signingCertificateService.activate(signer.getSigningCertificateId());

        signer.setActive(true);
        signer.setActivatedAt(activated.activatedAt() != null ? activated.activatedAt() : Instant.now());
        signer.setStatus("ACTIVE");
        if (signer.getKey() != null) {
            OcspKeyEntity activeKey = signer.getKey();
            Long activeTokId = activeKey.getTokenDevice() != null ? activeKey.getTokenDevice().getId() : null;
            for (OcspKeyEntity sibling : ownedKeys) {
                Long sibTokId = sibling.getTokenDevice() != null ? sibling.getTokenDevice().getId() : null;
                if (!sibling.getId().equals(activeKey.getId()) && sibling.isActive()
                        && java.util.Objects.equals(activeTokId, sibTokId)) {
                    sibling.setActive(false);
                    keyRepository.save(sibling);
                }
            }
            activeKey.setSigner(signer);
            activeKey.setActive(true);
            activeKey.setActivatedAt(signer.getActivatedAt());
            keyRepository.save(activeKey);
        }
        OcspSignerEntity saved = signerRepository.save(signer);
        return toDto(saved, liveDevices);
    }

    @Transactional
    public SignerDto deactivateSigner(Long id) {
        return deactivateSigner(id, lu.incert.ocsp.signing.event.ClusterControlBroadcastEvent.SCOPE_ALL_NODES);
    }

    /**
     * Deactivates an active OCSP Signer either across {@code ALL_NODES} (persists {@code active=false}
     * in MariaDB and broadcasts {@code SIGNER_SYNC} via RabbitMQ fanout) or on {@code THIS_NODE} only
     * (pauses this signer in this JVM's in-memory {@link OcspSigner} without affecting sibling nodes).
     */
    @Transactional
    public SignerDto deactivateSigner(Long id, String scope) {
        OcspSignerEntity signer = requireSigner(id);
        if (!signer.isActive()) {
            return toDto(signer, mapLiveDevices());
        }
        List<OcspKeyEntity> signerKeys = keyRepository.findAllBySigner_IdOrderByIdDesc(signer.getId());
        if (lu.incert.ocsp.signing.event.ClusterControlBroadcastEvent.SCOPE_THIS_NODE.equalsIgnoreCase(scope)) {
            java.util.Set<Long> certIdsToExclude = new java.util.LinkedHashSet<>();
            if (signer.getSigningCertificateId() != null) {
                certIdsToExclude.add(signer.getSigningCertificateId());
            }
            for (OcspKeyEntity k : signerKeys) {
                if (k.isActive() && k.getSigningCertificateId() != null) {
                    certIdsToExclude.add(k.getSigningCertificateId());
                }
            }
            if (!certIdsToExclude.isEmpty()) {
                signingCertificateService.excludeSignersLocally(certIdsToExclude);
            }
            return toDto(signer, mapLiveDevices());
        }
        if (signer.getSigningCertificateId() != null) {
            try {
                signingCertificateService.deactivate(signer.getSigningCertificateId());
            } catch (Exception ignored) {
                signingCertRepository.findById(signer.getSigningCertificateId()).ifPresent(sc -> {
                    sc.setActive(false);
                    signingCertRepository.save(sc);
                });
            }
        }
        for (OcspKeyEntity k : signerKeys) {
            if (k.isActive()) {
                k.setActive(false);
                keyRepository.save(k);
            }
            if (k.getSigningCertificateId() != null) {
                signingCertRepository.findById(k.getSigningCertificateId()).ifPresent(sc -> {
                    if (sc.isActive()) {
                        sc.setActive(false);
                        signingCertRepository.save(sc);
                    }
                });
            }
        }
        if (signer.getKey() != null && signer.getKey().isActive()) {
            signer.getKey().setActive(false);
            keyRepository.save(signer.getKey());
        }
        signer.setActive(false);
        signer.setStatus("INACTIVE");
        OcspSignerEntity saved = signerRepository.save(signer);
        return toDto(saved, mapLiveDevices());
    }

    // ---- Internal helpers ----

    private OcspSignerEntity requireSigner(Long id) {
        return signerRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Signer not found: " + id));
    }

    private List<CryptoDeviceEntity> resolveTokenDevices(List<String> deviceIds) {
        if (deviceIds == null || deviceIds.isEmpty()) {
            throw new IllegalArgumentException("At least one HSM Token (deviceId) is required");
        }
        Set<String> uniqueIds = new LinkedHashSet<>();
        for (String raw : deviceIds) {
            if (raw != null && !raw.isBlank()) {
                uniqueIds.add(raw.trim());
            }
        }
        if (uniqueIds.isEmpty()) {
            throw new IllegalArgumentException("At least one non-blank HSM Token (deviceId) is required");
        }
        List<CryptoDeviceEntity> resolved = new ArrayList<>(uniqueIds.size());
        for (String devId : uniqueIds) {
            CryptoDeviceEntity dev = deviceRepository.findByDeviceId(devId)
                    .orElseThrow(() -> new IllegalArgumentException("HSM Token / device not found: '" + devId + "'"));
            resolved.add(dev);
        }
        return resolved;
    }

    private static void bindTokens(OcspSignerEntity signer, List<CryptoDeviceEntity> orderedTokens) {
        Map<String, OcspSignerTokenEntity> existingByDeviceId = new java.util.HashMap<>();
        for (OcspSignerTokenEntity existing : signer.getTokens()) {
            if (existing.getTokenDevice() != null && existing.getTokenDevice().getDeviceId() != null) {
                existingByDeviceId.put(existing.getTokenDevice().getDeviceId(), existing);
            }
        }

        Set<String> wantedDeviceIds = orderedTokens.stream()
                .map(CryptoDeviceEntity::getDeviceId)
                .collect(Collectors.toSet());

        // Remove only unselected token bindings so existing bindings are updated in-place
        // (avoids Hibernate ActionQueue INSERT-before-DELETE unique constraint violation on uq_ocsp_signer_tokens)
        signer.getTokens().removeIf(t -> t.getTokenDevice() == null
                || !wantedDeviceIds.contains(t.getTokenDevice().getDeviceId()));

        for (int i = 0; i < orderedTokens.size(); i++) {
            CryptoDeviceEntity dev = orderedTokens.get(i);
            OcspSignerTokenEntity existing = existingByDeviceId.get(dev.getDeviceId());
            if (existing != null) {
                existing.setPriorityOrder(i);
                existing.setRole("TOKEN");
            } else {
                signer.getTokens().add(OcspSignerTokenEntity.builder()
                        .signer(signer)
                        .tokenDevice(dev)
                        .priorityOrder(i)
                        .role("TOKEN")
                        .build());
            }
        }

        signer.getTokens().sort(java.util.Comparator.comparingInt(OcspSignerTokenEntity::getPriorityOrder));
    }

    private CryptoDeviceEntity resolveTargetTokenEntityForCsr(
            OcspSignerEntity signer,
            String explicitTokenDeviceId,
            Map<String, ProviderDeviceInfo> liveDevices) {
        if (explicitTokenDeviceId != null && !explicitTokenDeviceId.isBlank()) {
            String trimmed = explicitTokenDeviceId.trim();
            return signer.getTokens().stream()
                    .map(OcspSignerTokenEntity::getTokenDevice)
                    .filter(d -> trimmed.equals(d.getDeviceId()))
                    .findFirst()
                    .orElseThrow(() -> new IllegalArgumentException(
                            "Token '" + trimmed + "' is not bound to signer '" + signer.getCode() + "'"));
        }
        for (OcspSignerTokenEntity binding : signer.getTokens()) {
            CryptoDeviceEntity dev = binding.getTokenDevice();
            ProviderDeviceInfo live = liveDevices.get(dev.getDeviceId());
            if (live != null && DeviceActivationState.ACTIVE.name().equals(live.activationState())) {
                return dev;
            }
        }
        if (!signer.getTokens().isEmpty()) {
            return signer.getTokens().get(0).getTokenDevice();
        }
        return null;
    }

    private Map<String, ProviderDeviceInfo> mapLiveDevices() {
        return ocspSigner.listProviders().stream()
                .collect(Collectors.toMap(ProviderDeviceInfo::providerId, Function.identity(), (a, b) -> a));
    }

    private SignerDto toDto(OcspSignerEntity entity, Map<String, ProviderDeviceInfo> liveDevices) {
        OcspKeyEntity keyEntity = entity.getKey();

        List<OcspKeyEntity> ownedKeys = entity.getId() != null
                ? keyRepository.findAllBySigner_IdOrderByIdDesc(entity.getId())
                : List.of();
        boolean anyOwnedExplicitlyActive = ownedKeys != null && ownedKeys.stream().anyMatch(OcspKeyEntity::isActive);

        List<OcspKeyDto> keyDtos = new ArrayList<>();
        if (ownedKeys != null && !ownedKeys.isEmpty()) {
            for (OcspKeyEntity k : ownedKeys) {
                keyDtos.add(toKeyDto(k, liveDevices, entity, anyOwnedExplicitlyActive));
            }
        } else if (keyEntity != null && keyEntity.getSigner() != null
                && entity.getId() != null && entity.getId().equals(keyEntity.getSigner().getId())) {
            keyDtos.add(toKeyDto(keyEntity, liveDevices, entity, keyEntity.isActive()));
        }

        List<SignerDto.SignerTokenDto> tokenDtos = new ArrayList<>();
        boolean anyTokenActive = false;
        if (entity.getTokens() != null) {
            List<OcspSignerTokenEntity> sortedBindings = new ArrayList<>(entity.getTokens());
            sortedBindings.sort(java.util.Comparator.comparingInt(OcspSignerTokenEntity::getPriorityOrder));
            for (OcspSignerTokenEntity t : sortedBindings) {
                CryptoDeviceEntity dev = t.getTokenDevice();
                CryptoProviderEntity prov = dev.getProvider();
                ProviderDeviceInfo live = liveDevices.get(dev.getDeviceId());
                String state = live != null ? live.activationState() : DeviceActivationState.LOCKED.name();
                boolean healthy = live != null && live.healthy();
                if (DeviceActivationState.ACTIVE.name().equals(state)) {
                    anyTokenActive = true;
                }
                boolean keyRegistered = keyDtos.stream()
                        .anyMatch(k -> dev.getDeviceId().equals(k.tokenDeviceCode()));
                Long resolvedSlotId = dev.getSlotId() != null
                        ? dev.getSlotId()
                        : (live != null && healthy ? live.slotId() : null);
                String resolvedToken = (dev.getTokenLabel() != null && !dev.getTokenLabel().isBlank())
                        ? dev.getTokenLabel()
                        : (live != null ? live.tokenLabel() : null);

                tokenDtos.add(new SignerDto.SignerTokenDto(
                        dev.getId(),
                        dev.getDeviceId(),
                        prov.getId(),
                        prov.getCode(),
                        prov.getName(),
                        prov.getWrapperType(),
                        prov.getLibraryPath(),
                        prov.getLibraryWrapperPath(),
                        resolvedToken,
                        resolvedSlotId,
                        dev.getSlotListIndex(),
                        t.getPriorityOrder(),
                        "TOKEN",
                        state,
                        healthy,
                        keyRegistered
                ));
            }
        }

        // Keep only keys belonging to currently bound tokens, sorted by token priorityOrder, lifecycle status, and id ASC
        Map<String, Integer> tokenPriorityByCode = new java.util.HashMap<>();
        for (SignerDto.SignerTokenDto td : tokenDtos) {
            tokenPriorityByCode.put(td.deviceId(), td.priorityOrder());
        }
        keyDtos.removeIf(k -> k.tokenDeviceCode() != null && !tokenPriorityByCode.containsKey(k.tokenDeviceCode()));
        keyDtos.sort(java.util.Comparator
                .comparingInt((OcspKeyDto k) -> tokenPriorityByCode.getOrDefault(
                        k.tokenDeviceCode() != null ? k.tokenDeviceCode() : "", Integer.MAX_VALUE))
                .thenComparingInt(k -> keyStatusRank(k.status()))
                .thenComparingLong(k -> k.id() != null ? k.id() : Long.MAX_VALUE));

        SignerDto.SignerCertificateDto certDto = buildCertDto(entity);
        boolean hasCsr = (entity.getCsrPem() != null && !entity.getCsrPem().isBlank())
                || keyDtos.stream().anyMatch(OcspKeyDto::hasCsr);
        boolean hasCert = certDto != null || keyDtos.stream().anyMatch(OcspKeyDto::hasCertificate);
        String effectiveStatus = entity.getStatus();
        if (certDto != null && certDto.expired()) {
            effectiveStatus = "EXPIRED";
        } else if (entity.isActive()) {
            boolean anyActiveKeyTokenUnlocked = keyDtos.isEmpty()
                    ? anyTokenActive
                    : keyDtos.stream().anyMatch(k -> k.active() && k.tokenActive());
            effectiveStatus = (!tokenDtos.isEmpty() && !liveDevices.isEmpty() && !anyActiveKeyTokenUnlocked)
                    ? "TOKEN_LOCKED"
                    : "ACTIVE";
        }

        return new SignerDto(
                entity.getId(),
                entity.getCode(),
                entity.getName(),
                effectiveStatus,
                entity.getSubjectDn(),
                List.copyOf(keyDtos),
                entity.getKeyLabel(),
                entity.getKeyAlgorithm(),
                entity.getKeySize(),
                entity.getSignatureAlgorithm(),
                entity.isPrehashInJvm(),
                List.copyOf(tokenDtos),
                hasCsr,
                entity.getCsrPem(),
                entity.getCsrGeneratedAt(),
                hasCert,
                certDto,
                entity.isActive(),
                entity.getActivatedAt(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }

    private static OcspKeyDto toKeyDto(
            OcspKeyEntity entity,
            Map<String, ProviderDeviceInfo> liveDevices,
            OcspSignerEntity boundSigner) {
        return toKeyDto(entity, liveDevices, boundSigner, false);
    }

    private static OcspKeyDto toKeyDto(
            OcspKeyEntity entity,
            Map<String, ProviderDeviceInfo> liveDevices,
            OcspSignerEntity boundSigner,
            boolean anyOwnedExplicitlyActive) {
        OcspSignerEntity effectiveSigner = entity.getSigner() != null ? entity.getSigner() : boundSigner;
        CryptoDeviceEntity td = entity.getTokenDevice();
        ProviderDeviceInfo live = td != null && liveDevices != null ? liveDevices.get(td.getDeviceId()) : null;
        String tokenState;
        if (td != null && !td.isEnabled()) {
            tokenState = "DISABLED";
        } else if (live != null && live.activationState() != null) {
            tokenState = live.activationState();
        } else {
            tokenState = DeviceActivationState.LOCKED.name();
        }
        boolean tokenActive = DeviceActivationState.ACTIVE.name().equals(tokenState);

        boolean isCurrentSignerKey = effectiveSigner != null
                && effectiveSigner.getKey() != null
                && effectiveSigner.getKey().getId() != null
                && effectiveSigner.getKey().getId().equals(entity.getId());

        String resolvedCsrPem = (entity.getCsrPem() != null && !entity.getCsrPem().isBlank())
                ? entity.getCsrPem()
                : (isCurrentSignerKey ? effectiveSigner.getCsrPem() : null);
        Instant resolvedCsrAt = entity.getCsrGeneratedAt() != null
                ? entity.getCsrGeneratedAt()
                : (isCurrentSignerKey ? effectiveSigner.getCsrGeneratedAt() : null);
        boolean hasCsr = resolvedCsrPem != null && !resolvedCsrPem.isBlank();

        String resolvedCertPem = (entity.getCertificatePem() != null && !entity.getCertificatePem().isBlank())
                ? entity.getCertificatePem()
                : (isCurrentSignerKey ? effectiveSigner.getCertificatePem() : null);
        String resolvedSerial = (entity.getCertSerialNumber() != null && !entity.getCertSerialNumber().isBlank())
                ? entity.getCertSerialNumber()
                : (isCurrentSignerKey ? effectiveSigner.getCertSerialNumber() : null);
        String resolvedIssuer = (entity.getCertIssuerDn() != null && !entity.getCertIssuerDn().isBlank())
                ? entity.getCertIssuerDn()
                : (isCurrentSignerKey ? effectiveSigner.getCertIssuerDn() : null);
        Instant resolvedNotAfter = entity.getCertNotAfter() != null
                ? entity.getCertNotAfter()
                : (isCurrentSignerKey ? effectiveSigner.getCertNotAfter() : null);
        boolean hasCert = resolvedCertPem != null && !resolvedCertPem.isBlank();

        Long daysLeft = null;
        boolean certExpired = false;
        if (hasCert && resolvedNotAfter != null) {
            Instant now = Instant.now();
            daysLeft = ChronoUnit.DAYS.between(now, resolvedNotAfter);
            certExpired = now.isAfter(resolvedNotAfter);
        }

        boolean keyActive = anyOwnedExplicitlyActive
                ? entity.isActive()
                : (entity.isActive() || (isCurrentSignerKey && effectiveSigner.isActive()));

        // EJBCA per-key lifecycle status:
        // - UNAVAILABLE when its HSM token is deactivated / LOCKED / DISABLED
        // - EXPIRED when its certificate is expired
        // - ACTIVE when token is ACTIVE and this is the single active key (max 1 per signer & per token)
        // - READY when token is ACTIVE and CA-signed certificate is imported (ready for 1-click cutover)
        // - CSR_PENDING when token is ACTIVE and CSR is generated awaiting CA certificate
        // - INACTIVE when token is ACTIVE and key is unbound/standby
        String keyStatus;
        if (!tokenActive) {
            keyStatus = "UNAVAILABLE";
        } else if (certExpired) {
            keyStatus = "EXPIRED";
        } else if (keyActive) {
            keyStatus = "ACTIVE";
        } else if (hasCert) {
            keyStatus = "READY";
        } else if (hasCsr) {
            keyStatus = "CSR_PENDING";
        } else {
            keyStatus = "INACTIVE";
        }

        return new OcspKeyDto(
                entity.getId(),
                entity.getKeyLabel(),
                entity.getCkaIdHex(),
                td != null ? td.getId() : null,
                td != null ? td.getDeviceId() : null,
                td != null ? td.getTokenLabel() : null,
                entity.getKeyAlgorithm(),
                entity.getKeySize(),
                entity.getPublicKeyPem(),
                entity.getPublicKeySha1(),
                entity.getGeneratedAt(),
                entity.getCreatedAt(),
                tokenState,
                tokenActive,
                keyStatus,
                keyActive,
                effectiveSigner != null ? effectiveSigner.getId() : null,
                effectiveSigner != null ? effectiveSigner.getCode() : null,
                effectiveSigner != null ? effectiveSigner.getName() : null,
                hasCsr,
                resolvedCsrPem,
                resolvedCsrAt,
                hasCert,
                resolvedSerial,
                resolvedIssuer,
                daysLeft,
                resolvedCertPem
        );
    }

    private SignerDto.SignerCertificateDto buildCertDto(OcspSignerEntity entity) {
        if (entity.getCertificatePem() == null || entity.getCertificatePem().isBlank()) {
            return null;
        }
        Instant now = Instant.now();
        Instant notAfter = entity.getCertNotAfter();
        long daysLeft = notAfter != null ? ChronoUnit.DAYS.between(now, notAfter) : -1;
        boolean expired = notAfter != null && now.isAfter(notAfter);
        return new SignerDto.SignerCertificateDto(
                entity.getSigningCertificateId(),
                entity.getCertSubjectDn(),
                entity.getCertIssuerDn(),
                entity.getCertSerialNumber(),
                entity.getCertNotBefore(),
                notAfter,
                daysLeft,
                expired,
                entity.getSignatureAlgorithm(),
                entity.getCertificatePem()
        );
    }

    private static String normalizeKeyAlg(String raw) {
        String clean = requireClean(raw, "keyAlgorithm").toUpperCase();
        if ("ECDSA".equals(clean)) {
            return "EC";
        }
        if ("MLDSA".equals(clean) || clean.startsWith("ML-DSA")) {
            return "ML-DSA";
        }
        if (!"RSA".equals(clean) && !"EC".equals(clean) && !"ML-DSA".equals(clean)) {
            throw new IllegalArgumentException("Unsupported keyAlgorithm '" + raw + "'. Supported: [RSA, EC, ML-DSA]");
        }
        return clean;
    }

    private static int resolveKeySize(String keyAlg, Integer requestedSize) {
        if (requestedSize == null) {
            if ("EC".equals(keyAlg)) return 256;
            if ("ML-DSA".equals(keyAlg)) return 65;
            return 3072;
        }
        List<Integer> allowed = switch (keyAlg) {
            case "EC" -> List.of(256, 384, 521);
            case "ML-DSA" -> List.of(44, 65, 87);
            default -> List.of(2048, 3072, 4096);
        };
        if (!allowed.contains(requestedSize)) {
            throw new IllegalArgumentException("Unsupported " + keyAlg + " key size: " + requestedSize
                    + ". Allowed: " + allowed);
        }
        return requestedSize;
    }

    private static String validateSignatureAlgForKeyType(String sigAlg, String keyAlg) {
        String clean = requireClean(sigAlg, "signatureAlgorithm");
        if (!SigningAlgorithm.isSupportedForKeyType(clean, keyAlg)) {
            throw new IllegalArgumentException("Signature algorithm '" + clean
                    + "' is incompatible with key algorithm " + keyAlg
                    + ". Allowed: " + SigningAlgorithm.namesForKeyType(keyAlg));
        }
        return clean;
    }

    private static String resolveOrGenerateUuid(String raw) {
        if (raw == null || raw.isBlank()) {
            return UUID.randomUUID().toString();
        }
        return raw.trim();
    }

    private static int keyStatusRank(String status) {
        if (status == null) return 99;
        return switch (status) {
            case "ACTIVE" -> 0;
            case "READY" -> 1;
            case "CSR_PENDING" -> 2;
            case "INACTIVE" -> 3;
            case "EXPIRED" -> 4;
            case "UNAVAILABLE" -> 5;
            default -> 6;
        };
    }

    private static String requireClean(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return value.trim();
    }
}
