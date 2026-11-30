package lu.incert.ocsp.signing.dto;

import java.time.Instant;
import java.util.List;

/**
 * Full projection of an OCSP Signer aggregate root, including its list of keys ({@code keys} —
 * at most one active key per HSM Token, allowing multiple active keys across different tokens),
 * ordered HSM Tokens ({@code ocsp_signer_tokens}), generated CSR, and imported X.509 certificate.
 */
public record SignerDto(
        Long id,
        String code,
        String name,
        String status,
        String subjectDn,
        List<OcspKeyDto> keys,
        String keyLabel,
        String keyAlgorithm,
        int keySize,
        String signatureAlgorithm,
        boolean prehashInJvm,
        List<SignerTokenDto> tokens,
        boolean hasCsr,
        String csrPem,
        Instant csrGeneratedAt,
        boolean hasCertificate,
        SignerCertificateDto certificate,
        boolean active,
        Instant activatedAt,
        Instant createdAt,
        Instant updatedAt
) {
    public record SignerTokenDto(
            Long deviceDbId,
            String deviceId,
            Long providerId,
            String providerCode,
            String providerName,
            String wrapperType,
            String libraryPath,
            String libraryWrapperPath,
            String tokenLabel,
            Long slotId,
            int slotListIndex,
            int priorityOrder,
            String role,
            String activationState,
            boolean healthy,
            boolean keyRegistered
    ) {}

    public record SignerCertificateDto(
            Long signingCertificateId,
            String subjectDn,
            String issuerDn,
            String serialNumber,
            Instant notBefore,
            Instant notAfter,
            long daysUntilExpiry,
            boolean expired,
            String signatureAlgorithm,
            String certificatePem
    ) {}
}
