package lu.incert.ocsp.client.dto;

import java.util.List;

/**
 * Result of an OCSP validation performed by the OCSP client.
 */
public record OcspCheckResult(
    boolean valid,
    String responderUrl,
    String method,
    int httpStatus,
    String responseStatus,
    String certStatus,
    String revocationTime,
    String revocationReason,
    String serialHex,
    String thisUpdate,
    String nextUpdate,
    String producedAt,
    String responderId,
    String signerSubject,
    boolean includeNonce,
    String nonceSent,
    String nonceEchoed,
    double latencyMs,
    int requestSizeBytes,
    int responseSizeBytes,
    String getRequestPath,
    List<Check> checks,
    String error,
    /** Equivalent openssl command to reproduce this OCSP check from the command line. */
    String opensslCommand,
    /** Diagnostic explanation of why the certificate status is UNKNOWN (null when GOOD or REVOKED). */
    String unknownReason,
    /** RFC 6960 §4.1.1 SHA-1 Issuer Name Hash sent in the OCSP CertID (hex). */
    String issuerNameHashHex,
    /** RFC 6960 §4.1.1 SHA-1 Issuer Key Hash sent in the OCSP CertID (hex). */
    String issuerKeyHashHex,
    /** Per-certificate SingleResponse results for Multi-CertID (Option A) requests. */
    List<SingleCertResult> singleResponses
) {
    public OcspCheckResult(
            boolean valid,
            String responderUrl,
            String method,
            int httpStatus,
            String responseStatus,
            String certStatus,
            String revocationTime,
            String revocationReason,
            String serialHex,
            String thisUpdate,
            String nextUpdate,
            String producedAt,
            String responderId,
            String signerSubject,
            boolean includeNonce,
            String nonceSent,
            String nonceEchoed,
            double latencyMs,
            int requestSizeBytes,
            int responseSizeBytes,
            String getRequestPath,
            List<Check> checks,
            String error,
            String opensslCommand,
            String unknownReason,
            String issuerNameHashHex,
            String issuerKeyHashHex) {
        this(valid, responderUrl, method, httpStatus, responseStatus, certStatus, revocationTime,
                revocationReason, serialHex, thisUpdate, nextUpdate, producedAt, responderId,
                signerSubject, includeNonce, nonceSent, nonceEchoed, latencyMs, requestSizeBytes,
                responseSizeBytes, getRequestPath, checks, error, opensslCommand, unknownReason,
                issuerNameHashHex, issuerKeyHashHex, List.of());
    }

    public record SingleCertResult(
        String serialHex,
        String certStatus,
        String revocationTime,
        String revocationReason,
        String thisUpdate,
        String nextUpdate,
        String unknownReason
    ) {}

    public enum Outcome { PASS, FAIL, SKIPPED }

    public record Check(String name, Outcome outcome, String detail) {
        public static Check pass(String name, String detail) {
            return new Check(name, Outcome.PASS, detail);
        }

        public static Check fail(String name, String detail) {
            return new Check(name, Outcome.FAIL, detail);
        }

        public static Check skipped(String name, String detail) {
            return new Check(name, Outcome.SKIPPED, detail);
        }
    }
}

