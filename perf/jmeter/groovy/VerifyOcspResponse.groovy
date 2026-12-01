import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.ocsp.BasicOCSPResp
import org.bouncycastle.cert.ocsp.CertificateStatus
import org.bouncycastle.cert.ocsp.OCSPResp
import org.bouncycastle.cert.ocsp.RevokedStatus
import org.bouncycastle.cert.ocsp.SingleResp
import org.bouncycastle.cert.ocsp.UnknownStatus
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder

import java.security.Security
import java.util.HexFormat
import java.util.concurrent.ThreadLocalRandom

// Cryptographic RFC 6960 OCSPResponse verifier (compiled once by JMeter via cacheKey=true)
if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
    Security.addProvider(new BouncyCastleProvider())
}

String httpCode = prev.getResponseCode()
if ('200' != httpCode) {
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage("Expected HTTP 200 but received HTTP ${httpCode}")
    return
}

byte[] respBytes = prev.getResponseData()
if (respBytes == null || respBytes.length == 0) {
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage('Empty OCSP response body')
    return
}

OCSPResp ocspResp
try {
    ocspResp = new OCSPResp(respBytes)
} catch (Exception e) {
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage("Failed to decode DER OCSPResp: ${e.message}")
    return
}

if (ocspResp.getStatus() != 0) {
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage("Expected OCSPResp status 0 (SUCCESSFUL), got ${ocspResp.getStatus()}")
    return
}

BasicOCSPResp basicResp = (BasicOCSPResp) ocspResp.getResponseObject()
if (basicResp == null) {
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage('Missing BasicOCSPResp payload')
    return
}

int expectedBatchSize = Math.max(1, Integer.parseInt(props.getProperty('batchSize', '1')))
SingleResp[] responses = basicResp.getResponses()
if (responses == null || responses.length != expectedBatchSize) {
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage("Expected ${expectedBatchSize} SingleResp entries, got ${responses?.length ?: 0}")
    return
}

// 1. Verify expected CertificateStatus for primary CertID (GOOD | REVOKED | UNKNOWN)
String expectedStatus = vars.get('expectedStatus')?.trim()
CertificateStatus certStatus = responses[0].getCertStatus()
String actualStatus = (certStatus == CertificateStatus.GOOD)
        ? 'GOOD'
        : (certStatus instanceof RevokedStatus)
            ? 'REVOKED'
            : (certStatus instanceof UnknownStatus ? 'UNKNOWN' : 'OTHER')

if (expectedStatus && expectedStatus != actualStatus) {
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage("Serial ${vars.get('serialHex')}: expected status ${expectedStatus} but got ${actualStatus}")
    return
}

// 2. Verify cryptographic Nonce echo (RFC 6960 §4.4.1 / RFC 8954)
String expectedNonceHex = vars.get('expectedNonceHex')
if (expectedNonceHex) {
    Extension echoedNonceExt = basicResp.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce)
    if (echoedNonceExt == null) {
        AssertionResult.setFailure(true)
        AssertionResult.setFailureMessage('Request included Nonce, but BasicOCSPResp did not echo id-pkix-ocsp-nonce')
        return
    }
    byte[] rawExtBytes = echoedNonceExt.getExtnValue().getOctets()
    byte[] unwrappedNonce
    try {
        unwrappedNonce = ASN1OctetString.getInstance(rawExtBytes).getOctets()
    } catch (Exception ignored) {
        unwrappedNonce = rawExtBytes
    }
    String actualNonceHex = HexFormat.of().formatHex(unwrappedNonce)
    if (!expectedNonceHex.equalsIgnoreCase(actualNonceHex)) {
        AssertionResult.setFailure(true)
        AssertionResult.setFailureMessage("Nonce mismatch: sent=${expectedNonceHex}, echoed=${actualNonceHex}")
        return
    }
}

// 3. Sampled cryptographic signature verification against embedded OCSP signer certificate
double verifySigRate = Double.parseDouble(props.getProperty('verifySigRate', '0.05'))
if (verifySigRate > 0.0d && ThreadLocalRandom.current().nextDouble() < verifySigRate) {
    X509CertificateHolder[] certs = basicResp.getCerts()
    if (certs == null || certs.length == 0) {
        AssertionResult.setFailure(true)
        AssertionResult.setFailureMessage('BasicOCSPResp does not embed OCSP signer certificate chain')
        return
    }
    def verifier = new JcaContentVerifierProviderBuilder()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(certs[0])
    if (!basicResp.isSignatureValid(verifier)) {
        AssertionResult.setFailure(true)
        AssertionResult.setFailureMessage('Cryptographic signature verification failed on BasicOCSPResp')
    }
}

