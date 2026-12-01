import org.bouncycastle.cert.ocsp.OCSPResp
import org.bouncycastle.cert.ocsp.OCSPRespBuilder

String httpCode = prev.getResponseCode()
if ('200' != httpCode) {
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage("Expected HTTP 200 for RFC 6960 error envelope, got ${httpCode}")
    return
}

byte[] respBytes = prev.getResponseData()
OCSPResp ocspResp = new OCSPResp(respBytes)
if (ocspResp.getStatus() != OCSPRespBuilder.MALFORMED_REQUEST) {
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage("Expected OCSPResp status 1 (MALFORMED_REQUEST), got ${ocspResp.getStatus()}")
}

