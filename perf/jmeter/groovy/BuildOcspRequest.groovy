import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ocsp.CertID
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.cert.ocsp.CertificateID
import org.bouncycastle.cert.ocsp.OCSPReqBuilder

import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Paths
import java.security.SecureRandom
import java.util.Base64
import java.util.HexFormat

// High-speed RFC 6960 DER OCSPRequest builder (compiled once by JMeter via cacheKey=true)
HexFormat hex = HexFormat.of()

byte[] issuerNameHash = hex.parseHex(vars.get('issuerNameHashHex').trim())
byte[] issuerKeyHash  = hex.parseHex(vars.get('issuerKeyHashHex').trim())
String primarySerialHex = vars.get('serialHex').trim()

AlgorithmIdentifier sha1AlgId = new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1, DERNull.INSTANCE)
DEROctetString nameHashOctets = new DEROctetString(issuerNameHash)
DEROctetString keyHashOctets  = new DEROctetString(issuerKeyHash)

int batchSize = Math.max(1, Integer.parseInt(props.getProperty('batchSize', '1')))
boolean includeNonce = Boolean.parseBoolean(props.getProperty('nonce', 'true'))

OCSPReqBuilder reqBuilder = new OCSPReqBuilder()

// Primary CertID from CSV row (carries expectedStatus = GOOD | REVOKED | UNKNOWN)
BigInteger serial0 = new BigInteger(primarySerialHex, 16)
CertID certId0 = new CertID(sha1AlgId, nameHashOctets, keyHashOctets, new ASN1Integer(serial0))
reqBuilder.addRequest(new CertificateID(certId0))

// Optional multi-CertID batching in a single OCSPRequest (RFC 6960 §4.1.1)
for (int i = 1; i < batchSize; i++) {
    BigInteger extraSerial = serial0.add(BigInteger.valueOf(1000000L + i))
    CertID extraCertId = new CertID(sha1AlgId, nameHashOctets, keyHashOctets, new ASN1Integer(extraSerial))
    reqBuilder.addRequest(new CertificateID(extraCertId))
}

if (includeNonce) {
    byte[] nonceBytes = new byte[16]
    new SecureRandom().nextBytes(nonceBytes)
    // RFC 8954: extnValue OCTET STRING wraps a DER OCTET STRING of 1..32 octets
    Extension nonceExt = new Extension(
            OCSPObjectIdentifiers.id_pkix_ocsp_nonce,
            false,
            new DEROctetString(nonceBytes).getEncoded()
    )
    reqBuilder.setRequestExtensions(new Extensions(nonceExt))
    vars.put('expectedNonceHex', hex.formatHex(nonceBytes))
} else {
    vars.remove('expectedNonceHex')
}

byte[] derBytes = reqBuilder.build().getEncoded()

String transport = sampler.getMethod()
if ('GET'.equalsIgnoreCase(transport)) {
    String b64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(derBytes)
    vars.put('ocspReqBase64Url', b64Url)
} else {
    // Write raw binary DER into container RAM tmpfs (/dev/shm) keyed by global JVM thread ID
    long threadId = Thread.currentThread().getId()
    String derFilePath = "/dev/shm/ocsp-req-${threadId}.der"
    Files.write(Paths.get(derFilePath), derBytes)
    vars.put('ocspReqFilePath', derFilePath)
}
