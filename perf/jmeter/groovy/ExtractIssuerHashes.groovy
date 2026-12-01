import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.openssl.PEMParser

import java.io.FileReader
import java.security.MessageDigest
import java.util.HexFormat

// Extracts exact RFC 6960 SHA-1 issuerNameHashHex and issuerKeyHashHex matching CaSignerMatcher.java
if (args.length < 1) {
    System.err.println('Usage: ExtractIssuerHashes.groovy <signer-cert.pem> [issuer-ca-cert.pem]')
    System.exit(1)
}

def readCert = { String path ->
    new FileReader(path).withCloseable { reader ->
        def parser = new PEMParser(reader)
        def obj = parser.readObject()
        if (obj instanceof X509CertificateHolder) {
            return (X509CertificateHolder) obj
        }
        throw new IllegalArgumentException("File does not contain X509CertificateHolder: ${path}")
    }
}

X509CertificateHolder signerHolder = readCert(args[0])
MessageDigest sha1 = MessageDigest.getInstance('SHA-1')
HexFormat hex = HexFormat.of()

byte[] issuerNameHash
byte[] issuerKeyHash = null

BasicConstraints bc = signerHolder.getExtensions() != null
        ? BasicConstraints.fromExtensions(signerHolder.getExtensions())
        : null

if (bc != null && bc.isCA()) {
    issuerNameHash = sha1.digest(signerHolder.getSubject().getEncoded())
    issuerKeyHash = sha1.digest(signerHolder.getSubjectPublicKeyInfo().getPublicKeyData().getBytes())
} else {
    issuerNameHash = sha1.digest(signerHolder.getIssuer().getEncoded())
    if (signerHolder.getExtensions() != null) {
        AuthorityKeyIdentifier aki = AuthorityKeyIdentifier.fromExtensions(signerHolder.getExtensions())
        if (aki != null && aki.getKeyIdentifier() != null) {
            issuerKeyHash = aki.getKeyIdentifier()
        }
    }
    if (issuerKeyHash == null && args.length >= 2) {
        X509CertificateHolder caHolder = readCert(args[1])
        issuerKeyHash = sha1.digest(caHolder.getSubjectPublicKeyInfo().getPublicKeyData().getBytes())
    }
    if (issuerKeyHash == null) {
        issuerKeyHash = sha1.digest(signerHolder.getIssuer().getEncoded())
    }
}

println("${hex.formatHex(issuerNameHash)},${hex.formatHex(issuerKeyHash)}")

