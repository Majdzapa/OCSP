package lu.incert.ocsp.responder;


import lu.incert.ocsp.responder.service.OcspResponderService;
import lu.incert.ocsp.status.service.CertificateStatusService;
import lu.incert.ocsp.responder.config.OcspResponderProperties;
import lu.incert.ocsp.status.entity.CertificateStatus;
import lu.incert.ocsp.status.entity.RevocationReason;
import lu.incert.ocsp.status.entity.RevocationStatus;
import lu.incert.ocsp.signing.hsm.OcspSigner;
import lu.incert.ocsp.signing.hsm.SignerNotConfiguredException;
import lu.incert.ocsp.signing.hsm.UnauthorizedIssuerException;
import lu.incert.ocsp.signing.port.DeviceLockedException;
import lu.incert.ocsp.signing.hsm.SoftwareKeyOcspSigner;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.ocsp.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OcspResponderServiceTest {

    private static KeyPair caKeyPair;
    private static X509CertificateHolder caCertHolder;

    @Mock
    private CertificateStatusService statusService;

    private SoftwareKeyOcspSigner signer;
    private SimpleMeterRegistry meterRegistry;
    private OcspResponderService service;

    @BeforeAll
    static void initCrypto() throws Exception {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC");
        kpg.initialize(2048);
        caKeyPair = kpg.generateKeyPair();

        X500Name name = new X500Name("CN=Test CA,O=Incert,C=CH");
        BigInteger serial = BigInteger.ONE;
        Date notBefore = Date.from(Instant.now().minus(1, ChronoUnit.DAYS));
        Date notAfter = Date.from(Instant.now().plus(365, ChronoUnit.DAYS));

        ContentSigner cs = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(caKeyPair.getPrivate());
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(
            name, serial, notBefore, notAfter, name,
            SubjectPublicKeyInfo.getInstance(caKeyPair.getPublic().getEncoded())
        );
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        caCertHolder = builder.build(cs);
    }

    @BeforeEach
    void setUp() {
        meterRegistry = new SimpleMeterRegistry();
        signer = new SoftwareKeyOcspSigner(
            caKeyPair.getPrivate(),
            new X509CertificateHolder[]{caCertHolder},
            Instant.now().plus(30, ChronoUnit.DAYS)
        );
        service = new OcspResponderService(statusService, signer, meterRegistry, responderProperties());
    }

    @Test
    void shouldReturnGoodStatusForValidCertificate() throws Exception {
        BigInteger targetSerial = BigInteger.valueOf(12345);
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID certId = new CertificateID(digCalcProv.get(CertificateID.HASH_SHA1), caCertHolder, targetSerial);

        when(statusService.findByCertId(any(), any(), any())).thenReturn(Optional.of(
            RevocationStatus.builder()
                .issuerNameHash(certId.getIssuerNameHash())
                .issuerKeyHash(certId.getIssuerKeyHash())
                .serialNumber(targetSerial.toByteArray())
                .status(CertificateStatus.GOOD)
                .thisUpdate(Instant.now())
                .sequence(1)
                .build()
        ));

        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(certId);
        byte[] requestBytes = reqBuilder.build().getEncoded();

        byte[] responseBytes = service.handle(requestBytes);
        assertThat(responseBytes).isNotEmpty();

        OCSPResp response = new OCSPResp(responseBytes);
        assertThat(response.getStatus()).isEqualTo(OCSPRespBuilder.SUCCESSFUL);

        BasicOCSPResp basicResp = (BasicOCSPResp) response.getResponseObject();
        SingleResp singleResp = basicResp.getResponses()[0];
        assertThat(singleResp.getCertStatus()).isEqualTo(org.bouncycastle.cert.ocsp.CertificateStatus.GOOD);
    }

    @Test
    void shouldReturnRevokedStatusForRevokedCertificate() throws Exception {
        BigInteger targetSerial = BigInteger.valueOf(99999);
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID certId = new CertificateID(digCalcProv.get(CertificateID.HASH_SHA1), caCertHolder, targetSerial);

        when(statusService.findByCertId(any(), any(), any())).thenReturn(Optional.of(
            RevocationStatus.builder()
                .issuerNameHash(certId.getIssuerNameHash())
                .issuerKeyHash(certId.getIssuerKeyHash())
                .serialNumber(targetSerial.toByteArray())
                .status(CertificateStatus.REVOKED)
                .revocationTime(Instant.now().minus(1, ChronoUnit.HOURS))
                .revocationReason(RevocationReason.KEY_COMPROMISE.name())
                .thisUpdate(Instant.now())
                .sequence(2)
                .build()
        ));

        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(certId);
        byte[] responseBytes = service.handle(reqBuilder.build().getEncoded());

        OCSPResp response = new OCSPResp(responseBytes);
        assertThat(response.getStatus()).isEqualTo(OCSPRespBuilder.SUCCESSFUL);

        BasicOCSPResp basicResp = (BasicOCSPResp) response.getResponseObject();
        SingleResp singleResp = basicResp.getResponses()[0];
        assertThat(singleResp.getCertStatus()).isInstanceOf(RevokedStatus.class);
    }

    @Test
    void shouldReturnUnknownStatusWhenNotFound() throws Exception {
        BigInteger targetSerial = BigInteger.valueOf(77777);
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID certId = new CertificateID(digCalcProv.get(CertificateID.HASH_SHA1), caCertHolder, targetSerial);

        when(statusService.findByCertId(any(), any(), any())).thenReturn(Optional.empty());

        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(certId);
        byte[] responseBytes = service.handle(reqBuilder.build().getEncoded());

        OCSPResp response = new OCSPResp(responseBytes);
        BasicOCSPResp basicResp = (BasicOCSPResp) response.getResponseObject();
        SingleResp singleResp = basicResp.getResponses()[0];
        assertThat(singleResp.getCertStatus()).isInstanceOf(UnknownStatus.class);
    }

    @Test
    void shouldEchoNonceWhenProvided() throws Exception {
        BigInteger targetSerial = BigInteger.valueOf(55555);
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID certId = new CertificateID(digCalcProv.get(CertificateID.HASH_SHA1), caCertHolder, targetSerial);

        when(statusService.findByCertId(any(), any(), any())).thenReturn(Optional.empty());

        byte[] nonce = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};
        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(certId);
        reqBuilder.setRequestExtensions(new Extensions(new Extension(
            OCSPObjectIdentifiers.id_pkix_ocsp_nonce,
            false,
            new DEROctetString(nonce)
        )));

        byte[] responseBytes = service.handle(reqBuilder.build().getEncoded());
        BasicOCSPResp basicResp = (BasicOCSPResp) new OCSPResp(responseBytes).getResponseObject();
        Extension echoedNonce = basicResp.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
        assertThat(echoedNonce).isNotNull();
    }

    @Test
    void shouldAnswerTryLaterWhenNoSigningCertificateIsConfigured() throws Exception {
        OcspSigner unconfigured = org.mockito.Mockito.mock(OcspSigner.class);
        when(unconfigured.selectSigner(any())).thenThrow(new SignerNotConfiguredException("no active signing certificate"));
        OcspResponderService noSignerService =
                new OcspResponderService(statusService, unconfigured, meterRegistry, responderProperties());

        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID certId = new CertificateID(digCalcProv.get(CertificateID.HASH_SHA1), caCertHolder, BigInteger.valueOf(4242));
        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(certId);

        OCSPResp response = new OCSPResp(noSignerService.handle(reqBuilder.build().getEncoded()));

        assertThat(response.getStatus()).isEqualTo(OCSPRespBuilder.TRY_LATER);
        assertThat(meterRegistry.counter("ocsp.request.error", "reason", "no_signer").count()).isEqualTo(1.0);
    }

    @Test
    void shouldAnswerTryLaterWhenHsmDeviceIsLocked() throws Exception {
        OcspSigner locked = org.mockito.Mockito.mock(OcspSigner.class);
        when(locked.selectSigner(any())).thenThrow(new DeviceLockedException("Crypto device 'softhsm-primary' is LOCKED"));
        OcspResponderService lockedService =
                new OcspResponderService(statusService, locked, meterRegistry, responderProperties());

        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID certId = new CertificateID(digCalcProv.get(CertificateID.HASH_SHA1), caCertHolder, BigInteger.valueOf(5151));
        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(certId);

        OCSPResp response = new OCSPResp(lockedService.handle(reqBuilder.build().getEncoded()));

        assertThat(response.getStatus()).isEqualTo(OCSPRespBuilder.TRY_LATER);
    }

    @Test
    void shouldAnswerUnauthorizedWithoutSigningWhenIssuerHasNoAuthorizedSigner() throws Exception {
        OcspSigner unauthorized = org.mockito.Mockito.mock(OcspSigner.class);
        when(unauthorized.selectSigner(any()))
                .thenThrow(new UnauthorizedIssuerException("No active OCSP signing certificate is authorized for the requested Issuing CA"));
        OcspResponderService strictService =
                new OcspResponderService(statusService, unauthorized, meterRegistry, responderProperties());

        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID certId = new CertificateID(digCalcProv.get(CertificateID.HASH_SHA1), caCertHolder, BigInteger.valueOf(6161));
        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(certId);

        OCSPResp response = new OCSPResp(strictService.handle(reqBuilder.build().getEncoded()));

        assertThat(response.getStatus()).isEqualTo(OCSPRespBuilder.UNAUTHORIZED);
        assertThat(response.getResponseObject()).isNull();
        assertThat(meterRegistry.counter("ocsp.request.error", "reason", "unauthorized").count()).isEqualTo(1.0);
    }

    @Test
    void shouldRejectUnsupportedCriticalRequestAndSingleExtensionsPerRfc6960() throws Exception {
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID certId = new CertificateID(digCalcProv.get(CertificateID.HASH_SHA1), caCertHolder, BigInteger.valueOf(8888));
        ASN1ObjectIdentifier unknownOid = new ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1.99");

        // 1. Critical top-level request extension -> MALFORMED_REQUEST
        OCSPReqBuilder criticalReqBuilder = new OCSPReqBuilder();
        criticalReqBuilder.addRequest(certId);
        criticalReqBuilder.setRequestExtensions(new Extensions(new Extension(
                unknownOid, true, new DEROctetString(new byte[]{1, 2}))));
        OCSPResp criticalResp = new OCSPResp(service.handle(criticalReqBuilder.build().getEncoded()));
        assertThat(criticalResp.getStatus()).isEqualTo(OCSPRespBuilder.MALFORMED_REQUEST);

        // 2. Critical singleRequest extension -> MALFORMED_REQUEST
        OCSPReqBuilder singleCriticalBuilder = new OCSPReqBuilder();
        singleCriticalBuilder.addRequest(certId, new Extensions(new Extension(
                unknownOid, true, new DEROctetString(new byte[]{3, 4}))));
        OCSPResp singleCriticalResp = new OCSPResp(service.handle(singleCriticalBuilder.build().getEncoded()));
        assertThat(singleCriticalResp.getStatus()).isEqualTo(OCSPRespBuilder.MALFORMED_REQUEST);

        // 3. Non-critical unknown extension -> ignored and answered SUCCESSFUL
        when(statusService.findByCertId(any(), any(), any())).thenReturn(Optional.empty());
        OCSPReqBuilder nonCriticalBuilder = new OCSPReqBuilder();
        nonCriticalBuilder.addRequest(certId);
        nonCriticalBuilder.setRequestExtensions(new Extensions(new Extension(
                unknownOid, false, new DEROctetString(new byte[]{5, 6}))));
        OCSPResp nonCriticalResp = new OCSPResp(service.handle(nonCriticalBuilder.build().getEncoded()));
        assertThat(nonCriticalResp.getStatus()).isEqualTo(OCSPRespBuilder.SUCCESSFUL);
    }

    @Test
    void shouldOmitRevocationReasonWhenReasonIsNullOrUnspecifiedPerRfc5280() throws Exception {
        BigInteger serialNullReason = BigInteger.valueOf(11111);
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID certId = new CertificateID(digCalcProv.get(CertificateID.HASH_SHA1), caCertHolder, serialNullReason);

        when(statusService.findByCertId(any(), any(), any())).thenReturn(Optional.of(
                RevocationStatus.builder()
                        .issuerNameHash(certId.getIssuerNameHash())
                        .issuerKeyHash(certId.getIssuerKeyHash())
                        .serialNumber(serialNullReason.toByteArray())
                        .status(CertificateStatus.REVOKED)
                        .revocationTime(Instant.now().minus(1, ChronoUnit.HOURS))
                        .revocationReason(null)
                        .thisUpdate(Instant.now())
                        .sequence(1)
                        .build()
        ));

        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(certId);
        OCSPResp response = new OCSPResp(service.handle(reqBuilder.build().getEncoded()));
        assertThat(response.getStatus()).isEqualTo(OCSPRespBuilder.SUCCESSFUL);

        BasicOCSPResp basicResp = (BasicOCSPResp) response.getResponseObject();
        RevokedStatus revoked = (RevokedStatus) basicResp.getResponses()[0].getCertStatus();
        assertThat(revoked.hasRevocationReason()).isFalse();
    }

    @Test
    void shouldPassSha256CertIdAlgorithmToStatusService() throws Exception {
        BigInteger serial = BigInteger.valueOf(22222);
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID sha256CertId = new CertificateID(
                digCalcProv.get(new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                        org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256)),
                caCertHolder, serial);

        when(statusService.findByCertId(
                org.mockito.ArgumentMatchers.eq(org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256),
                org.mockito.ArgumentMatchers.eq(sha256CertId.getIssuerNameHash()),
                org.mockito.ArgumentMatchers.eq(sha256CertId.getIssuerKeyHash()),
                org.mockito.ArgumentMatchers.eq(serial.toByteArray()),
                any(),
                any())).thenReturn(Optional.of(
                RevocationStatus.builder()
                        .issuerNameHash(sha256CertId.getIssuerNameHash())
                        .issuerKeyHash(sha256CertId.getIssuerKeyHash())
                        .serialNumber(serial.toByteArray())
                        .status(CertificateStatus.GOOD)
                        .thisUpdate(Instant.now())
                        .sequence(1)
                        .build()
        ));

        OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
        reqBuilder.addRequest(sha256CertId);
        OCSPResp response = new OCSPResp(service.handle(reqBuilder.build().getEncoded()));
        assertThat(response.getStatus()).isEqualTo(OCSPRespBuilder.SUCCESSFUL);
        BasicOCSPResp basicResp = (BasicOCSPResp) response.getResponseObject();
        assertThat(basicResp.getResponses()[0].getCertStatus()).isNull(); // null == GOOD in BouncyCastle
    }

    @Test
    void checkReadinessSupportsOneOrManyHsmDevices() {
        lu.incert.ocsp.signing.hsm.OcspSigner multiHsmSigner = org.mockito.Mockito.mock(lu.incert.ocsp.signing.hsm.OcspSigner.class);
        when(multiHsmSigner.getActiveProviderId()).thenReturn("softhsm-primary");
        when(multiHsmSigner.getDefaultProviderId()).thenReturn("softhsm-primary");
        when(multiHsmSigner.getActiveKeyLabel()).thenReturn("key-1");
        when(multiHsmSigner.signingCertDaysUntilExpiry()).thenReturn(30L);

        var hsm1Locked = new lu.incert.ocsp.signing.port.ProviderDeviceInfo(
                "softhsm-primary", "PKCS11J", "/usr/lib/softhsm/libsofthsm2.so", null,
                "ocsp-signing", 0L, "LOCKED", false, "Locked", java.util.List.of(), java.util.Map.of());
        var hsm2Active = new lu.incert.ocsp.signing.port.ProviderDeviceInfo(
                "hsm-2-primary", "PKCS11J", "/usr/lib/pkcs11/p11-kit-client.so", null,
                "ocsp-signing-hsm2", 1L, "ACTIVE", true, "Active", java.util.List.of("key-2"), java.util.Map.of());

        // 1 of 2 HSMs active -> READY
        when(multiHsmSigner.listProviders()).thenReturn(java.util.List.of(hsm1Locked, hsm2Active));
        var multiService = new OcspResponderService(statusService, multiHsmSigner, meterRegistry, responderProperties());
        var readyStatus = multiService.checkReadiness();
        assertThat(readyStatus.ocspReady()).isTrue();
        assertThat(readyStatus.providerId()).isEqualTo("hsm-2-primary");
        assertThat(readyStatus.detail()).contains("1/2 active HSM device(s)");

        // Both HSMs locked -> 503 HSM_DEVICE_LOCKED
        var hsm2Locked = new lu.incert.ocsp.signing.port.ProviderDeviceInfo(
                "hsm-2-primary", "PKCS11J", "/usr/lib/pkcs11/p11-kit-client.so", null,
                "ocsp-signing-hsm2", 1L, "LOCKED", false, "Locked", java.util.List.of(), java.util.Map.of());
        when(multiHsmSigner.listProviders()).thenReturn(java.util.List.of(hsm1Locked, hsm2Locked));
        var lockedStatus = multiService.checkReadiness();
        assertThat(lockedStatus.ocspReady()).isFalse();
        assertThat(lockedStatus.status()).isEqualTo("HSM_DEVICE_LOCKED");
    }


    @Test
    void shouldEnforceRfc9654NonceLengthBounds() throws Exception {
        BigInteger serial = BigInteger.valueOf(33333);
        CertificateID certId = new CertificateID(
                new JcaDigestCalculatorProviderBuilder().setProvider("BC").build().get(CertificateID.HASH_SHA1),
                caCertHolder, serial);
        when(statusService.findByCertId(any(), any(), any())).thenReturn(Optional.empty());

        // 128-octet nonce (RFC 9654 max) -> accepted and echoed
        byte[] nonce128 = new byte[128];
        java.util.Arrays.fill(nonce128, (byte) 0x5A);
        OCSPReqBuilder req128 = new OCSPReqBuilder();
        req128.addRequest(certId);
        req128.setRequestExtensions(new org.bouncycastle.asn1.x509.Extensions(
                new org.bouncycastle.asn1.x509.Extension(
                        org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false,
                        new org.bouncycastle.asn1.DEROctetString(nonce128))));
        OCSPResp resp128 = new OCSPResp(service.handle(req128.build().getEncoded()));
        assertThat(resp128.getStatus()).isEqualTo(OCSPRespBuilder.SUCCESSFUL);
        BasicOCSPResp basic128 = (BasicOCSPResp) resp128.getResponseObject();
        assertThat(basic128.getExtension(org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers.id_pkix_ocsp_nonce)).isNotNull();

        // 129-octet nonce (exceeds RFC 9654 max) -> MALFORMED_REQUEST
        byte[] nonce129 = new byte[129];
        java.util.Arrays.fill(nonce129, (byte) 0x5B);
        OCSPReqBuilder req129 = new OCSPReqBuilder();
        req129.addRequest(certId);
        req129.setRequestExtensions(new org.bouncycastle.asn1.x509.Extensions(
                new org.bouncycastle.asn1.x509.Extension(
                        org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false,
                        new org.bouncycastle.asn1.DEROctetString(nonce129))));
        OCSPResp resp129 = new OCSPResp(service.handle(req129.build().getEncoded()));
        assertThat(resp129.getStatus()).isEqualTo(OCSPRespBuilder.MALFORMED_REQUEST);

        // 0-octet nonce (below RFC 9654 min of 1) -> MALFORMED_REQUEST
        OCSPReqBuilder req0 = new OCSPReqBuilder();
        req0.addRequest(certId);
        req0.setRequestExtensions(new org.bouncycastle.asn1.x509.Extensions(
                new org.bouncycastle.asn1.x509.Extension(
                        org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false,
                        new org.bouncycastle.asn1.DEROctetString(new byte[0]))));
        OCSPResp resp0 = new OCSPResp(service.handle(req0.build().getEncoded()));
        assertThat(resp0.getStatus()).isEqualTo(OCSPRespBuilder.MALFORMED_REQUEST);
    }

    private static OcspResponderProperties responderProperties() {
        OcspResponderProperties properties = new OcspResponderProperties();
        properties.setNextUpdateWindow(Duration.ofHours(24));
        properties.setMaxRequestBytes(10 * 1024);
        properties.setMaxCertIds(10);
        properties.setMaxNonceOctets(128);
        return properties;
    }
}
