package lu.incert.ocsp.signing;

import lu.incert.ocsp.signing.controller.OcspSignerController;
import lu.incert.ocsp.signing.dto.SignerCertImportRequest;
import lu.incert.ocsp.signing.dto.SignerDto;
import lu.incert.ocsp.signing.service.OcspSignerManagementService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class OcspSignerControllerTest {

    private OcspSignerManagementService signerService;
    private OcspSignerController controller;
    private Authentication agentAuth;
    private Authentication adminAuth;

    @BeforeEach
    void setUp() {
        signerService = mock(OcspSignerManagementService.class);
        controller = new OcspSignerController(signerService);
        agentAuth = new UsernamePasswordAuthenticationToken(
                "agent", null, List.of(new SimpleGrantedAuthority("ROLE_AGENT")));
        adminAuth = new UsernamePasswordAuthenticationToken(
                "admin", null, List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));
    }

    @Test
    void importCertificate_consistentNullActivateImmediatelyBehaviorForAgentAndAdmin() {
        SignerCertImportRequest omittedActivateReq = new SignerCertImportRequest("-----BEGIN CERTIFICATE-----\n...", null, null);
        SignerCertImportRequest explicitActivateReq = new SignerCertImportRequest("-----BEGIN CERTIFICATE-----\n...", null, true);

        SignerDto stagedDto = new SignerDto(
                1L, "s1", "Signer 1", "CERT_IMPORTED", "CN=Signer 1",
                List.of(), "k1", "RSA", 2048, "SHA256withRSA", false,
                List.of(), true, null, null, true, null, false, null, null, null);
        when(signerService.importCertificate(1L, omittedActivateReq)).thenReturn(stagedDto);
        when(signerService.importCertificateForKey(1L, 10L, omittedActivateReq)).thenReturn(stagedDto);
        when(signerService.importCertificate(1L, explicitActivateReq)).thenReturn(stagedDto);

        // Agent omitting activateImmediately succeeds (treated consistently as false/stage-only on BOTH endpoints)
        assertThat(controller.importCertificate(1L, omittedActivateReq, agentAuth).getStatusCode())
                .isEqualTo(HttpStatus.OK);
        assertThat(controller.importKeyCertificate(1L, 10L, omittedActivateReq, agentAuth).getStatusCode())
                .isEqualTo(HttpStatus.OK);

        // Agent explicitly requesting activateImmediately=true is forbidden on BOTH endpoints
        assertThat(controller.importCertificate(1L, explicitActivateReq, agentAuth).getStatusCode())
                .isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(controller.importKeyCertificate(1L, 10L, explicitActivateReq, agentAuth).getStatusCode())
                .isEqualTo(HttpStatus.FORBIDDEN);

        // Admin explicitly requesting activateImmediately=true succeeds
        ResponseEntity<?> adminRes = controller.importCertificate(1L, explicitActivateReq, adminAuth);
        assertThat(adminRes.getStatusCode()).isEqualTo(HttpStatus.OK);
        verify(signerService, times(1)).importCertificate(1L, explicitActivateReq);
    }

    @Test
    void getCsr_generateIfMissingForbiddenForAuditor() {
        Authentication auditorAuth = new UsernamePasswordAuthenticationToken(
                "auditor", null, List.of(new SimpleGrantedAuthority("ROLE_AUDITOR")));
        when(signerService.getCsr(1L, false)).thenReturn(java.util.Optional.empty());

        // Auditor reading existing CSR (generateIfMissing=false) is allowed
        assertThat(controller.getCsr(1L, false, auditorAuth).getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);

        // Auditor attempting to mutate/generate CSR via GET ?generateIfMissing=true is forbidden
        assertThat(controller.getCsr(1L, true, auditorAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        verify(signerService, never()).getCsr(1L, true);

        // Agent attempting ?generateIfMissing=true is allowed
        when(signerService.getCsr(1L, true)).thenReturn(java.util.Optional.empty());
        assertThat(controller.getCsr(1L, true, agentAuth).getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        verify(signerService, times(1)).getCsr(1L, true);
    }
}

