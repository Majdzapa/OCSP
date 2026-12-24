package lu.incert.ocsp.client.controller;

import lu.incert.ocsp.client.config.OcspClientProperties;
import lu.incert.ocsp.client.dto.OcspCheckRequest;
import lu.incert.ocsp.client.service.OcspClientService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

class OcspClientControllerSecurityTest {

    private final OcspClientService clientService = mock(OcspClientService.class);

    private OcspClientController controller() {
        OcspClientProperties props = new OcspClientProperties();
        props.setDefaultResponderUrl("http://localhost:8080/ocsp");
        return new OcspClientController(clientService, props);
    }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void nonAdminCannotOverrideResponderUrl() {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("auditor", "N/A",
                        List.of(new SimpleGrantedAuthority("ROLE_AUDITOR"))));

        OcspCheckRequest req = new OcspCheckRequest(
                "01", null, null, null, null, true, "POST", "https://ocsp.example.com/ocsp");

        assertThatThrownBy(() -> controller().checkCertificate(req))
                .isInstanceOf(AccessDeniedException.class);
    }

    @Test
    void adminCannotTargetLoopbackOrLinkLocalMetadataForSsrf() {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("admin", "N/A",
                        List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))));

        OcspCheckRequest metadataReq = new OcspCheckRequest(
                "01", null, null, null, null, true, "POST", "http://169.254.169.254/latest/meta-data/");
        assertThatThrownBy(() -> controller().checkCertificate(metadataReq))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("restricted");

        OcspCheckRequest loopbackReq = new OcspCheckRequest(
                "01", null, null, null, null, true, "POST", "http://127.0.0.1:8089/api/v1/admin/users");
        assertThatThrownBy(() -> controller().checkCertificate(loopbackReq))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("restricted");
    }
}

