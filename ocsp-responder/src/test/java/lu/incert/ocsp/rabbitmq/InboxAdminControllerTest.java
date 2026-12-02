package lu.incert.ocsp.rabbitmq;

import lu.incert.ocsp.rabbitmq.controller.InboxAdminController;
import lu.incert.ocsp.rabbitmq.repository.InboxEventRepository;
import lu.incert.ocsp.rabbitmq.service.OutboxReconciliationService;
import lu.incert.ocsp.status.entity.CertificateStatus;
import lu.incert.ocsp.status.entity.RevocationStatus;
import lu.incert.ocsp.status.service.CertificateStatusService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class InboxAdminControllerTest {

    private InboxEventRepository inboxRepository;
    private CertificateStatusService statusService;
    private OutboxReconciliationService reconciliationService;
    private InboxAdminController controller;

    @BeforeEach
    void setUp() {
        inboxRepository = mock(InboxEventRepository.class);
        statusService = mock(CertificateStatusService.class);
        reconciliationService = mock(OutboxReconciliationService.class);
        controller = new InboxAdminController(inboxRepository, statusService, reconciliationService);
    }

    @Test
    @SuppressWarnings("unchecked")
    void getCertificates_usesPaginatedServiceAndReturnsMetadata() {
        RevocationStatus row = RevocationStatus.builder()
                .issuerNameHash(new byte[20])
                .issuerKeyHash(new byte[20])
                .serialNumber(new byte[]{0x01, 0x02})
                .status(CertificateStatus.GOOD)
                .thisUpdate(Instant.now())
                .updatedAt(Instant.now())
                .sourceEventId("evt-1")
                .sequence(1L)
                .build();
        when(statusService.findPaged(0, 25))
                .thenReturn(new PageImpl<>(List.of(row), PageRequest.of(0, 25), 1));

        ResponseEntity<Map<String, Object>> response = controller.getCertificates(0, 25);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        Map<String, Object> body = response.getBody();
        assertThat(body).isNotNull();
        assertThat(body.get("total")).isEqualTo(1L);
        assertThat(body.get("totalPages")).isEqualTo(1);
        assertThat(body.get("page")).isEqualTo(0);
        assertThat(body.get("size")).isEqualTo(25);
        List<Map<String, Object>> certs = (List<Map<String, Object>>) body.get("certificates");
        assertThat(certs).hasSize(1);
        assertThat(certs.get(0).get("serialNumberHex")).isEqualTo("0102");
        verify(statusService, never()).findAll();
    }
}
