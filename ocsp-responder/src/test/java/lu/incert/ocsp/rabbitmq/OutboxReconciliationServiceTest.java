package lu.incert.ocsp.rabbitmq;


import lu.incert.ocsp.rabbitmq.service.OutboxReconciliationService;
import lu.incert.ocsp.status.service.CertificateStatusService;
import lu.incert.ocsp.rabbitmq.config.OcspRabbitMqProperties;
import lu.incert.ocsp.status.entity.CertificateStatus;
import lu.incert.ocsp.rabbitmq.entity.InboxEvent;
import lu.incert.ocsp.status.entity.RevocationStatus;
import lu.incert.ocsp.rabbitmq.entity.ReconciliationManifestState;
import lu.incert.ocsp.rabbitmq.messaging.OutboxManifestEvent;
import lu.incert.ocsp.rabbitmq.repository.InboxEventRepository;
import lu.incert.ocsp.rabbitmq.repository.ReconciliationManifestStateRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.rabbit.core.RabbitTemplate;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OutboxReconciliationServiceTest {

    @Mock
    private InboxEventRepository inboxRepository;

    @Mock
    private CertificateStatusService statusService;

    @Mock
    private RabbitTemplate rabbitTemplate;

    @Mock
    private ReconciliationManifestStateRepository manifestStateRepository;

    private ObjectMapper objectMapper;
    private OcspRabbitMqProperties rabbitProperties;
    private OutboxReconciliationService service;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper().registerModule(new JavaTimeModule());
        rabbitProperties = new OcspRabbitMqProperties();
        rabbitProperties.setExchange("incert.certificate.status");
        rabbitProperties.setReconciliationRequestRoutingKey("incert.reconciliation.request.v1");
        service = new OutboxReconciliationService(inboxRepository, statusService, rabbitTemplate, objectMapper,
                rabbitProperties, manifestStateRepository);
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldReconcileOutboxManifestAgainstInboxAndTriggerRabbitMqReplay() throws Exception {
        rabbitProperties.setAutoReplayEnabled(false);
        OutboxManifestEvent manifest = new OutboxManifestEvent(
                "man-1",
                Instant.now(),
                2,
                3L,
                3L,
                0L,
                List.of("evt-1", "evt-2", "evt-missing"),
                List.of(
                        new OutboxManifestEvent.CertificateDigest("01a2", "GOOD", null, 0L, "evt-1"),
                        new OutboxManifestEvent.CertificateDigest("02b3", "REVOKED", "KEY_COMPROMISE", 1L, "evt-missing")
                )
        );
        service.onOutboxManifest(objectMapper.writeValueAsString(manifest));

        when(inboxRepository.findEventIdsByProcessingStatus(any(), any())).thenReturn(List.of("evt-2"));
        when(inboxRepository.countByProcessingStatus("FAILED")).thenReturn(1L);
        when(inboxRepository.findExistingEventIds(any())).thenReturn(List.of("evt-1", "evt-2"));
        when(inboxRepository.count()).thenReturn(2L);
        when(statusService.countAll()).thenReturn(1L);
        when(statusService.findBySerialNumbers(any())).thenReturn(List.of(
                RevocationStatus.builder()
                        .serialNumber(new BigInteger("01a2", 16).toByteArray())
                        .status(CertificateStatus.GOOD)
                        .sequence(0L)
                        .build()
        ));

        Map<String, Object> report = service.verifyReconciliation();

        assertThat(report.get("synchronized")).isEqualTo(false);
        assertThat(report.get("manifestReceived")).isEqualTo(true);
        assertThat(report.get("outboxTotalEvents")).isEqualTo(3L);
        assertThat((List<String>) report.get("missingInInboxEventIds")).containsExactly("evt-missing");
        assertThat((List<String>) report.get("failedInInboxEventIds")).containsExactly("evt-2");
        assertThat((List<String>) report.get("missingSerials")).containsExactly("02b3");
        assertThat(report.get("matchedCount")).isEqualTo(1);

        Map<String, Object> replayRes = service.triggerReplayViaRabbitMq();
        assertThat(replayRes.get("status")).isEqualTo("REPLAY_REQUESTED_VIA_RABBITMQ");

        ArgumentCaptor<Message> msgCaptor = ArgumentCaptor.forClass(Message.class);
        verify(rabbitTemplate).send(any(), any(), msgCaptor.capture());
        String sentJson = new String(msgCaptor.getValue().getBody(), StandardCharsets.UTF_8);
        assertThat(sentJson).contains("REPLAY_EVENTS").contains("evt-missing").contains("evt-2").contains("02b3");
    }

    @Test
    void isLastReconciliationHealthyReflectsFailedAndManifestStateWithoutSendingAmqp() throws Exception {
        // Initially no failed events and no manifest -> healthy without triggering AMQP
        when(inboxRepository.countByProcessingStatus("FAILED")).thenReturn(0L);
        assertThat(service.isLastReconciliationHealthy()).isTrue();
        verify(rabbitTemplate, org.mockito.Mockito.never()).send(any(), any(), any(Message.class));

        // Failed inbox events -> unhealthy
        when(inboxRepository.countByProcessingStatus("FAILED")).thenReturn(2L);
        assertThat(service.isLastReconciliationHealthy()).isFalse();

        // Clean inbox + synchronized manifest -> healthy
        when(inboxRepository.countByProcessingStatus("FAILED")).thenReturn(0L);
        OutboxManifestEvent healthyManifest = new OutboxManifestEvent(
                "man-ok", Instant.now(), 1, 1L, 1L, 0L,
                List.of("evt-1"),
                List.of(new OutboxManifestEvent.CertificateDigest("01a2", "GOOD", null, 1L, "evt-1"))
        );
        service.onOutboxManifest(objectMapper.writeValueAsString(healthyManifest));
        when(inboxRepository.findExistingEventIds(List.of("evt-1"))).thenReturn(List.of("evt-1"));
        when(statusService.findBySerialNumbers(any())).thenReturn(List.of(
                RevocationStatus.builder()
                        .serialNumber(new BigInteger("01a2", 16).toByteArray())
                        .status(CertificateStatus.GOOD)
                        .sequence(1L)
                        .build()
        ));
        assertThat(service.isLastReconciliationHealthy()).isTrue();
    }

    @Test
    void shouldShareManifestAcrossNodesViaDatabaseState() throws Exception {
        OutboxManifestEvent manifest = new OutboxManifestEvent(
                "man-shared", Instant.now(), 1, 1L, 1L, 0L,
                List.of("evt-1"),
                List.of(new OutboxManifestEvent.CertificateDigest("01a2", "GOOD", null, 1L, "evt-1"))
        );
        String json = objectMapper.writeValueAsString(manifest);
        when(manifestStateRepository.findById(ReconciliationManifestState.SINGLETON_ID))
                .thenReturn(java.util.Optional.empty());

        service.onOutboxManifest(json);

        ArgumentCaptor<ReconciliationManifestState> savedCaptor =
                ArgumentCaptor.forClass(ReconciliationManifestState.class);
        verify(manifestStateRepository).save(savedCaptor.capture());
        ReconciliationManifestState persisted = savedCaptor.getValue();
        assertThat(persisted.getManifestId()).isEqualTo("man-shared");

        // Simulate a second responder node with an empty local AtomicReference reading from MariaDB
        OutboxReconciliationService nodeB = new OutboxReconciliationService(
                inboxRepository, statusService, rabbitTemplate, objectMapper, rabbitProperties, manifestStateRepository);
        when(manifestStateRepository.findById(ReconciliationManifestState.SINGLETON_ID))
                .thenReturn(java.util.Optional.of(persisted));

        assertThat(nodeB.getLatestManifest())
                .isNotNull()
                .extracting(OutboxManifestEvent::manifestId)
                .isEqualTo("man-shared");
    }

    @Test
    void shouldAutomaticallyTriggerRabbitMqReplayWhenManifestDetectsDiscrepancyAndRespectCooldown() throws Exception {
        OutboxManifestEvent manifest = new OutboxManifestEvent(
                "man-auto",
                Instant.now(),
                1,
                2L,
                2L,
                0L,
                List.of("evt-ok", "evt-missing"),
                List.of(
                        new OutboxManifestEvent.CertificateDigest("01a2", "GOOD", null, 0L, "evt-ok"),
                        new OutboxManifestEvent.CertificateDigest("02b3", "REVOKED", "KEY_COMPROMISE", 1L, "evt-missing")
                )
        );

        when(inboxRepository.findExistingEventIds(any())).thenReturn(List.of("evt-ok"));
        when(inboxRepository.findEventIdsByProcessingStatus(any(), any())).thenReturn(List.of());
        when(statusService.findBySerialNumbers(any())).thenReturn(List.of(
                RevocationStatus.builder()
                        .serialNumber(new BigInteger("01a2", 16).toByteArray())
                        .status(CertificateStatus.GOOD)
                        .sequence(0L)
                        .build()
        ));

        String json = objectMapper.writeValueAsString(manifest);
        service.onOutboxManifest(json);

        ArgumentCaptor<Message> msgCaptor = ArgumentCaptor.forClass(Message.class);
        verify(rabbitTemplate, org.mockito.Mockito.times(1)).send(any(), any(), msgCaptor.capture());
        String sentJson = new String(msgCaptor.getValue().getBody(), StandardCharsets.UTF_8);
        assertThat(sentJson).contains("REPLAY_EVENTS").contains("evt-missing").contains("02b3");

        // Second manifest within cooldown window should not spam another replay
        service.onOutboxManifest(json);
        verify(rabbitTemplate, org.mockito.Mockito.times(1)).send(any(), any(), any(Message.class));
    }
}

