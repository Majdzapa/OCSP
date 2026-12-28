package lu.incert.ocsp.rabbitmq.service;


import lu.incert.ocsp.status.service.CertificateStatusService;
import lu.incert.ocsp.rabbitmq.config.OcspRabbitMqProperties;
import lu.incert.ocsp.rabbitmq.entity.InboxEvent;
import lu.incert.ocsp.rabbitmq.entity.ReconciliationManifestState;
import lu.incert.ocsp.status.entity.RevocationStatus;
import lu.incert.ocsp.rabbitmq.messaging.OutboxManifestEvent;
import lu.incert.ocsp.rabbitmq.messaging.ReconciliationCommandMessage;
import lu.incert.ocsp.rabbitmq.repository.InboxEventRepository;
import lu.incert.ocsp.rabbitmq.repository.ReconciliationManifestStateRepository;
import lu.incert.ocsp.shared.usecase.CanonicalizeSerialHexUseCase;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageProperties;
import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Purely event-driven Outbox <-> Inbox reconciliation service.
 * <p>
 * Consumes {@link OutboxManifestEvent} messages broadcast by KMS over RabbitMQ, persists the latest
 * manifest in MariaDB ({@code reconciliation_manifest_state}) so all cluster nodes share a single view,
 * and compares KMS Outbox event IDs and certificate digests against {@code ocsp.inbox_event} and
 * {@code ocsp.revocation_status} without making any HTTP/REST call to KMS.
 * When missing, failed, or stale events are found, can publish a {@link ReconciliationCommandMessage}
 * over RabbitMQ asking KMS to replay them.
 */
@Slf4j
@Service
public class OutboxReconciliationService {

    private final InboxEventRepository inboxRepository;
    private final CertificateStatusService statusService;
    private final RabbitTemplate rabbitTemplate;
    private final ObjectMapper objectMapper;
    private final OcspRabbitMqProperties rabbitProperties;
    private final ReconciliationManifestStateRepository manifestStateRepository;

    private final AtomicReference<OutboxManifestEvent> latestManifestRef = new AtomicReference<>();
    private final AtomicReference<Instant> lastAutoReplayAt = new AtomicReference<>();

    public OutboxReconciliationService(
            InboxEventRepository inboxRepository,
            CertificateStatusService statusService,
            RabbitTemplate rabbitTemplate,
            ObjectMapper objectMapper,
            OcspRabbitMqProperties rabbitProperties) {
        this(inboxRepository, statusService, rabbitTemplate, objectMapper, rabbitProperties, null);
    }

    @Autowired
    public OutboxReconciliationService(
            InboxEventRepository inboxRepository,
            CertificateStatusService statusService,
            RabbitTemplate rabbitTemplate,
            ObjectMapper objectMapper,
            OcspRabbitMqProperties rabbitProperties,
            @Autowired(required = false) ReconciliationManifestStateRepository manifestStateRepository) {
        this.inboxRepository = inboxRepository;
        this.statusService = statusService;
        this.rabbitTemplate = rabbitTemplate;
        this.objectMapper = objectMapper;
        this.rabbitProperties = rabbitProperties;
        this.manifestStateRepository = manifestStateRepository;
    }

    @RabbitListener(queues = "${ocsp.rabbitmq.reconciliation-manifest-queue}")
    public void onOutboxManifest(String payload) {
        try {
            OutboxManifestEvent manifest = objectMapper.readValue(payload, OutboxManifestEvent.class);
            latestManifestRef.set(manifest);
            if (manifestStateRepository != null) {
                manifestStateRepository.save(ReconciliationManifestState.builder()
                        .id(ReconciliationManifestState.SINGLETON_ID)
                        .manifestId(manifest.manifestId() != null ? manifest.manifestId() : "unknown")
                        .generatedAt(manifest.generatedAt())
                        .totalCertificates(manifest.totalCertificates())
                        .totalOutboxEvents(manifest.totalOutboxEvents())
                        .sentOutboxEvents(manifest.sentOutboxEvents())
                        .pendingOutboxEvents(manifest.pendingOutboxEvents())
                        .manifestJson(payload)
                        .updatedAt(Instant.now())
                        .build());
            }
            log.debug("Received KMS Outbox manifest via RabbitMQ: id={} certs={} outboxEvents={}",
                    manifest.manifestId(), manifest.totalCertificates(), manifest.totalOutboxEvents());
            autoReplayIfDiscrepancyDetected(manifest);
        } catch (Exception e) {
            log.warn("Failed to parse OutboxManifestEvent from RabbitMQ: {}", e.getMessage());
        }
    }

    private void autoReplayIfDiscrepancyDetected(OutboxManifestEvent manifest) {
        if (!rabbitProperties.isAutoReplayEnabled() || manifest == null) {
            return;
        }
        Instant now = Instant.now();
        java.time.Duration cooldown = rabbitProperties.getAutoReplayCooldown() != null
                ? rabbitProperties.getAutoReplayCooldown()
                : java.time.Duration.ofSeconds(15);
        Instant previous = lastAutoReplayAt.get();
        if (previous != null && now.isBefore(previous.plus(cooldown))) {
            return;
        }

        HexFormat hex = HexFormat.of();
        List<String> missingInInbox = findMissingInboxEventIds(manifest);
        List<String> failedInInbox = inboxRepository.findEventIdsByProcessingStatus(
                "FAILED", PageRequest.of(0, FAILED_INBOX_SAMPLE_LIMIT));
        ManifestDiff diff = compareManifestCertificates(manifest, hex);

        Set<String> eventIdsToReplay = new LinkedHashSet<>();
        eventIdsToReplay.addAll(missingInInbox);
        eventIdsToReplay.addAll(failedInInbox);

        Set<String> serialsToReplay = new LinkedHashSet<>(diff.missingSerials());
        for (Map<String, Object> m : diff.mismatches()) {
            Object s = m.get("serialNumberHex");
            if (s != null) {
                serialsToReplay.add(s.toString());
            }
        }

        if (eventIdsToReplay.isEmpty() && serialsToReplay.isEmpty()) {
            return;
        }
        if (!lastAutoReplayAt.compareAndSet(previous, now)) {
            return;
        }

        log.info("Auto-reconciliation detected discrepancy (missingEvents={}, failedEvents={}, missingSerials={}, mismatches={}); publishing REPLAY_EVENTS via RabbitMQ",
                missingInInbox.size(), failedInInbox.size(), diff.missingSerials().size(), diff.mismatches().size());
        publishCommand(new ReconciliationCommandMessage(
                "REPLAY_EVENTS",
                now,
                List.copyOf(eventIdsToReplay),
                List.copyOf(serialsToReplay)
        ));
    }

    public OutboxManifestEvent getLatestManifest() {
        if (manifestStateRepository != null) {
            try {
                Optional<ReconciliationManifestState> stored =
                        manifestStateRepository.findById(ReconciliationManifestState.SINGLETON_ID);
                if (stored.isPresent() && stored.get().getManifestJson() != null) {
                    OutboxManifestEvent parsed =
                            objectMapper.readValue(stored.get().getManifestJson(), OutboxManifestEvent.class);
                    latestManifestRef.set(parsed);
                    return parsed;
                }
            } catch (Exception e) {
                log.warn("Failed to load cluster-shared Outbox manifest from MariaDB: {}", e.getMessage());
            }
        }
        return latestManifestRef.get();
    }

    public void requestManifestViaRabbitMq() {
        publishCommand(new ReconciliationCommandMessage("REQUEST_MANIFEST", Instant.now(), List.of(), List.of()));
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> triggerReplayViaRabbitMq() {
        Map<String, Object> report = verifyReconciliation();
        List<String> missingInInbox = (List<String>) report.getOrDefault("missingInInboxEventIds", List.of());
        List<String> failedInInbox = (List<String>) report.getOrDefault("failedInInboxEventIds", List.of());
        List<String> missingSerials = (List<String>) report.getOrDefault("missingSerials", List.of());
        List<Map<String, Object>> mismatches = (List<Map<String, Object>>) report.getOrDefault("statusMismatches", List.of());

        Set<String> eventIdsToReplay = new LinkedHashSet<>();
        eventIdsToReplay.addAll(missingInInbox);
        eventIdsToReplay.addAll(failedInInbox);

        Set<String> serialsToReplay = new LinkedHashSet<>(missingSerials);
        for (Map<String, Object> m : mismatches) {
            Object s = m.get("serialNumberHex");
            if (s != null) {
                serialsToReplay.add(s.toString());
            }
        }

        ReconciliationCommandMessage cmd = new ReconciliationCommandMessage(
                "REPLAY_EVENTS",
                Instant.now(),
                List.copyOf(eventIdsToReplay),
                List.copyOf(serialsToReplay)
        );
        publishCommand(cmd);

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("status", "REPLAY_REQUESTED_VIA_RABBITMQ");
        res.put("requestedEventIds", eventIdsToReplay);
        res.put("requestedSerials", serialsToReplay);
        res.put("requestedAt", cmd.requestedAt().toString());
        return res;
    }

    private void publishCommand(ReconciliationCommandMessage cmd) {
        try {
            String json = objectMapper.writeValueAsString(cmd);
            MessageProperties props = new MessageProperties();
            props.setContentType(MessageProperties.CONTENT_TYPE_JSON);
            props.setContentEncoding(StandardCharsets.UTF_8.name());
            props.setMessageId(UUID.randomUUID().toString());
            rabbitTemplate.send(rabbitProperties.getExchange(), rabbitProperties.getReconciliationRequestRoutingKey(),
                    new Message(json.getBytes(StandardCharsets.UTF_8), props));
        } catch (Exception e) {
            log.warn("Could not publish reconciliation command {} to RabbitMQ: {}", cmd.command(), e.getMessage());
        }
    }

    private static final int RECONCILE_BATCH_SIZE = 500;
    private static final int FAILED_INBOX_SAMPLE_LIMIT = 1000;

    /**
     * Read-only reconciliation health check used by the admin dashboard without triggering outbound AMQP requests.
     */
    public boolean isLastReconciliationHealthy() {
        if (inboxRepository.countByProcessingStatus("FAILED") > 0) {
            return false;
        }
        OutboxManifestEvent manifest = getLatestManifest();
        if (manifest == null) {
            return true;
        }
        if (manifest.pendingOutboxEvents() > 0) {
            return false;
        }
        HexFormat hex = HexFormat.of();
        if (!findMissingInboxEventIds(manifest).isEmpty()) {
            return false;
        }
        ManifestDiff diff = compareManifestCertificates(manifest, hex);
        return diff.missingSerials().isEmpty() && diff.mismatches().isEmpty();
    }

    public Map<String, Object> verifyReconciliation() {
        OutboxManifestEvent manifest = getLatestManifest();
        if (manifest == null) {
            requestManifestViaRabbitMq();
        }

        HexFormat hex = HexFormat.of();
        List<String> failedInInboxEventIds = inboxRepository.findEventIdsByProcessingStatus(
                "FAILED", PageRequest.of(0, FAILED_INBOX_SAMPLE_LIMIT));
        long failedInInboxTotal = inboxRepository.countByProcessingStatus("FAILED");

        List<String> missingInInboxEventIds = findMissingInboxEventIds(manifest);

        List<String> missingSerials = new ArrayList<>();
        List<Map<String, Object>> mismatches = new ArrayList<>();
        int matched = 0;
        int fallbackSampleTotal = 0;

        if (manifest != null && manifest.certificates() != null) {
            ManifestDiff diff = compareManifestCertificates(manifest, hex);
            missingSerials.addAll(diff.missingSerials());
            mismatches.addAll(diff.mismatches());
            matched = diff.matched();
        } else {
            // Bounded fallback to latest Inbox page vs Responder DB until the first RabbitMQ Outbox manifest arrives
            List<InboxEvent> recentInbox = inboxRepository.findAllByOrderByReceivedAtDesc(
                    PageRequest.of(0, RECONCILE_BATCH_SIZE)).getContent();
            Map<String, InboxEvent> latestInboxBySerial = new LinkedHashMap<>();
            for (InboxEvent ev : recentInbox) {
                if ("FAILED".equalsIgnoreCase(ev.getProcessingStatus())) continue;
                String canonicalSerial = canonicalHex(ev.getCertificateSerial());
                if (canonicalSerial.isEmpty()) continue;
                InboxEvent current = latestInboxBySerial.get(canonicalSerial);
                if (current == null
                        || ev.getSequence() > current.getSequence()
                        || (ev.getSequence() == current.getSequence()
                            && ev.getReceivedAt() != null
                            && (current.getReceivedAt() == null || ev.getReceivedAt().isAfter(current.getReceivedAt())))) {
                    latestInboxBySerial.put(canonicalSerial, ev);
                }
            }
            fallbackSampleTotal = latestInboxBySerial.size();
            Map<String, RevocationStatus> responderMap = loadResponderMapForSerialHexes(latestInboxBySerial.keySet(), hex);
            for (Map.Entry<String, InboxEvent> entry : latestInboxBySerial.entrySet()) {
                String serialHex = entry.getKey();
                String expectedStatus = String.valueOf(entry.getValue().getStatus());
                RevocationStatus rc = responderMap.get(serialHex);
                if (rc == null) {
                    missingSerials.add(serialHex);
                } else {
                    String respStatus = rc.getStatus().name();
                    if (!expectedStatus.equalsIgnoreCase(respStatus)) {
                        mismatches.add(Map.of(
                                "serialNumberHex", serialHex,
                                "kmsStatus", expectedStatus,
                                "responderStatus", respStatus
                        ));
                    } else {
                        matched++;
                    }
                }
            }
        }

        long inboxCount = inboxRepository.count();
        long responderTotal = statusService.countAll();
        long outboxTotalEvents = manifest != null ? manifest.totalOutboxEvents() : inboxCount;
        long outboxSentEvents = manifest != null ? manifest.sentOutboxEvents() : inboxCount;
        long outboxPendingEvents = manifest != null ? manifest.pendingOutboxEvents() : 0L;
        int kmsTotal = manifest != null ? manifest.totalCertificates() : fallbackSampleTotal;

        boolean isSynchronized = missingSerials.isEmpty()
                && mismatches.isEmpty()
                && missingInInboxEventIds.isEmpty()
                && failedInInboxTotal == 0
                && outboxPendingEvents == 0;

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("synchronized", isSynchronized);
        result.put("manifestReceived", manifest != null);
        result.put("manifestGeneratedAt", manifest != null && manifest.generatedAt() != null ? manifest.generatedAt().toString() : null);
        result.put("outboxTotalEvents", outboxTotalEvents);
        result.put("outboxSentEvents", outboxSentEvents);
        result.put("outboxPendingEvents", outboxPendingEvents);
        result.put("missingInInboxCount", missingInInboxEventIds.size());
        result.put("missingInInboxEventIds", missingInInboxEventIds);
        result.put("failedInInboxCount", failedInInboxTotal);
        result.put("failedInInboxEventIds", failedInInboxEventIds);
        result.put("kmsTotal", kmsTotal);
        result.put("responderTotal", responderTotal);
        result.put("inboxEventsReceived", inboxCount);
        result.put("matchedCount", matched);
        result.put("missingCount", missingSerials.size());
        result.put("missingSerials", missingSerials);
        result.put("mismatchCount", mismatches.size());
        result.put("statusMismatches", mismatches);
        result.put("verifiedAt", Instant.now().toString());
        return result;
    }

    private List<String> findMissingInboxEventIds(OutboxManifestEvent manifest) {
        List<String> missing = new ArrayList<>();
        if (manifest != null && manifest.outboxEventIds() != null && !manifest.outboxEventIds().isEmpty()) {
            Set<String> presentEventIds = new HashSet<>();
            List<String> outboxIds = manifest.outboxEventIds();
            for (int i = 0; i < outboxIds.size(); i += RECONCILE_BATCH_SIZE) {
                List<String> chunk = outboxIds.subList(i, Math.min(i + RECONCILE_BATCH_SIZE, outboxIds.size()));
                presentEventIds.addAll(inboxRepository.findExistingEventIds(chunk));
            }
            for (String outboxEventId : outboxIds) {
                if (!presentEventIds.contains(outboxEventId)) {
                    missing.add(outboxEventId);
                }
            }
        }
        return missing;
    }

    private ManifestDiff compareManifestCertificates(OutboxManifestEvent manifest, HexFormat hex) {
        List<String> missingSerials = new ArrayList<>();
        List<Map<String, Object>> mismatches = new ArrayList<>();
        int matched = 0;
        if (manifest != null && manifest.certificates() != null) {
            Map<String, RevocationStatus> responderMap = loadResponderMapForManifest(manifest.certificates(), hex);
            for (OutboxManifestEvent.CertificateDigest cert : manifest.certificates()) {
                String serialHex = canonicalHex(cert.serialNumberHex());
                if (serialHex.isEmpty()) continue;

                String expectedStatus = String.valueOf(cert.status());
                RevocationStatus rc = responderMap.get(serialHex);
                if (rc == null) {
                    missingSerials.add(serialHex);
                } else {
                    String respStatus = rc.getStatus().name();
                    if (!expectedStatus.equalsIgnoreCase(respStatus) || rc.getSequence() < cert.sequence()) {
                        Map<String, Object> mismatch = new LinkedHashMap<>();
                        mismatch.put("serialNumberHex", serialHex);
                        mismatch.put("kmsStatus", expectedStatus);
                        mismatch.put("responderStatus", respStatus);
                        mismatch.put("kmsSequence", cert.sequence());
                        mismatch.put("responderSequence", rc.getSequence());
                        mismatches.add(mismatch);
                    } else {
                        matched++;
                    }
                }
            }
        }
        return new ManifestDiff(missingSerials, mismatches, matched);
    }

    private record ManifestDiff(List<String> missingSerials, List<Map<String, Object>> mismatches, int matched) {}

    private Map<String, RevocationStatus> loadResponderMapForManifest(
            List<OutboxManifestEvent.CertificateDigest> certificates, HexFormat hex) {
        List<String> serialHexes = new ArrayList<>(certificates.size());
        for (OutboxManifestEvent.CertificateDigest cert : certificates) {
            String s = canonicalHex(cert.serialNumberHex());
            if (!s.isEmpty()) {
                serialHexes.add(s);
            }
        }
        return loadResponderMapForSerialHexes(serialHexes, hex);
    }

    private Map<String, RevocationStatus> loadResponderMapForSerialHexes(
            Collection<String> serialHexes, HexFormat hex) {
        Map<String, RevocationStatus> responderMap = new HashMap<>();
        if (serialHexes.isEmpty()) {
            return responderMap;
        }
        List<byte[]> allSerialBytes = new ArrayList<>(serialHexes.size());
        for (String s : serialHexes) {
            allSerialBytes.add(CanonicalizeSerialHexUseCase.toCanonicalSerialBytes(s));
        }
        for (int i = 0; i < allSerialBytes.size(); i += RECONCILE_BATCH_SIZE) {
            List<byte[]> chunk = allSerialBytes.subList(i, Math.min(i + RECONCILE_BATCH_SIZE, allSerialBytes.size()));
            for (RevocationStatus r : statusService.findBySerialNumbers(chunk)) {
                String sHex = canonicalHex(hex.formatHex(r.getSerialNumber()));
                if (!sHex.isEmpty()) {
                    responderMap.put(sHex, r);
                }
            }
        }
        return responderMap;
    }

    private static String canonicalHex(String rawSerial) {
        return CanonicalizeSerialHexUseCase.toCanonicalSerialHex(rawSerial);
    }
}

