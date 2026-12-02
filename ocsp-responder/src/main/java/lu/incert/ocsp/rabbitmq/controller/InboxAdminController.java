package lu.incert.ocsp.rabbitmq.controller;


import org.springframework.security.access.prepost.PreAuthorize;
import lu.incert.ocsp.shared.config.OpenApiConfig;
import lu.incert.ocsp.rabbitmq.entity.InboxEvent;
import lu.incert.ocsp.status.entity.RevocationStatus;
import lu.incert.ocsp.rabbitmq.repository.InboxEventRepository;
import lu.incert.ocsp.status.service.CertificateStatusService;
import lu.incert.ocsp.rabbitmq.service.OutboxReconciliationService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.*;

@Slf4j
@RestController
@RequestMapping("/api/v1/admin")
@RequiredArgsConstructor
@Tag(name = "Inbox & Reconciliation", description = "Endpoints for inspecting RabbitMQ inbox events and verifying internal inbox-to-status table parity")
@SecurityRequirement(name = OpenApiConfig.BASIC_AUTH_SCHEME)
@SecurityRequirement(name = OpenApiConfig.BEARER_AUTH_SCHEME)
public class InboxAdminController {

    private final InboxEventRepository inboxRepository;
    private final CertificateStatusService statusService;
    private final OutboxReconciliationService reconciliationService;

    @Operation(summary = "List replicated certificate statuses",
               description = "Returns a paginated slice of certificates replicated into the OCSP responder database via RabbitMQ events")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Replicated certificate statuses returned successfully"),
        @ApiResponse(responseCode = "401", description = "Unauthorized")
    })
    @GetMapping("/certificates")
    @PreAuthorize("hasPermission(null, 'INBOX_READ')")
    public ResponseEntity<Map<String, Object>> getCertificates(
            @Parameter(description = "Page number (zero-based)", example = "0")
            @RequestParam(value = "page", defaultValue = "0") int page,
            @Parameter(description = "Page size (1..200)", example = "50")
            @RequestParam(value = "size", defaultValue = "50") int size) {
        HexFormat hex = HexFormat.of();
        Page<RevocationStatus> paged = statusService.findPaged(page, size);
        List<Map<String, Object>> items = paged.getContent().stream().map(r -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("serialNumberHex", hex.formatHex(r.getSerialNumber()));
            m.put("issuerNameHashHex", hex.formatHex(r.getIssuerNameHash()));
            m.put("issuerKeyHashHex", hex.formatHex(r.getIssuerKeyHash()));
            m.put("status", r.getStatus().name());
            m.put("revocationReason", r.getRevocationReason());
            m.put("revocationTime", r.getRevocationTime() != null ? r.getRevocationTime().toString() : null);
            m.put("thisUpdate", r.getThisUpdate() != null ? r.getThisUpdate().toString() : null);
            m.put("updatedAt", r.getUpdatedAt() != null ? r.getUpdatedAt().toString() : null);
            m.put("sourceEventId", r.getSourceEventId());
            m.put("sequence", r.getSequence());
            return m;
        }).toList();
        return ResponseEntity.ok(Map.of(
                "certificates", items,
                "total", paged.getTotalElements(),
                "totalPages", paged.getTotalPages(),
                "page", paged.getNumber(),
                "size", paged.getSize()
        ));
    }

    @Operation(summary = "Get inbox events", description = "Retrieves paginated list of certificate status change events received by the responder via RabbitMQ")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Inbox events page returned successfully"),
        @ApiResponse(responseCode = "401", description = "Unauthorized")
    })
    @GetMapping("/inbox")
    @PreAuthorize("hasPermission(null, 'INBOX_READ')")
    public ResponseEntity<Map<String, Object>> getInboxEvents(
            @Parameter(description = "Page number (zero-based)", example = "0")
            @RequestParam(value = "page", defaultValue = "0") int page,
            @Parameter(description = "Page size", example = "50")
            @RequestParam(value = "size", defaultValue = "50") int size,
            @Parameter(description = "Filter by certificate serial hex")
            @RequestParam(value = "serial", required = false) String serial) {

        if (serial != null && !serial.isBlank()) {
            List<InboxEvent> list = inboxRepository.findByCertificateSerialContainingIgnoreCaseOrderByReceivedAtDesc(serial.trim());
            return ResponseEntity.ok(Map.of(
                    "events", list,
                    "total", list.size(),
                    "page", 0,
                    "size", list.size()
            ));
        }

        Page<InboxEvent> paged = inboxRepository.findAllByOrderByReceivedAtDesc(
                PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 200)));

        return ResponseEntity.ok(Map.of(
                "events", paged.getContent(),
                "total", paged.getTotalElements(),
                "totalPages", paged.getTotalPages(),
                "page", paged.getNumber(),
                "size", paged.getSize()
        ));
    }

    @Operation(summary = "Get inbox processing statistics", description = "Returns aggregated statistics of inbox messages: total received, processed, skipped, duplicates, and errors")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Statistics returned successfully"),
        @ApiResponse(responseCode = "401", description = "Unauthorized")
    })
    @GetMapping("/inbox/stats")
    @PreAuthorize("hasPermission(null, 'INBOX_READ')")
    public ResponseEntity<Map<String, Object>> getInboxStats() {
        long total = inboxRepository.count();
        long processed = inboxRepository.countByProcessingStatus("PROCESSED");
        long duplicate = inboxRepository.countByProcessingStatus("DUPLICATE");
        long skipped = inboxRepository.countByProcessingStatus("SKIPPED");
        long failed = inboxRepository.countByProcessingStatus("FAILED");

        return ResponseEntity.ok(Map.of(
                "totalReceived", total,
                "processed", processed,
                "duplicate", duplicate,
                "skipped", skipped,
                "failed", failed
        ));
    }

    @Operation(summary = "Verify synchronization between KMS Outbox, RabbitMQ Inbox, and Responder DB",
               description = "Compares the KMS Outbox manifest received via RabbitMQ against ocsp.inbox_event and ocsp.revocation_status (purely event-driven, no REST calls to KMS)")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Reconciliation report returned successfully"),
        @ApiResponse(responseCode = "401", description = "Unauthorized")
    })
    @GetMapping("/reconciliation/verify")
    @PreAuthorize("hasPermission(null, 'INBOX_READ')")
    public ResponseEntity<Map<String, Object>> verifyReconciliation() {
        return ResponseEntity.ok(reconciliationService.verifyReconciliation());
    }

    @Operation(summary = "Request replay of missing or failed Outbox events via RabbitMQ",
               description = "Publishes a REPLAY_EVENTS command over RabbitMQ asking KMS to re-emit missing or failed outbox events (zero REST calls)")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Replay command published to RabbitMQ"),
        @ApiResponse(responseCode = "401", description = "Unauthorized")
    })
    @PostMapping("/reconciliation/replay")
    @PreAuthorize("hasPermission(null, 'INBOX_REPLAY')")
    public ResponseEntity<Map<String, Object>> replayMissingEvents() {
        return ResponseEntity.ok(reconciliationService.triggerReplayViaRabbitMq());
    }
}

