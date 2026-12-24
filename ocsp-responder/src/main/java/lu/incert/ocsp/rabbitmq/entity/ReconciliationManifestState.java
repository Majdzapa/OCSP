package lu.incert.ocsp.rabbitmq.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

/**
 * Cluster-shared persistence for the latest KMS Outbox manifest received via RabbitMQ,
 * ensuring every responder node reports identical reconciliation status.
 */
@Entity
@Table(name = "reconciliation_manifest_state")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ReconciliationManifestState {

    public static final byte SINGLETON_ID = 1;

    @Id
    private Byte id;

    @Column(name = "manifest_id", nullable = false, length = 128)
    private String manifestId;

    @Column(name = "generated_at")
    private Instant generatedAt;

    @Column(name = "total_certificates", nullable = false)
    private int totalCertificates;

    @Column(name = "total_outbox_events", nullable = false)
    private long totalOutboxEvents;

    @Column(name = "sent_outbox_events", nullable = false)
    private long sentOutboxEvents;

    @Column(name = "pending_outbox_events", nullable = false)
    private long pendingOutboxEvents;

    @JdbcTypeCode(SqlTypes.LONGVARCHAR)
    @Column(name = "manifest_json", nullable = false)
    private String manifestJson;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;
}

