-- =============================================================================
-- V20: Optional SHA-256 CertID hashes on revocation_status + Cluster-shared
--      reconciliation_manifest_state table
-- =============================================================================

ALTER TABLE revocation_status
    ADD COLUMN issuer_name_hash_sha256 BINARY(32) NULL AFTER issuer_key_hash,
    ADD COLUMN issuer_key_hash_sha256  BINARY(32) NULL AFTER issuer_name_hash_sha256;

CREATE INDEX idx_revocation_status_sha256_cert_id
    ON revocation_status (issuer_name_hash_sha256, issuer_key_hash_sha256, serial_number);

CREATE TABLE IF NOT EXISTS reconciliation_manifest_state (
    id                    TINYINT      NOT NULL PRIMARY KEY,
    manifest_id           VARCHAR(128) NOT NULL,
    generated_at          DATETIME(3)  NULL,
    total_certificates    INT          NOT NULL DEFAULT 0,
    total_outbox_events   BIGINT       NOT NULL DEFAULT 0,
    sent_outbox_events    BIGINT       NOT NULL DEFAULT 0,
    pending_outbox_events BIGINT       NOT NULL DEFAULT 0,
    manifest_json         LONGTEXT     NOT NULL,
    updated_at            DATETIME(3)  NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

