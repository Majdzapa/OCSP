-- =============================================================================
-- MariaDB / MySQL Clean Baseline Schema (V1)
-- Consolidated from V1..V21 with zero ALTER TABLE statements for fresh deployments.
-- =============================================================================

CREATE TABLE IF NOT EXISTS revocation_status (
    id                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    issuer_name_hash        BINARY(20)      NOT NULL COMMENT 'SHA-1 of issuer DN (RFC 6960 CertID)',
    issuer_key_hash         BINARY(20)      NOT NULL COMMENT 'SHA-1 of issuer public key (RFC 6960 CertID)',
    issuer_name_hash_sha256 BINARY(32)      NULL     COMMENT 'Optional SHA-256 of issuer DN (RFC 6960 CertID)',
    issuer_key_hash_sha256  BINARY(32)      NULL     COMMENT 'Optional SHA-256 of issuer public key (RFC 6960 CertID)',
    serial_number           VARBINARY(64)   NOT NULL COMMENT 'Certificate serial number bytes',
    status                  VARCHAR(20)     NOT NULL DEFAULT 'GOOD',
    revocation_time         DATETIME(3)     NULL     COMMENT 'Time revocation took effect; NULL when GOOD',
    revocation_reason       VARCHAR(40)     NULL     COMMENT 'RFC 5280 reason string, e.g. KEY_COMPROMISE',
    this_update             DATETIME(3)     NOT NULL COMMENT 'thisUpdate field for OCSP responses',
    updated_at              DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    source_event_id         VARCHAR(64)     NOT NULL COMMENT 'Idempotency key from KMS domain event',
    sequence                BIGINT          NOT NULL DEFAULT 0 COMMENT 'Monotonic per-certificate sequence counter',
    PRIMARY KEY (id),
    UNIQUE KEY uq_cert_id (issuer_name_hash, issuer_key_hash, serial_number),
    UNIQUE KEY uq_source_event (source_event_id),
    KEY idx_revocation_status_sha256_cert_id (issuer_name_hash_sha256, issuer_key_hash_sha256, serial_number)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cert_event_audit (
    event_id      VARCHAR(64)   NOT NULL,
    event_type    VARCHAR(40)   NOT NULL,
    serial_number VARBINARY(64) NOT NULL,
    received_at   DATETIME(3)   NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    processed_at  DATETIME(3)   NULL,
    status        VARCHAR(20)   NOT NULL DEFAULT 'RECEIVED',
    error_message TEXT          NULL,
    PRIMARY KEY (event_id),
    KEY idx_received_at (received_at),
    KEY idx_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ocsp_signing_cert (
    id                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    serial_number     VARBINARY(64)   NOT NULL,
    not_before        DATETIME(3)     NOT NULL,
    not_after         DATETIME(3)     NOT NULL,
    is_active         TINYINT(1)      NOT NULL DEFAULT 1,
    kms_key_reference VARCHAR(128)    NOT NULL,
    created_at        DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    hsm_key_label     VARCHAR(128)    NOT NULL DEFAULT 'ocsp-signing-key',
    PRIMARY KEY (id),
    KEY idx_not_after (not_after),
    KEY idx_is_active (is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS inbox_event (
    event_id           VARCHAR(64)  NOT NULL,
    event_type         VARCHAR(64)  NOT NULL DEFAULT 'CERTIFICATE_STATUS_CHANGED',
    certificate_serial VARCHAR(128) NOT NULL,
    status             VARCHAR(32)  NOT NULL,
    revocation_reason  VARCHAR(64)  NULL,
    revocation_time    DATETIME(3)  NULL,
    sequence           BIGINT       NOT NULL DEFAULT 0,
    payload            TEXT         NULL,
    received_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    processed_at       DATETIME(3)  NULL,
    processing_status  VARCHAR(32)  NOT NULL DEFAULT 'RECEIVED',
    error_message      TEXT         NULL,
    delivery_tag       BIGINT       NULL,
    consumer_queue     VARCHAR(128) NULL,
    redelivered        TINYINT(1)   NULL,
    PRIMARY KEY (event_id),
    KEY idx_inbox_serial (certificate_serial),
    KEY idx_inbox_received (received_at),
    KEY idx_inbox_status (processing_status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS reconciliation_manifest_state (
    id                    TINYINT      NOT NULL,
    manifest_id           VARCHAR(128) NOT NULL,
    generated_at          DATETIME(3)  NULL,
    total_certificates    INT          NOT NULL DEFAULT 0,
    total_outbox_events   BIGINT       NOT NULL DEFAULT 0,
    sent_outbox_events    BIGINT       NOT NULL DEFAULT 0,
    pending_outbox_events BIGINT       NOT NULL DEFAULT 0,
    manifest_json         TEXT         NOT NULL,
    updated_at            DATETIME(3)  NOT NULL,
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS signing_certificates (
    id                  BIGINT       NOT NULL AUTO_INCREMENT,
    alias               VARCHAR(100) NOT NULL,
    provider_id         VARCHAR(100) NOT NULL DEFAULT 'default',
    key_label           VARCHAR(100) NOT NULL,
    certificate_pem     TEXT         NOT NULL,
    subject_dn          VARCHAR(500) NOT NULL,
    issuer_dn           VARCHAR(500) NOT NULL,
    serial_number       VARCHAR(100) NOT NULL,
    not_before          DATETIME(3)  NULL,
    not_after           DATETIME(3)  NULL,
    signature_algorithm VARCHAR(50)  NOT NULL,
    active              TINYINT(1)   NOT NULL DEFAULT 0,
    created_at          TIMESTAMP    NULL DEFAULT CURRENT_TIMESTAMP,
    activated_at        TIMESTAMP    NULL DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_sign_cert_alias (alias),
    KEY idx_sign_cert_active (active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS users (
    id               CHAR(36)     NOT NULL,
    external_id      VARCHAR(255) NULL,
    auth_source      VARCHAR(20)  NOT NULL,
    username         VARCHAR(100) NOT NULL,
    email            VARCHAR(255) NULL,
    email_verified   TINYINT(1)   NOT NULL DEFAULT 0,
    full_name        VARCHAR(255) NULL,
    enabled          TINYINT(1)   NOT NULL DEFAULT 1,
    password_hash    VARCHAR(255) NULL,
    tenant_id        VARCHAR(100) NOT NULL DEFAULT 'default',
    preferences_json TEXT         NULL,
    deleted_at       TIMESTAMP    NULL DEFAULT NULL,
    created_at       TIMESTAMP    NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP    NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_external_id (external_id),
    KEY idx_users_email (email),
    KEY idx_users_auth_source (auth_source),
    KEY idx_users_deleted_at (deleted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS roles (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    name        VARCHAR(64)  NOT NULL,
    description VARCHAR(255) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_roles_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_roles (
    user_id CHAR(36) NOT NULL,
    role_id BIGINT   NOT NULL,
    PRIMARY KEY (user_id, role_id),
    KEY fk_user_roles_role (role_id),
    CONSTRAINT fk_user_roles_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS identity_outbox (
    id         CHAR(36)      NOT NULL,
    user_id    CHAR(36)      NOT NULL,
    operation  VARCHAR(50)   NOT NULL,
    payload    TEXT          NOT NULL,
    attempts   INT           NOT NULL DEFAULT 0,
    last_error VARCHAR(1000) NULL,
    processed  TINYINT(1)    NOT NULL DEFAULT 0,
    created_at TIMESTAMP     NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP     NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_identity_outbox_processed (processed, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_certificates (
    id                 CHAR(36)     NOT NULL,
    user_id            CHAR(36)     NOT NULL,
    serial_number_hex  VARCHAR(128) NOT NULL,
    fingerprint_sha256 VARCHAR(64)  NOT NULL,
    subject_dn         VARCHAR(512) NOT NULL,
    issuer_dn          VARCHAR(512) NOT NULL,
    certificate_pem    TEXT         NOT NULL,
    not_before         DATETIME(3)  NULL,
    not_after          DATETIME(3)  NULL,
    revoked            TINYINT(1)   NOT NULL DEFAULT 0,
    created_at         TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_user_cert_fingerprint (fingerprint_sha256),
    KEY idx_user_cert_user_id (user_id),
    KEY idx_user_cert_serial (serial_number_hex),
    CONSTRAINT fk_user_cert_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS trusted_cas (
    id                 CHAR(36)     NOT NULL,
    alias              VARCHAR(128) NOT NULL,
    subject_dn         VARCHAR(512) NOT NULL,
    issuer_dn          VARCHAR(512) NOT NULL,
    serial_number_hex  VARCHAR(128) NOT NULL,
    fingerprint_sha256 VARCHAR(64)  NOT NULL,
    certificate_pem    TEXT         NOT NULL,
    not_before         DATETIME(3)  NULL,
    not_after          DATETIME(3)  NULL,
    enabled            TINYINT(1)   NOT NULL DEFAULT 1,
    created_at         TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_trusted_ca_alias (alias),
    UNIQUE KEY uk_trusted_ca_fingerprint (fingerprint_sha256)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS crypto_providers (
    id                   BIGINT       NOT NULL AUTO_INCREMENT,
    code                 VARCHAR(64)  NOT NULL,
    name                 VARCHAR(150) NOT NULL,
    wrapper_type         VARCHAR(40)  NOT NULL DEFAULT 'PKCS11J',
    library_path         VARCHAR(500) NOT NULL,
    library_wrapper_path VARCHAR(500) NULL,
    enabled              TINYINT(1)   NOT NULL DEFAULT 1,
    created_at           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_crypto_providers_code (code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS crypto_devices (
    id              BIGINT       NOT NULL AUTO_INCREMENT,
    device_id       VARCHAR(100) NOT NULL,
    provider_id     BIGINT       NOT NULL,
    token_label     VARCHAR(150) NULL,
    slot_id         BIGINT       NULL,
    slot_list_index INT          NOT NULL DEFAULT 0,
    pool_size       INT          NOT NULL DEFAULT 4,
    prehash_in_jvm  TINYINT(1)   NOT NULL DEFAULT 0,
    is_default      TINYINT(1)   NOT NULL DEFAULT 0,
    enabled         TINYINT(1)   NOT NULL DEFAULT 1,
    created_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_crypto_devices_device_id (device_id),
    KEY fk_crypto_devices_provider (provider_id),
    CONSTRAINT fk_crypto_devices_provider FOREIGN KEY (provider_id) REFERENCES crypto_providers (id) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ocsp_signers (
    id                     BIGINT       NOT NULL AUTO_INCREMENT,
    code                   VARCHAR(100) NOT NULL,
    name                   VARCHAR(150) NOT NULL,
    status                 VARCHAR(32)  NOT NULL DEFAULT 'DRAFT',
    subject_dn             VARCHAR(500) NOT NULL,
    key_id                 BIGINT       NULL,
    key_label              VARCHAR(150) NOT NULL,
    key_algorithm          VARCHAR(32)  NOT NULL DEFAULT 'RSA',
    key_size               INT          NOT NULL DEFAULT 3072,
    signature_algorithm    VARCHAR(64)  NOT NULL DEFAULT 'SHA256withRSA',
    prehash_in_jvm         TINYINT(1)   NOT NULL DEFAULT 0,
    csr_pem                TEXT         NULL,
    csr_generated_at       DATETIME(6)  NULL,
    certificate_pem        TEXT         NULL,
    cert_subject_dn        VARCHAR(500) NULL,
    cert_issuer_dn         VARCHAR(500) NULL,
    cert_serial_number     VARCHAR(128) NULL,
    cert_not_before        DATETIME(6)  NULL,
    cert_not_after         DATETIME(6)  NULL,
    signing_certificate_id BIGINT       NULL,
    active                 TINYINT(1)   NOT NULL DEFAULT 0,
    activated_at           DATETIME(6)  NULL,
    created_at             DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at             DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_ocsp_signers_code (code),
    KEY idx_ocsp_signers_key (key_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ocsp_keys (
    id                     BIGINT       NOT NULL AUTO_INCREMENT,
    key_label              VARCHAR(150) NOT NULL,
    cka_id_hex             VARCHAR(300) NULL,
    token_device_id        BIGINT       NULL,
    signer_id              BIGINT       NULL,
    key_algorithm          VARCHAR(32)  NOT NULL,
    key_size               INT          NOT NULL,
    public_key_pem         TEXT         NOT NULL,
    public_key_sha1        VARCHAR(64)  NOT NULL,
    csr_pem                TEXT         NULL,
    csr_generated_at       DATETIME(6)  NULL,
    certificate_pem        TEXT         NULL,
    cert_subject_dn        VARCHAR(500) NULL,
    cert_issuer_dn         VARCHAR(500) NULL,
    cert_serial_number     VARCHAR(128) NULL,
    cert_not_before        DATETIME(6)  NULL,
    cert_not_after         DATETIME(6)  NULL,
    signing_certificate_id BIGINT       NULL,
    active                 TINYINT(1)   NOT NULL DEFAULT 0,
    activated_at           DATETIME(6)  NULL,
    generated_at           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    created_at             DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_ocsp_keys_label (key_label),
    KEY fk_ocsp_keys_token_device (token_device_id),
    KEY fk_ocsp_keys_signer (signer_id),
    CONSTRAINT fk_ocsp_keys_signer FOREIGN KEY (signer_id) REFERENCES ocsp_signers (id) ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_ocsp_keys_token_device FOREIGN KEY (token_device_id) REFERENCES crypto_devices (id) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ocsp_signer_tokens (
    id              BIGINT      NOT NULL AUTO_INCREMENT,
    signer_id       BIGINT      NOT NULL,
    token_device_id BIGINT      NOT NULL,
    priority_order  INT         NOT NULL DEFAULT 0,
    role            VARCHAR(32) NOT NULL DEFAULT 'PRIMARY',
    PRIMARY KEY (id),
    UNIQUE KEY uq_ocsp_signer_tokens (signer_id, token_device_id),
    KEY fk_ocsp_signer_tokens_device (token_device_id),
    CONSTRAINT fk_ocsp_signer_tokens_device FOREIGN KEY (token_device_id) REFERENCES crypto_devices (id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_ocsp_signer_tokens_signer FOREIGN KEY (signer_id) REFERENCES ocsp_signers (id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

