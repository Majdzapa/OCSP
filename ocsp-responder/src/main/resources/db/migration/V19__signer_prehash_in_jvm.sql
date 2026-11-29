-- =============================================================================
-- Incert OCSP Subsystem — Flyway Migration V19: Per-Signer JVM Pre-Hash Option
-- Allows configuring `prehash_in_jvm` independently on each OCSP Signer while
-- keeping algorithm choice (RSA/EC, key size, signature algorithm) on the Signer.
-- =============================================================================

ALTER TABLE ocsp_signers
    ADD COLUMN IF NOT EXISTS prehash_in_jvm BOOLEAN NOT NULL DEFAULT FALSE AFTER signature_algorithm;

