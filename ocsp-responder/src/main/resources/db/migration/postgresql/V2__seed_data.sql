-- =============================================================================
-- PostgreSQL Seed Data (V2)
-- =============================================================================

INSERT INTO roles (name, description) VALUES
    ('ROLE_ADMIN', 'Full administrative access: user management, signing certificate activation/deactivation/deletion, CSR generation, and audit'),
    ('ROLE_AGENT', 'Operational agent access: generate HSM CSRs, import signing certificates, trigger renewal CSRs and reconciliation'),
    ('ROLE_AUDITOR', 'Read-only audit access: dashboard metrics, revocation feed, inbox audit, validity reports, and certificate checker')
ON CONFLICT (name) DO NOTHING;

INSERT INTO crypto_providers (code, name, wrapper_type, library_path, library_wrapper_path, enabled) VALUES
    ('softhsm2', 'SoftHSM v2 (PKCS11J)', 'PKCS11J', '/usr/lib/softhsm/libsofthsm2.so', NULL, TRUE),
    ('p11kit-hsm2', 'Remote HSM 2 (p11-kit PKCS#11)', 'PKCS11J', '/usr/lib/pkcs11/p11-kit-client.so', NULL, TRUE)
ON CONFLICT (code) DO NOTHING;

INSERT INTO crypto_devices (device_id, provider_id, token_label, slot_id, slot_list_index, pool_size, prehash_in_jvm, is_default, enabled)
SELECT 'softhsm-primary', id, 'ocsp-signing', NULL, 0, 4, FALSE, TRUE, TRUE
FROM crypto_providers WHERE code = 'softhsm2'
ON CONFLICT (device_id) DO NOTHING;

INSERT INTO crypto_devices (device_id, provider_id, token_label, slot_id, slot_list_index, pool_size, prehash_in_jvm, is_default, enabled)
SELECT 'softhsm-secondary', id, 'ocsp-signing-2', NULL, 1, 4, FALSE, FALSE, TRUE
FROM crypto_providers WHERE code = 'softhsm2'
ON CONFLICT (device_id) DO NOTHING;

INSERT INTO crypto_devices (device_id, provider_id, token_label, slot_id, slot_list_index, pool_size, prehash_in_jvm, is_default, enabled)
SELECT 'hsm-2-primary', id, 'ocsp-signing-hsm2', NULL, 0, 4, FALSE, FALSE, TRUE
FROM crypto_providers WHERE code = 'p11kit-hsm2'
ON CONFLICT (device_id) DO NOTHING;

