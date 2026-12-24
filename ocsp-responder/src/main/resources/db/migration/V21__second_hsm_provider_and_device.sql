-- =============================================================================
-- V21: Register second independent HSM provider & device (p11-kit-client -> hsm-2)
-- Allows 1 or many HSMs to operate simultaneously via Pattern 2 Runtime Activation.
-- =============================================================================

INSERT IGNORE INTO crypto_providers (code, name, wrapper_type, library_path, library_wrapper_path, enabled, created_at, updated_at)
VALUES (
    'p11kit-hsm2',
    'Remote HSM 2 (p11-kit PKCS#11)',
    'PKCS11J',
    '/usr/lib/pkcs11/p11-kit-client.so',
    NULL,
    1,
    NOW(6),
    NOW(6)
);

INSERT IGNORE INTO crypto_devices (device_id, provider_id, token_label, slot_id, slot_list_index, pool_size, prehash_in_jvm, is_default, enabled, created_at, updated_at)
SELECT
    'hsm-2-primary',
    p.id,
    'ocsp-signing-hsm2',
    NULL,
    0,
    4,
    0,
    0,
    1,
    NOW(6),
    NOW(6)
FROM crypto_providers p
WHERE p.code = 'p11kit-hsm2';

