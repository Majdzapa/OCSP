import React from 'react';
import { Badge, Tooltip } from '@mantine/core';

const KEY_STATUS_META = {
    ACTIVE: {
        color: 'green',
        variant: 'filled',
        label: 'ACTIVE',
        help: 'Key is unlocked in its HSM token and actively signing RFC 6960 OCSP responses.',
    },
    READY: {
        color: 'teal',
        variant: 'light',
        label: 'READY',
        help: 'CA-signed X.509 certificate is imported and verified. Ready for 1-click activation.',
    },
    CSR_PENDING: {
        color: 'cyan',
        variant: 'outline',
        label: 'CSR PENDING',
        help: 'Private key & PKCS#10 CSR generated in HSM. Sign the CSR in your CA and import the certificate.',
    },
    INACTIVE: {
        color: 'gray',
        variant: 'light',
        label: 'STANDBY',
        help: 'Key exists in MariaDB/HSM but is not currently signing traffic.',
    },
    EXPIRED: {
        color: 'red',
        variant: 'filled',
        label: 'EXPIRED',
        help: 'The X.509 signing certificate for this key has expired. Generate a new key & CSR to rotate.',
    },
    UNAVAILABLE: {
        color: 'orange',
        variant: 'outline',
        label: 'UNAVAILABLE',
        help: 'The backing HSM Crypto Token is deactivated/LOCKED. Activate the token with its PIN to use this key.',
    },
};

const SIGNER_STATUS_META = {
    ACTIVE: {
        color: 'green',
        variant: 'filled',
        label: 'ACTIVE',
        help: 'Signer has at least one ACTIVE key on an unlocked HSM token and is serving OCSP requests.',
    },
    TOKEN_LOCKED: {
        color: 'orange',
        variant: 'filled',
        label: 'TOKEN DEACTIVATED',
        help: 'Signer is enabled, but its HSM Crypto Token is LOCKED (C_Logout). Unlock the token with PIN to resume signing.',
    },
    CERT_IMPORTED: {
        color: 'teal',
        variant: 'light',
        label: 'CERT IMPORTED',
        help: 'CA-signed OCSP certificate is imported. Activate the signer or key to start signing.',
    },
    CSR_GENERATED: {
        color: 'cyan',
        variant: 'light',
        label: 'CSR READY',
        help: 'PKCS#10 CSR generated. Have your Issuing CA sign it, then import the certificate.',
    },
    EXPIRED: {
        color: 'red',
        variant: 'filled',
        label: 'EXPIRED',
        help: 'The active signing certificate has expired. Rotate to a new key & certificate.',
    },
    DRAFT: {
        color: 'gray',
        variant: 'light',
        label: 'DRAFT',
        help: 'Signer created with bound HSM token(s), no key/CSR generated yet.',
    },
};

export function KeyStatusBadge({ status, size = 'sm' }) {
    const meta = KEY_STATUS_META[status] || KEY_STATUS_META.UNAVAILABLE;
    return (
        <Tooltip
            label={meta.help}
            multiline
            w={260}
            withArrow
            events={{ hover: true, focus: true, touch: true }}
        >
            <Badge color={meta.color} variant={meta.variant} size={size} style={{ cursor: 'help' }}>
                {meta.label}
            </Badge>
        </Tooltip>
    );
}

export function SignerStatusBadge({ status, size = 'sm' }) {
    const meta = SIGNER_STATUS_META[status] || {
        ...SIGNER_STATUS_META.DRAFT,
        label: status || 'DRAFT',
    };
    return (
        <Tooltip
            label={meta.help}
            multiline
            w={260}
            withArrow
            events={{ hover: true, focus: true, touch: true }}
        >
            <Badge color={meta.color} variant={meta.variant} size={size} style={{ cursor: 'help' }}>
                {meta.label}
            </Badge>
        </Tooltip>
    );
}

