import React from 'react';
import { Tooltip, ThemeIcon } from '@mantine/core';
import { IconInfoCircle } from '@tabler/icons-react';

/**
 * Accessible contextual help tooltip supporting hover, keyboard focus, and touch tap.
 */
export function InfoTooltip({ label, size = 14, width = 260, color = 'gray' }) {
    return (
        <Tooltip
            label={label}
            multiline
            w={width}
            withArrow
            events={{ hover: true, focus: true, touch: true }}
        >
            <ThemeIcon
                variant="transparent"
                color={color}
                size={size + 4}
                tabIndex={0}
                role="img"
                aria-label={typeof label === 'string' ? label : 'More information'}
                style={{ cursor: 'help', verticalAlign: 'middle', display: 'inline-flex' }}
            >
                <IconInfoCircle size={size} />
            </ThemeIcon>
        </Tooltip>
    );
}

/**
 * Tooltip wrapper that also works reliably when its child button/ActionIcon is disabled.
 */
export function ActionTooltip({ label, children, width = 240, disabled = false }) {
    if (!label || disabled) {
        return children;
    }
    return (
        <Tooltip
            label={label}
            multiline={typeof label === 'string' && label.length > 48}
            w={typeof label === 'string' && label.length > 48 ? width : undefined}
            withArrow
            events={{ hover: true, focus: true, touch: true }}
        >
            <span style={{ display: 'inline-flex' }}>{children}</span>
        </Tooltip>
    );
}

