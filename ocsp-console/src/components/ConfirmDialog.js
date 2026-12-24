import { Modal, Text, Group, Button, Stack } from '@mantine/core';

/**
 * Accessible confirmation modal replacing browser-native window.confirm().
 */
export function ConfirmDialog({
    opened,
    onClose,
    onConfirm,
    title = 'Confirm action',
    message,
    confirmLabel = 'Confirm',
    confirmColor = 'red',
    loading = false,
}) {
    return (
        <Modal opened={opened} onClose={onClose} title={title} size="sm">
            <Stack gap="md">
                <Text fz="sm" c="gray.3">
                    {message}
                </Text>
                <Group justify="flex-end" gap="xs">
                    <Button variant="default" onClick={onClose} disabled={loading}>
                        Cancel
                    </Button>
                    <Button color={confirmColor} onClick={onConfirm} loading={loading}>
                        {confirmLabel}
                    </Button>
                </Group>
            </Stack>
        </Modal>
    );
}

