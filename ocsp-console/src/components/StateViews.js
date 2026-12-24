import { Alert, Box, Center, Group, Loader, Paper, Stack, Text, ThemeIcon } from '@mantine/core';
import { IconAlertCircle, IconInbox } from '@tabler/icons-react';

export function LoadingState({ label = 'Loading data...' }) {
    return (
        <Center py="xl">
            <Stack align="center" gap="xs">
                <Loader size="sm" color="indigo" />
                <Text fz="sm" c="dimmed">{label}</Text>
            </Stack>
        </Center>
    );
}

export function EmptyState({ title = 'No records found', description, action }) {
    return (
        <Paper
            p="xl"
            radius="md"
            withBorder
            style={{ backgroundColor: 'var(--mantine-color-dark-6)', textAlign: 'center' }}
        >
            <Stack align="center" gap="xs">
                <ThemeIcon size={40} radius="md" variant="light" color="gray">
                    <IconInbox size={20} />
                </ThemeIcon>
                <Text fw={600} fz="sm" c="white">{title}</Text>
                {description && (
                    <Text fz="xs" c="dimmed" maw={420}>{description}</Text>
                )}
                {action && <Box mt="xs">{action}</Box>}
            </Stack>
        </Paper>
    );
}

export function ErrorAlert({ title = 'Operation failed', message, onClose }) {
    if (!message) {
        return null;
    }
    return (
        <Alert
            icon={<IconAlertCircle size={16} />}
            title={title}
            color="red"
            variant="light"
            withCloseButton={Boolean(onClose)}
            onClose={onClose}
        >
            {message}
        </Alert>
    );
}

export function DetailRow({ label, value, mono = false }) {
    if (value === null || value === undefined || value === '') {
        return null;
    }
    return (
        <Group
            justify="space-between"
            align="flex-start"
            wrap="wrap"
            gap={4}
            py={8}
            style={{ borderBottom: '1px solid var(--mantine-color-dark-4)' }}
        >
            <Text fz="sm" c="dimmed" style={{ minWidth: 140 }}>
                {label}
            </Text>
            <Text
                fz={mono ? 'xs' : 'sm'}
                ff={mono ? 'var(--font-mono)' : 'inherit'}
                style={{ wordBreak: 'break-all' }}
            >
                {value}
            </Text>
        </Group>
    );
}

