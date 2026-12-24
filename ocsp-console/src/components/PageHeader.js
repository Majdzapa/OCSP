import { Group, Box, Title, Text, Breadcrumbs, Anchor } from '@mantine/core';
import { Link } from 'react-router-dom';

/**
 * Consistent enterprise page header with optional breadcrumb trail, title,
 * concise subtitle, and right-aligned action controls.
 */
export function PageHeader({ title, subtitle, breadcrumbs, actions }) {
    return (
        <Group justify="space-between" align="flex-end" wrap="wrap" gap="md" mb="md">
            <Box>
                {Array.isArray(breadcrumbs) && breadcrumbs.length > 0 && (
                    <Breadcrumbs mb={6} fz="xs" c="dimmed">
                        {breadcrumbs.map((crumb) =>
                            crumb.to ? (
                                <Anchor key={crumb.label} component={Link} to={crumb.to} fz="xs" c="dimmed">
                                    {crumb.label}
                                </Anchor>
                            ) : (
                                <Text key={crumb.label} fz="xs" c="gray.4">
                                    {crumb.label}
                                </Text>
                            )
                        )}
                    </Breadcrumbs>
                )}
                <Title order={2} fw={600} fz={{ base: '1.35rem', sm: '1.5rem' }} lh={1.25} c="white">
                    {title}
                </Title>
                {subtitle && (
                    <Text fz="sm" c="dimmed" mt={4}>
                        {subtitle}
                    </Text>
                )}
            </Box>
            {actions && (
                <Group gap="xs" wrap="wrap">
                    {actions}
                </Group>
            )}
        </Group>
    );
}

