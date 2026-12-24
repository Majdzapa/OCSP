import React from 'react';
import { Container, Paper, Title, Text, Button, Stack } from '@mantine/core';

/**
 * Prevents uncaught React render errors from leaving a blank white/dark screen.
 */
export class ErrorBoundary extends React.Component {
    constructor(props) {
        super(props);
        this.state = { error: null };
    }

    static getDerivedStateFromError(error) {
        return { error };
    }

    componentDidCatch(error, info) {
        console.error('UI ErrorBoundary caught:', error, info);
    }

    render() {
        if (this.state.error) {
            return (
                <Container size="sm" py="xl">
                    <Paper withBorder p="lg" radius="md">
                        <Stack gap="sm">
                            <Title order={3} c="red.4">Unexpected UI Error</Title>
                            <Text fz="sm" c="dimmed">
                                {this.state.error?.message || 'An unexpected rendering error occurred.'}
                            </Text>
                            <Button
                                size="sm"
                                color="indigo"
                                onClick={() => {
                                    this.setState({ error: null });
                                    window.location.reload();
                                }}
                                w="fit-content"
                            >
                                Reload Console
                            </Button>
                        </Stack>
                    </Paper>
                </Container>
            );
        }
        return this.props.children;
    }
}

