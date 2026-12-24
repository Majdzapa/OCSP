import { createTheme } from '@mantine/core';

export const mantineTheme = createTheme({
    primaryColor: 'indigo',
    fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif",
    fontFamilyMonospace: "'JetBrains Mono', 'Fira Code', ui-monospace, SFMono-Regular, Menlo, monospace",
    defaultRadius: 'sm',
    colors: {
        dark: [
            '#f1f5f9', // 0: primary text
            '#94a3b8', // 1: secondary text
            '#64748b', // 2: muted text
            '#334155', // 3: strong border
            '#1e293b', // 4: hairline border
            '#131b2c', // 5: elevated surface
            '#0e1525', // 6: card / nav surface
            '#090e1a', // 7: app canvas
            '#060a13', // 8: deep inset
            '#03050a', // 9: darkest
        ],
    },
    headings: {
        fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif",
        fontWeight: '600',
    },
    shadows: {
        xs: '0 1px 2px rgba(15, 23, 42, 0.08)',
        sm: '0 2px 6px rgba(15, 23, 42, 0.12)',
        md: '0 4px 16px rgba(15, 23, 42, 0.16)',
        xl: '0 10px 28px rgba(15, 23, 42, 0.22)',
    },
    components: {
        Card: {
            defaultProps: {
                radius: 'md',
                withBorder: true,
            },
        },
        Table: {
            defaultProps: {
                verticalSpacing: 'sm',
                horizontalSpacing: 'md',
            },
            styles: {
                th: {
                    fontSize: '0.74rem',
                    fontWeight: 600,
                    textTransform: 'uppercase',
                    letterSpacing: '0.04em',
                    color: 'var(--mantine-color-dimmed)',
                    whiteSpace: 'nowrap',
                },
                td: {
                    fontSize: '0.84rem',
                },
            },
        },
        Modal: {
            defaultProps: {
                radius: 'md',
                centered: true,
            },
        },
        Button: {
            defaultProps: {
                radius: 'sm',
            },
            styles: {
                root: {
                    fontWeight: 500,
                },
            },
        },
        Badge: {
            defaultProps: {
                radius: 'sm',
            },
            styles: {
                root: {
                    flexShrink: 0,
                },
            },
        },
    },
});
