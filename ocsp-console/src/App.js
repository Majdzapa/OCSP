import { Routes, Route, Navigate, NavLink as RouterNavLink, useLocation } from 'react-router-dom';
import { AppShell, Box, Group, Stack, Text, ThemeIcon, Tooltip, Button, Badge, Avatar, Divider, NavLink as MantineNavLink, ScrollArea, Burger, Menu, UnstyledButton, ActionIcon, useMantineColorScheme, useComputedColorScheme, } from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconDashboard, IconShieldX, IconCertificate, IconSearch, IconCircleFilled, IconLogout, IconExternalLink, IconInbox, IconBook, IconClock, IconUsers, IconShieldCheck, IconCpu, IconApps, IconChevronRight, IconShieldLock, IconApi, IconKey, IconSun, IconMoon, } from '@tabler/icons-react';
import { DashboardPage } from './pages/DashboardPage';
import { RevocationFeed } from './pages/RevocationFeed';
import { SigningCertificatesPage } from './pages/SigningCertificatesPage';
import { SigningCertValidityPage } from './pages/SigningCertValidityPage';
import { CertCheckerPage } from './pages/CertCheckerPage';
import { InboxAuditPage } from './pages/InboxAuditPage';
import { UserManagementPage } from './pages/UserManagementPage';
import { TrustedCasPage } from './pages/TrustedCasPage';
import { CryptoDevicesPage } from './pages/CryptoDevicesPage';
import { SignersPage } from './pages/SignersPage';
import { SignerDetailPage } from './pages/SignerDetailPage';
import { LoginPage } from './pages/LoginPage';
import { ProtectedRoute } from './components/ProtectedRoute';
import { ErrorBoundary } from './components/ErrorBoundary';
import { AuthProvider, useAuth } from './context/AuthContext';
import { useDashboardStats } from './hooks/useDashboardStats';

// Portal links driven by build-time env vars; safe defaults for local dev only.
const PORTAL_LINKS = {
    docsHome: import.meta.env.VITE_PORTAL_DOCS ?? '/docs/ocsp/5.0/index.html',
    hsmGuide: import.meta.env.VITE_PORTAL_HSM_GUIDE ?? '/docs/ocsp/5.0/hsm-operations-guide.html',
    rabbitMq: import.meta.env.VITE_PORTAL_RABBITMQ ?? 'http://localhost:15672',
    responderSwagger: import.meta.env.VITE_PORTAL_RESPONDER_SWAGGER ?? 'http://localhost:8080/swagger-ui/index.html',
};

const NAV_SECTIONS = [
    {
        title: 'Monitoring',
        items: [
            { label: 'Dashboard', path: '/dashboard', icon: IconDashboard },
            { label: 'Revocation Feed', path: '/revocations', icon: IconShieldX },
            { label: 'Responder Inbox', path: '/inbox', icon: IconInbox },
        ],
    },
    {
        title: 'HSM & Signing',
        items: [
            { label: 'HSM Devices & Slots', path: '/hsm-devices', icon: IconCpu },
            { label: 'OCSP Signers', path: '/signers', icon: IconKey },
            { label: 'Signing Certificates', path: '/signing-cert', aliases: ['/signing-certificates'], icon: IconCertificate },
            { label: 'Cert Validity', path: '/signing-validity', icon: IconClock, showExpiryBadge: true },
        ],
    },
    {
        title: 'Verification & Trust',
        items: [
            { label: 'Cert Checker', path: '/cert-checker', icon: IconSearch },
            { label: 'Trusted CAs', path: '/trusted-cas', icon: IconShieldCheck },
        ],
    },
    {
        title: 'Administration',
        adminOnly: true,
        items: [
            { label: 'User Management', path: '/users', icon: IconUsers, adminOnly: true },
        ],
    },
];

function MainLayout() {
    const { user, logout } = useAuth();
    const { stats } = useDashboardStats(10_000);
    const location = useLocation();
    const [mobileOpened, { toggle: toggleMobile, close: closeMobile }] = useDisclosure(false);
    const { setColorScheme } = useMantineColorScheme();
    const computedColorScheme = useComputedColorScheme('dark', { getInitialValueInEffect: true });
    const isDark = computedColorScheme === 'dark';
    const toggleColorScheme = () => setColorScheme(isDark ? 'light' : 'dark');

    const roleNames = (user?.roles ?? []).map((r) => typeof r === 'string' ? r : (r?.authority ?? ''));
    const isAdmin = roleNames.includes('ROLE_ADMIN');
    const roleLabel = isAdmin ? 'ADMIN' : (roleNames[0]?.replace(/^ROLE_/, '') || 'USER');
    const daysRemaining = stats?.ocspSigningCertDaysRemaining;
    const expiryCritical = daysRemaining != null && daysRemaining <= 7;

    const isItemActive = (item) =>
        location.pathname === item.path || Boolean(item.aliases?.includes(location.pathname));

    return (
        <AppShell
            header={{ height: { base: 56, sm: 0 } }}
            navbar={{
                width: 268,
                breakpoint: 'sm',
                collapsed: { mobile: !mobileOpened },
            }}
            padding={{ base: 'xs', sm: 'md' }}
            styles={{
                header: {
                    backgroundColor: isDark ? 'var(--mantine-color-dark-6)' : 'var(--mantine-color-white)',
                    borderBottom: '1px solid var(--mantine-color-default-border)',
                },
                main: {
                    backgroundColor: 'var(--mantine-color-body)',
                    minHeight: '100vh',
                    color: 'var(--mantine-color-text)',
                    overflowX: 'hidden',
                },
                navbar: {
                    backgroundColor: isDark ? 'var(--mantine-color-dark-6)' : 'var(--mantine-color-gray-0)',
                    borderRight: '1px solid var(--mantine-color-default-border)',
                },
            }}
        >
            {/* Compact Mobile Top Bar */}
            <AppShell.Header hiddenFrom="sm" px="md">
                <Group h="100%" justify="space-between">
                    <Group gap="sm">
                        <Burger
                            opened={mobileOpened}
                            onClick={toggleMobile}
                            aria-label="Toggle navigation"
                            size="sm"
                        />
                        <ThemeIcon size={28} radius="sm" variant="filled" color="indigo">
                            <IconShieldLock size={16} />
                        </ThemeIcon>
                        <Text fw={600} fz="sm">OCSP Console</Text>
                    </Group>
                    <Group gap="xs">
                        <ActionIcon variant="default" size="sm" onClick={toggleColorScheme} aria-label="Toggle color scheme">
                            {isDark ? <IconSun size={14} /> : <IconMoon size={14} />}
                        </ActionIcon>
                        <Group gap={6} px="xs" py={3} style={{ borderRadius: 4, border: '1px solid var(--mantine-color-default-border)' }}>
                            <IconCircleFilled size={7} color="var(--mantine-color-teal-5)" />
                            <Text fz="11px" c="dimmed" className="tabular-nums">
                                {stats ? `${(stats.requestsPerSecond ?? 0).toFixed(1)} req/s` : 'Connecting...'}
                            </Text>
                        </Group>
                    </Group>
                </Group>
            </AppShell.Header>

            {/* Structured Mantine AppShell Navbar */}
            <AppShell.Navbar p="md">
                {/* 1. Brand & Live Status */}
                <AppShell.Section>
                    <Group justify="space-between" mb="sm">
                        <Group gap="sm">
                            <ThemeIcon size={34} radius="sm" variant="filled" color="indigo">
                                <IconShieldLock size={18} />
                            </ThemeIcon>
                            <Box>
                                <Text fw={600} fz="sm" lh={1.2}>
                                    OCSP Console
                                </Text>
                                <Text fz="xs" c="dimmed">
                                    Incert Validation Authority
                                </Text>
                            </Box>
                        </Group>
                        <Tooltip label={isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode'}>
                            <ActionIcon
                                variant="default"
                                size="md"
                                onClick={toggleColorScheme}
                                aria-label="Toggle color scheme"
                            >
                                {isDark ? <IconSun size={16} /> : <IconMoon size={16} />}
                            </ActionIcon>
                        </Tooltip>
                    </Group>

                    <Group
                        justify="space-between"
                        px="xs"
                        py={6}
                        style={{
                            borderRadius: 6,
                            backgroundColor: isDark ? 'var(--mantine-color-dark-5)' : 'var(--mantine-color-white)',
                            border: '1px solid var(--mantine-color-default-border)',
                        }}
                    >
                        <Group gap={6}>
                            <IconCircleFilled size={7} color={stats ? 'var(--mantine-color-teal-5)' : 'var(--mantine-color-yellow-5)'} />
                            <Text fz="xs" fw={600} c={stats ? 'teal.4' : 'yellow.4'}>
                                {stats ? 'Online' : 'Syncing'}
                            </Text>
                        </Group>
                        <Text fz="xs" c="dimmed" className="tabular-nums">
                            {stats ? `${(stats.requestsPerSecond ?? 0).toFixed(1)} req/s` : 'Connecting...'}
                        </Text>
                    </Group>
                </AppShell.Section>

                {/* 2. Scrollable Primary Navigation */}
                <AppShell.Section grow component={ScrollArea} my="sm" mx="-xs" px="xs" type="auto">
                    <nav aria-label="Primary">
                        <Stack gap="md">
                            {NAV_SECTIONS
                                .filter((section) => !section.adminOnly || isAdmin)
                                .map((section) => {
                                    const visibleItems = section.items.filter((item) => !item.adminOnly || isAdmin);
                                    if (visibleItems.length === 0) return null;
                                    return (
                                        <Box key={section.title}>
                                            <Text
                                                fz="11px"
                                                fw={700}
                                                c="dimmed"
                                                tt="uppercase"
                                                px="xs"
                                                mb={6}
                                                style={{ letterSpacing: '0.06em' }}
                                            >
                                                {section.title}
                                            </Text>
                                            <Stack gap={3}>
                                                {visibleItems.map((item) => {
                                                    const Icon = item.icon;
                                                    const active = isItemActive(item);
                                                    return (
                                                        <MantineNavLink
                                                            key={item.path}
                                                            component={RouterNavLink}
                                                            to={item.path}
                                                            active={active}
                                                            onClick={closeMobile}
                                                            label={item.label}
                                                            leftSection={<Icon size={17} stroke={active ? 2.1 : 1.7} />}
                                                            rightSection={
                                                                item.showExpiryBadge && expiryCritical ? (
                                                                    <Badge size="xs" color="red" variant="filled">
                                                                        {daysRemaining}d
                                                                    </Badge>
                                                                ) : null
                                                            }
                                                            styles={{
                                                                root: {
                                                                    borderRadius: 8,
                                                                    paddingInline: 10,
                                                                    paddingBlock: 8,
                                                                    fontSize: '0.86rem',
                                                                    fontWeight: active ? 600 : 500,
                                                                    borderLeft: active
                                                                        ? '3px solid var(--mantine-color-indigo-4)'
                                                                        : '3px solid transparent',
                                                                    backgroundColor: active
                                                                        ? 'rgba(99, 102, 241, 0.16)'
                                                                        : 'transparent',
                                                                    color: active
                                                                        ? (isDark ? '#ffffff' : 'var(--mantine-color-indigo-9)')
                                                                        : 'var(--mantine-color-text)',
                                                                },
                                                                section: {
                                                                    color: active
                                                                        ? 'var(--mantine-color-indigo-5)'
                                                                        : 'var(--mantine-color-dimmed)',
                                                                },
                                                            }}
                                                        />
                                                    );
                                                })}
                                            </Stack>
                                        </Box>
                                    );
                                })}
                        </Stack>
                    </nav>
                </AppShell.Section>

                {/* 3. Compact Footer: Signing Expiry, Portals Menu, User Profile */}
                <AppShell.Section>
                    <Stack gap="xs">
                        {stats && (
                            <Tooltip label="Days until active OCSP signing certificate expires">
                                <Group
                                    justify="space-between"
                                    px="xs"
                                    py={6}
                                    style={{
                                        borderRadius: 8,
                                        backgroundColor: expiryCritical
                                            ? 'rgba(244,63,94,0.12)'
                                            : 'rgba(99,102,241,0.08)',
                                        border: `1px solid ${expiryCritical
                                            ? 'rgba(244,63,94,0.35)'
                                            : 'rgba(99,102,241,0.22)'}`,
                                    }}
                                >
                                    <Text fz="xs" c="dimmed">Signing cert expiry</Text>
                                    <Text fw={700} fz="xs" c={expiryCritical ? 'red.4' : 'indigo.3'}>
                                        {daysRemaining} days
                                    </Text>
                                </Group>
                            </Tooltip>
                        )}

                        <Menu position="right-end" withArrow shadow="md" width={250} trigger="click">
                            <Menu.Target>
                                <UnstyledButton
                                    px="xs"
                                    py={8}
                                    style={{
                                        width: '100%',
                                        borderRadius: 8,
                                        border: '1px solid var(--mantine-color-default-border)',
                                        backgroundColor: isDark ? 'var(--mantine-color-dark-5)' : 'var(--mantine-color-white)',
                                        color: 'var(--mantine-color-text)',
                                    }}
                                >
                                    <Group justify="space-between">
                                        <Group gap={8}>
                                            <IconApps size={16} color="var(--mantine-color-indigo-3)" />
                                            <Text fz="xs" fw={600}>Portals &amp; API Docs</Text>
                                        </Group>
                                        <IconChevronRight size={14} color="var(--mantine-color-dark-2)" />
                                    </Group>
                                </UnstyledButton>
                            </Menu.Target>

                            <Menu.Dropdown>
                                <Menu.Label>Documentation</Menu.Label>
                                <Menu.Item
                                    component="a"
                                    href={PORTAL_LINKS.docsHome}
                                    target="_blank"
                                    rel="noreferrer"
                                    leftSection={<IconBook size={15} />}
                                    rightSection={<IconExternalLink size={13} />}
                                >
                                    Antora Docs
                                </Menu.Item>
                                <Menu.Item
                                    component="a"
                                    href={PORTAL_LINKS.hsmGuide}
                                    target="_blank"
                                    rel="noreferrer"
                                    leftSection={<IconKey size={15} />}
                                    rightSection={<IconExternalLink size={13} />}
                                >
                                    HSM Operations Guide
                                </Menu.Item>

                                <Menu.Divider />
                                <Menu.Label>Operations &amp; OpenAPI</Menu.Label>
                                <Menu.Item
                                    component="a"
                                    href={PORTAL_LINKS.rabbitMq}
                                    target="_blank"
                                    rel="noreferrer"
                                    leftSection={<IconApps size={15} />}
                                    rightSection={<IconExternalLink size={13} />}
                                >
                                    RabbitMQ Console (15672)
                                </Menu.Item>
                                <Menu.Item
                                    component="a"
                                    href={PORTAL_LINKS.responderSwagger}
                                    target="_blank"
                                    rel="noreferrer"
                                    leftSection={<IconApi size={15} />}
                                    rightSection={<IconExternalLink size={13} />}
                                >
                                    OCSP OpenAPI / Swagger (8080)
                                </Menu.Item>
                            </Menu.Dropdown>
                        </Menu>

                        <Divider />

                        <Box
                            p="xs"
                            style={{
                                backgroundColor: isDark ? 'var(--mantine-color-dark-5)' : 'var(--mantine-color-white)',
                                borderRadius: 8,
                                border: '1px solid var(--mantine-color-default-border)',
                            }}
                        >
                            <Group justify="space-between" mb={6}>
                                <Group gap="xs">
                                    <Avatar size="sm" radius="xl" color="indigo">
                                        {(user?.username ?? '?')[0].toUpperCase()}
                                    </Avatar>
                                    <Box>
                                        <Text fz="xs" fw={600} lh={1.1}>
                                            {user?.username ?? '—'}
                                        </Text>
                                        <Text fz="10px" c="dimmed">
                                            {user?.authMode ?? 'Basic'}
                                        </Text>
                                    </Box>
                                </Group>
                                <Badge size="xs" color="indigo" variant="light">
                                    {roleLabel}
                                </Badge>
                            </Group>

                            <Button
                                variant="subtle"
                                color="red"
                                size="xs"
                                fullWidth
                                leftSection={<IconLogout size={14} />}
                                onClick={logout}
                                mt={4}
                            >
                                Sign Out
                            </Button>
                        </Box>
                    </Stack>
                </AppShell.Section>
            </AppShell.Navbar>

            <AppShell.Main>
                <Routes>
                    <Route path="/" element={<Navigate to="/dashboard" replace />} />
                    <Route path="/dashboard" element={<DashboardPage />} />
                    <Route path="/inbox" element={<InboxAuditPage />} />
                    <Route path="/revocations" element={<RevocationFeed />} />
                    <Route path="/signing-cert" element={<SigningCertificatesPage />} />
                    <Route path="/signing-certificates" element={<SigningCertificatesPage />} />
                    <Route path="/signers" element={<SignersPage />} />
                    <Route path="/signers/:id" element={<SignerDetailPage />} />
                    <Route path="/hsm-devices" element={<CryptoDevicesPage />} />
                    <Route path="/signing-validity" element={<SigningCertValidityPage />} />
                    <Route path="/cert-checker" element={<CertCheckerPage />} />
                    <Route path="/trusted-cas" element={<TrustedCasPage />} />
                    <Route path="/users" element={isAdmin ? <UserManagementPage /> : <Navigate to="/dashboard" replace />} />
                    <Route path="/audit" element={<RevocationFeed />} />
                </Routes>
            </AppShell.Main>
        </AppShell>
    );
}

export default function App() {
    return (
        <ErrorBoundary>
            <AuthProvider>
                <Routes>
                    <Route path="/login" element={<LoginPage />} />
                    <Route path="/ocsp-client" element={<CertCheckerPage publicMode />} />
                    <Route
                        path="/*"
                        element={
                            <ProtectedRoute>
                                <MainLayout />
                            </ProtectedRoute>
                        }
                    />
                </Routes>
            </AuthProvider>
        </ErrorBoundary>
    );
}
