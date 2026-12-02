import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import {
    Container,
    Paper,
    Title,
    Text,
    Group,
    Stack,
    Button,
    Badge,
    Table,
    ActionIcon,
    Modal,
    Select,
    Radio,
    Textarea,
    PasswordInput,
    Switch,
    Alert,
    Loader,
    Tooltip,
    Code,
    Box,
    SimpleGrid,
    CopyButton,
    FileButton,
    Divider,
    ThemeIcon,
} from '@mantine/core';
import {
    IconArrowLeft,
    IconKey,
    IconCpu,
    IconCertificate,
    IconFileCertificate,
    IconRefresh,
    IconPlus,
    IconCheck,
    IconAlertCircle,
    IconLock,
    IconLockOpen,
    IconEye,
    IconTrash,
    IconCopy,
    IconDownload,
    IconUpload,
    IconShieldCheck,
    IconPlayerPlay,
    IconPlayerPause,
    IconHierarchy2,
    IconLink,
    IconUnlink,
} from '@tabler/icons-react';
import {
    getSignerById,
    getCryptoDevices,
    generateSignerCsr,
    linkTokenToSigner,
    unlinkTokenFromSigner,
    importSignerKeyCertificate,
    activateSignerKey,
    deactivateSignerKey,
    deleteSignerKey,
    activateSigner,
    deactivateSigner,
    activateCryptoDevice,
    deactivateCryptoDevice,
} from '../api/client';
import { useAuth } from '../context/AuthContext';
import { InfoTooltip, ActionTooltip } from '../components/InfoTooltip';
import { KeyStatusBadge, SignerStatusBadge } from '../components/StatusBadges';

function downloadTextFile(content, filename) {
    const blob = new Blob([content], { type: 'application/x-pem-file' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

function shortLabel(text, max = 22) {
    if (!text) return '—';
    return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function keyStatusRank(status) {
    if (status === 'ACTIVE') return 0;
    if (status === 'READY') return 1;
    if (status === 'CSR_PENDING') return 2;
    if (status === 'INACTIVE') return 3;
    if (status === 'EXPIRED') return 4;
    if (status === 'UNAVAILABLE') return 5;
    return 6;
}

function sortKeysDeterministically(list) {
    return [...(list || [])].sort((a, b) => {
        const rankDiff = keyStatusRank(a.status) - keyStatusRank(b.status);
        if (rankDiff !== 0) return rankDiff;
        return (a.id ?? 0) - (b.id ?? 0);
    });
}

function buildTokenKeyGroups(tokens = [], keys = []) {
    const sortedTokens = [...tokens].sort((a, b) => (a.priorityOrder ?? 999) - (b.priorityOrder ?? 999));
    return sortedTokens.map((token, idx) => {
        const matched = keys.filter((k) => k.tokenDeviceCode === token.deviceId);
        return {
            token,
            priorityIndex: idx + 1,
            keys: sortKeysDeterministically(matched),
        };
    });
}

/**
 * Interactive SVG Architecture Graph (Token-Grouped & Ordered Swimlanes):
 *   Column 1: OCSP Signer (Exclusive Key Owner)
 *   Column 2: Bound HSM Crypto Tokens (Ordered Peer Tokens: #1, #2, ...)
 *   Column 3: Signer-Owned Keys Grouped by Token & Ordered (ACTIVE -> READY -> CSR_PENDING -> STANDBY)
 *   Column 4: X.509 Certificates
 */
function SignerArchitectureGraph({ signer, selectedKeyId, onSelectKey, onSelectToken }) {
    const groups = buildTokenKeyGroups(signer.tokens || [], signer.keys || []);
    const totalKeys = (signer.keys || []).length;

    const colX = { signer: 24, token: 296, key: 588, cert: 880 };
    const boxW = { signer: 210, token: 218, key: 224, cert: 215 };
    const nodeH = 74;
    const keyGapY = 16;
    const laneHeaderH = 28;
    const lanePadBottom = 14;
    const laneGapY = 22;
    const topStartY = 50;
    const viewW = 1120;

    let cursorY = topStartY;
    const lanes = groups.map((group) => {
        const slotCount = Math.max(1, group.keys.length);
        const keysBlockH = slotCount * nodeH + (slotCount - 1) * keyGapY;
        const laneH = laneHeaderH + keysBlockH + lanePadBottom;
        const laneY = cursorY;
        const keysStartY = laneY + laneHeaderH;
        const tokenY = keysStartY + (keysBlockH - nodeH) / 2;
        const keyRows = group.keys.map((k, kIdx) => ({
            key: k,
            orderInToken: kIdx + 1,
            x: colX.key,
            y: keysStartY + kIdx * (nodeH + keyGapY),
        }));
        cursorY += laneH + laneGapY;
        return {
            ...group,
            laneY,
            laneH,
            keysStartY,
            tokenX: colX.token,
            tokenY,
            keyRows,
        };
    });

    const allLanesBottom = lanes.length > 0
        ? lanes[lanes.length - 1].laneY + lanes[lanes.length - 1].laneH
        : topStartY + nodeH + 40;
    const totalHeight = Math.max(250, allLanesBottom + 20);
    const signerY = lanes.length > 0
        ? topStartY + ((allLanesBottom - topStartY) - nodeH) / 2
        : (totalHeight - nodeH) / 2;

    const bezier = (x1, y1, x2, y2) => {
        const mx = (x1 + x2) / 2;
        return `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
    };

    const statusStroke = (status) => {
        if (status === 'ACTIVE') return '#22c55e';
        if (status === 'READY') return '#14b8a6';
        if (status === 'CSR_PENDING') return '#38bdf8';
        if (status === 'EXPIRED') return '#ef4444';
        if (status === 'UNAVAILABLE' || status === 'TOKEN_LOCKED') return '#f97316';
        return '#64748b';
    };

    const signerBorder = statusStroke(signer.status);
    const laneLeftX = colX.token - 14;
    const laneWidth = (colX.cert + boxW.cert + 14) - laneLeftX;

    return (
        <Box style={{ width: '100%', overflowX: 'auto' }}>
            <svg
                viewBox={`0 0 ${viewW} ${totalHeight}`}
                style={{ width: '100%', minWidth: 900, height: 'auto', display: 'block' }}
            >
                <defs>
                    <filter id="glowGreen" x="-20%" y="-20%" width="140%" height="140%">
                        <feGaussianBlur stdDeviation="3" result="blur" />
                        <feMerge>
                            <feMergeNode in="blur" />
                            <feMergeNode in="SourceGraphic" />
                        </feMerge>
                    </filter>
                    <marker id="arrowGreen" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                        <path d="M 0 1 L 10 5 L 0 9 z" fill="#22c55e" />
                    </marker>
                    <marker id="arrowTeal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                        <path d="M 0 1 L 10 5 L 0 9 z" fill="#14b8a6" />
                    </marker>
                    <marker id="arrowCyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                        <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
                    </marker>
                    <marker id="arrowOrange" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                        <path d="M 0 1 L 10 5 L 0 9 z" fill="#f97316" />
                    </marker>
                    <marker id="arrowMuted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                        <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
                    </marker>
                </defs>

                {/* Column Header Labels */}
                <text x={colX.signer + boxW.signer / 2} y={26} textAnchor="middle" fill="#94a3b8" fontSize="11" fontWeight="700" letterSpacing="1">
                    1. OCSP SIGNER (ISOLATED)
                </text>
                <text x={colX.token + boxW.token / 2} y={26} textAnchor="middle" fill="#94a3b8" fontSize="11" fontWeight="700" letterSpacing="1">
                    2. HSM TOKENS ({lanes.length})
                </text>
                <text x={colX.key + boxW.key / 2} y={26} textAnchor="middle" fill="#94a3b8" fontSize="11" fontWeight="700" letterSpacing="1">
                    3. SIGNER KEYS BY TOKEN ({totalKeys})
                </text>
                <text x={colX.cert + boxW.cert / 2} y={26} textAnchor="middle" fill="#94a3b8" fontSize="11" fontWeight="700" letterSpacing="1">
                    4. X.509 CERTIFICATES
                </text>

                {/* Token Swimlane Backgrounds */}
                {lanes.map((lane) => {
                    const isUp = lane.token.activationState === 'ACTIVE';
                    const laneStroke = isUp ? 'rgba(56, 189, 248, 0.25)' : 'rgba(249, 115, 22, 0.25)';
                    return (
                        <g key={`lane-bg-${lane.token.deviceId}`}>
                            <rect
                                x={laneLeftX}
                                y={lane.laneY}
                                width={laneWidth}
                                height={lane.laneH}
                                rx="12"
                                fill="rgba(15, 23, 42, 0.42)"
                                stroke={laneStroke}
                                strokeWidth="1"
                                strokeDasharray="4 4"
                            />
                            <text
                                x={laneLeftX + 14}
                                y={lane.laneY + 18}
                                fill={isUp ? '#7dd3fc' : '#fdba74'}
                                fontSize="10"
                                fontWeight="700"
                                letterSpacing="0.7"
                            >
                                {`TOKEN #${lane.priorityIndex} · ${lane.token.deviceId} (${lane.keys.length} owned key${lane.keys.length === 1 ? '' : 's'})`}
                            </text>
                        </g>
                    );
                })}

                {/* Edges: Signer -> Tokens */}
                {lanes.map((lane) => {
                    const isUp = lane.token.activationState === 'ACTIVE';
                    const stroke = isUp ? '#22c55e' : '#f97316';
                    const marker = isUp ? 'url(#arrowGreen)' : 'url(#arrowOrange)';
                    return (
                        <path
                            key={`e-s-t-${lane.token.deviceId}`}
                            d={bezier(colX.signer + boxW.signer, signerY + nodeH / 2, lane.tokenX, lane.tokenY + nodeH / 2)}
                            fill="none"
                            stroke={stroke}
                            strokeWidth={isUp ? 2.4 : 1.6}
                            strokeDasharray={isUp ? undefined : '6 4'}
                            markerEnd={marker}
                            opacity={isUp ? 0.95 : 0.65}
                        />
                    );
                })}

                {/* Edges: Tokens -> Keys (or Empty Placeholder) & Keys -> Certificates */}
                {lanes.map((lane) => {
                    if (lane.keyRows.length === 0) {
                        return (
                            <g key={`e-empty-${lane.token.deviceId}`}>
                                <path
                                    d={bezier(lane.tokenX + boxW.token, lane.tokenY + nodeH / 2, colX.key, lane.keysStartY + nodeH / 2)}
                                    fill="none"
                                    stroke="#475569"
                                    strokeWidth="1.4"
                                    strokeDasharray="5 4"
                                    markerEnd="url(#arrowMuted)"
                                    opacity="0.55"
                                />
                                <path
                                    d={bezier(colX.key + boxW.key, lane.keysStartY + nodeH / 2, colX.cert, lane.keysStartY + nodeH / 2)}
                                    fill="none"
                                    stroke="#475569"
                                    strokeWidth="1.4"
                                    strokeDasharray="5 4"
                                    markerEnd="url(#arrowMuted)"
                                    opacity="0.45"
                                />
                            </g>
                        );
                    }
                    return lane.keyRows.map(({ key, x, y }) => {
                        const keyStroke = statusStroke(key.status);
                        const isActive = key.status === 'ACTIVE';
                        const keyMarker = isActive
                            ? 'url(#arrowGreen)'
                            : key.status === 'READY'
                                ? 'url(#arrowTeal)'
                                : key.status === 'CSR_PENDING'
                                    ? 'url(#arrowCyan)'
                                    : key.status === 'UNAVAILABLE'
                                        ? 'url(#arrowOrange)'
                                        : 'url(#arrowMuted)';
                        const certStroke = key.hasCertificate
                            ? (isActive ? '#22c55e' : (key.status === 'EXPIRED' ? '#ef4444' : '#14b8a6'))
                            : (key.hasCsr ? '#38bdf8' : '#475569');
                        const certMarker = key.hasCertificate
                            ? (isActive ? 'url(#arrowGreen)' : 'url(#arrowTeal)')
                            : (key.hasCsr ? 'url(#arrowCyan)' : 'url(#arrowMuted)');
                        return (
                            <g key={`e-k-group-${key.id}`}>
                                <path
                                    d={bezier(lane.tokenX + boxW.token, lane.tokenY + nodeH / 2, x, y + nodeH / 2)}
                                    fill="none"
                                    stroke={keyStroke}
                                    strokeWidth={isActive ? 2.6 : 1.6}
                                    strokeDasharray={isActive ? undefined : '5 4'}
                                    markerEnd={keyMarker}
                                    opacity={key.tokenActive ? 0.95 : 0.55}
                                />
                                <path
                                    d={bezier(x + boxW.key, y + nodeH / 2, colX.cert, y + nodeH / 2)}
                                    fill="none"
                                    stroke={certStroke}
                                    strokeWidth={isActive ? 2.6 : 1.6}
                                    strokeDasharray={key.hasCertificate && isActive ? undefined : '5 4'}
                                    markerEnd={certMarker}
                                    opacity={key.tokenActive ? 0.95 : 0.55}
                                />
                            </g>
                        );
                    });
                })}

                {/* Column 1 Node: Signer */}
                <g transform={`translate(${colX.signer}, ${signerY})`}>
                    <rect
                        width={boxW.signer}
                        height={nodeH}
                        rx="10"
                        fill="#0f172a"
                        stroke={signerBorder}
                        strokeWidth="2.2"
                        filter={signer.status === 'ACTIVE' ? 'url(#glowGreen)' : undefined}
                    />
                    <rect x="0" y="0" width="6" height={nodeH} rx="3" fill={signerBorder} />
                    <text x="16" y="22" fill="#f8fafc" fontSize="13" fontWeight="700">
                        {shortLabel(signer.name, 22)}
                    </text>
                    <text x="16" y="40" fill={signerBorder} fontSize="10" fontWeight="700">
                        {signer.status} · ID #{signer.id}
                    </text>
                    <text x="16" y="58" fill="#94a3b8" fontSize="10" fontFamily="monospace">
                        {signer.keyAlgorithm} {signer.keySize} · {shortLabel(signer.signatureAlgorithm, 16)}
                    </text>
                </g>

                {/* Empty State When 0 Tokens Are Linked */}
                {lanes.length === 0 && (
                    <g>
                        <path
                            d={bezier(colX.signer + boxW.signer, signerY + nodeH / 2, colX.token, signerY + nodeH / 2)}
                            fill="none"
                            stroke="#475569"
                            strokeWidth="1.5"
                            strokeDasharray="5 4"
                            markerEnd="url(#arrowMuted)"
                            opacity="0.55"
                        />
                        <g transform={`translate(${colX.token}, ${signerY})`}>
                            <rect width={boxW.token} height={nodeH} rx="10" fill="#0f172a" stroke="#475569" strokeDasharray="5 4" strokeWidth="1.5" />
                            <text x={boxW.token / 2} y="34" textAnchor="middle" fill="#94a3b8" fontSize="11" fontWeight="600">
                                No HSM Tokens Linked
                            </text>
                            <text x={boxW.token / 2} y="52" textAnchor="middle" fill="#64748b" fontSize="10">
                                Click &quot;Link Token&quot; below
                            </text>
                        </g>
                        <g transform={`translate(${colX.key}, ${signerY})`}>
                            <rect width={boxW.key} height={nodeH} rx="10" fill="#0f172a" stroke="#475569" strokeDasharray="5 4" strokeWidth="1.5" />
                            <text x={boxW.key / 2} y="41" textAnchor="middle" fill="#64748b" fontSize="11">
                                No Signer Keys
                            </text>
                        </g>
                        <g transform={`translate(${colX.cert}, ${signerY})`}>
                            <rect width={boxW.cert} height={nodeH} rx="10" fill="#0f172a" stroke="#475569" strokeDasharray="5 4" strokeWidth="1.5" />
                            <text x={boxW.cert / 2} y="41" textAnchor="middle" fill="#64748b" fontSize="11">
                                No Certificate
                            </text>
                        </g>
                    </g>
                )}

                {/* Columns 2, 3, 4 Rendered per Token Swimlane */}
                {lanes.map((lane) => {
                    const { token, priorityIndex, tokenX, tokenY, keysStartY, keyRows } = lane;
                    const isUp = token.activationState === 'ACTIVE';
                    const tokenBorder = isUp ? '#22c55e' : '#f97316';
                    return (
                        <g key={`lane-nodes-${token.deviceId}`}>
                            {/* Column 2: HSM Token Node */}
                            <g
                                transform={`translate(${tokenX}, ${tokenY})`}
                                style={{ cursor: 'pointer' }}
                                onClick={() => onSelectToken && onSelectToken(token)}
                            >
                                <rect
                                    width={boxW.token}
                                    height={nodeH}
                                    rx="10"
                                    fill={isUp ? '#0b1f1a' : '#1f140d'}
                                    stroke={tokenBorder}
                                    strokeWidth={isUp ? 2.2 : 1.5}
                                />
                                <circle cx="18" cy="20" r="5" fill={tokenBorder} />
                                <text x="30" y="24" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="monospace">
                                    {shortLabel(token.deviceId, 19)}
                                </text>
                                <text x="16" y="42" fill={tokenBorder} fontSize="10" fontWeight="700">
                                    TOKEN #{priorityIndex} · {isUp ? 'ACTIVE (UNLOCKED)' : 'DEACTIVATED'}
                                </text>
                                <text x="16" y="59" fill="#94a3b8" fontSize="10">
                                    {shortLabel(token.tokenLabel || `slot ${token.slotId ?? '?'}`, 18)} · {keyRows.length} key{keyRows.length === 1 ? '' : 's'}
                                </text>
                            </g>

                            {/* Column 3 & 4: Keys & Certificates inside this Token */}
                            {keyRows.length === 0 ? (
                                <>
                                    <g transform={`translate(${colX.key}, ${keysStartY})`}>
                                        <rect width={boxW.key} height={nodeH} rx="10" fill="#0f172a" stroke="#475569" strokeDasharray="5 4" strokeWidth="1.5" />
                                        <text x={boxW.key / 2} y="34" textAnchor="middle" fill="#94a3b8" fontSize="11" fontWeight="600">
                                            No Signer Keys in Token
                                        </text>
                                        <text x={boxW.key / 2} y="52" textAnchor="middle" fill="#64748b" fontSize="10">
                                            Generate Key &amp; CSR to create
                                        </text>
                                    </g>
                                    <g transform={`translate(${colX.cert}, ${keysStartY})`}>
                                        <rect width={boxW.cert} height={nodeH} rx="10" fill="#0f172a" stroke="#475569" strokeDasharray="5 4" strokeWidth="1.5" />
                                        <text x={boxW.cert / 2} y="41" textAnchor="middle" fill="#64748b" fontSize="11">
                                            No Certificate
                                        </text>
                                    </g>
                                </>
                            ) : (
                                keyRows.map(({ key, orderInToken, x, y }) => {
                                    const keyBorder = statusStroke(key.status);
                                    const isSelected = selectedKeyId === key.id;
                                    const isActive = key.status === 'ACTIVE';
                                    const certBorder = key.hasCertificate
                                        ? (key.status === 'EXPIRED' ? '#ef4444' : (isActive ? '#22c55e' : '#14b8a6'))
                                        : (key.hasCsr ? '#38bdf8' : '#475569');
                                    return (
                                        <g key={`row-k-c-${key.id}`}>
                                            {/* Key Node */}
                                            <g
                                                transform={`translate(${x}, ${y})`}
                                                style={{ cursor: 'pointer', opacity: key.tokenActive ? 1 : 0.65 }}
                                                onClick={() => onSelectKey && onSelectKey(key)}
                                            >
                                                <rect
                                                    width={boxW.key}
                                                    height={nodeH}
                                                    rx="10"
                                                    fill={isSelected ? '#1e1b4b' : (isActive ? '#0b1f1a' : '#0f172a')}
                                                    stroke={isSelected ? '#818cf8' : keyBorder}
                                                    strokeWidth={isSelected || isActive ? 2.4 : 1.5}
                                                    filter={isActive ? 'url(#glowGreen)' : undefined}
                                                />
                                                <text x="14" y="22" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="monospace">
                                                    {orderInToken}. {shortLabel(key.keyLabel, 19)}
                                                </text>
                                                <text x="14" y="40" fill={keyBorder} fontSize="10" fontWeight="700">
                                                    {key.status} · Key #{key.id}{!key.tokenActive ? ' (LOCKED)' : ''}
                                                </text>
                                                <text x="14" y="58" fill="#94a3b8" fontSize="10">
                                                    {key.keyAlgorithm} {key.keySize} · SKI {shortLabel(key.publicKeySha1, 12)}
                                                </text>
                                            </g>

                                            {/* Certificate Node */}
                                            <g
                                                transform={`translate(${colX.cert}, ${y})`}
                                                style={{ cursor: 'pointer', opacity: key.tokenActive ? 1 : 0.7 }}
                                                onClick={() => onSelectKey && onSelectKey(key)}
                                            >
                                                <rect
                                                    width={boxW.cert}
                                                    height={nodeH}
                                                    rx="10"
                                                    fill={key.hasCertificate ? '#0f172a' : '#0b1120'}
                                                    stroke={certBorder}
                                                    strokeWidth={isActive ? 2.2 : 1.4}
                                                    strokeDasharray={key.hasCertificate ? undefined : '5 4'}
                                                />
                                                {key.hasCertificate ? (
                                                    <>
                                                        <text x="14" y="22" fill="#f8fafc" fontSize="11" fontWeight="700">
                                                            X.509 OCSP Signer Cert
                                                        </text>
                                                        <text x="14" y="40" fill={certBorder} fontSize="10" fontWeight="700">
                                                            {key.status === 'EXPIRED'
                                                                ? 'EXPIRED'
                                                                : `VALID (${key.certDaysUntilExpiry ?? '?'}d left)`}
                                                        </text>
                                                        <text x="14" y="58" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                                                            SN: {shortLabel(key.certSerialNumber, 20)}
                                                        </text>
                                                    </>
                                                ) : key.hasCsr ? (
                                                    <>
                                                        <text x="14" y="28" fill="#38bdf8" fontSize="11" fontWeight="700">
                                                            PKCS#10 CSR Ready
                                                        </text>
                                                        <text x="14" y="48" fill="#94a3b8" fontSize="10">
                                                            Sign in CA &amp; Import Cert
                                                        </text>
                                                    </>
                                                ) : (
                                                    <text x={boxW.cert / 2} y="41" textAnchor="middle" fill="#64748b" fontSize="11">
                                                        No CSR / Cert
                                                    </text>
                                                )}
                                            </g>
                                        </g>
                                    );
                                })
                            )}
                        </g>
                    );
                })}
            </svg>
        </Box>
    );
}

export const SignerDetailPage = () => {
    const { id } = useParams();
    const navigate = useNavigate();
    const { user } = useAuth();
    const roleNames = (user?.roles ?? []).map((r) => (typeof r === 'string' ? r : r?.authority ?? ''));
    const isAdmin = roleNames.includes('ROLE_ADMIN');
    const canOperate = isAdmin || roleNames.includes('ROLE_AGENT');

    const [signer, setSigner] = useState(null);
    const [allDevices, setAllDevices] = useState([]);
    const [loading, setLoading] = useState(true);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState(null);
    const [success, setSuccess] = useState(null);

    const [selectedKeyId, setSelectedKeyId] = useState(null);

    // Modals
    const [linkTokenModalOpen, setLinkTokenModalOpen] = useState(false);
    const [linkTokenDeviceId, setLinkTokenDeviceId] = useState('');
    const [csrTokenPickerOpen, setCsrTokenPickerOpen] = useState(false);
    const [csrTargetTokenId, setCsrTargetTokenId] = useState('');
    const [deactivateTarget, setDeactivateTarget] = useState(null);
    const [deactivateScope, setDeactivateScope] = useState('THIS_NODE');
    const [viewKeyModal, setViewKeyModal] = useState(null);
    const [csrModalData, setCsrModalData] = useState(null);
    const [certModalKey, setCertModalKey] = useState(null);
    const [certPemInput, setCertPemInput] = useState('');
    const [certActivateNow, setCertActivateNow] = useState(false);
    const [certLoading, setCertLoading] = useState(false);
    const [unlockDeviceId, setUnlockDeviceId] = useState(null);
    const [unlockPin, setUnlockPin] = useState('');

    const fetchSigner = useCallback(async () => {
        try {
            setLoading(true);
            setError(null);
            const [data, devicesList] = await Promise.all([
                getSignerById(id),
                getCryptoDevices().catch(() => []),
            ]);
            setSigner(data);
            setAllDevices(devicesList || []);
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to load OCSP Signer');
        } finally {
            setLoading(false);
        }
    }, [id]);

    useEffect(() => {
        fetchSigner();
    }, [fetchSigner]);

    const signerKeys = useMemo(
        () => (signer ? (signer.keys || []) : []),
        [signer]
    );
    const tokenKeyGroups = useMemo(
        () => (signer ? buildTokenKeyGroups(signer.tokens || [], signer.keys || []) : []),
        [signer]
    );
    const selectedKey = useMemo(
        () => signerKeys.find((k) => k.id === selectedKeyId) || null,
        [signerKeys, selectedKeyId]
    );
    const anyTokenActive = useMemo(
        () => Boolean(signer && (signer.tokens || []).some((t) => t.activationState === 'ACTIVE')),
        [signer]
    );

    const runGenerateNextKeyCsr = async (chosenTokenDeviceId = null) => {
        if (!signer) return;
        try {
            setSaving(true);
            setError(null);
            const payload = { reuseExistingKey: false };
            if (chosenTokenDeviceId) {
                payload.tokenDeviceId = chosenTokenDeviceId;
            }
            const res = await generateSignerCsr(signer.id, payload);
            setCsrTokenPickerOpen(false);
            setCsrModalData(res);
            setSuccess(`Generated new key '${res.keyLabel}' (Key #${res.keyId}) & CSR on Token '${res.tokenDeviceId}'.`);
            await fetchSigner();
            if (res.keyId) setSelectedKeyId(res.keyId);
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to generate key & CSR');
        } finally {
            setSaving(false);
        }
    };

    const handleGenerateNextKeyCsr = () => {
        if (!signer) return;
        const boundTokens = signer.tokens || [];
        if (boundTokens.length > 1) {
            const firstActive = boundTokens.find((t) => t.activationState === 'ACTIVE') || boundTokens[0];
            setCsrTargetTokenId(firstActive?.deviceId || '');
            setCsrTokenPickerOpen(true);
            return;
        }
        runGenerateNextKeyCsr(boundTokens[0]?.deviceId || null);
    };

    const handleImportKeyCert = async (e) => {
        e.preventDefault();
        if (!signer || !certModalKey || !certPemInput.trim()) return;
        try {
            setCertLoading(true);
            setError(null);
            await importSignerKeyCertificate(signer.id, certModalKey.id, {
                certificatePem: certPemInput.trim(),
                signatureAlgorithm: signer.signatureAlgorithm,
                activateImmediately: isAdmin ? certActivateNow : false,
            });
            setSuccess(`Imported X.509 certificate onto Key #${certModalKey.id} ('${certModalKey.keyLabel}')${isAdmin && certActivateNow ? ' and activated' : ' (status: READY)'}.`);
            setCertModalKey(null);
            setCertPemInput('');
            await fetchSigner();
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to import certificate');
        } finally {
            setCertLoading(false);
        }
    };

    const handleActivateKey = async (keyObj) => {
        try {
            setSaving(true);
            setError(null);
            await activateSignerKey(signer.id, keyObj.id);
            setSuccess(`Activated Key #${keyObj.id} ('${keyObj.keyLabel}') on token '${keyObj.tokenDeviceCode || 'HSM'}' — any previously active key on that same token was deactivated.`);
            await fetchSigner();
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to activate key');
        } finally {
            setSaving(false);
        }
    };

    const handleDeactivateKey = async (keyObj) => {
        try {
            setSaving(true);
            setError(null);
            await deactivateSignerKey(signer.id, keyObj.id);
            setSuccess(`Deactivated Key #${keyObj.id} ('${keyObj.keyLabel}').`);
            await fetchSigner();
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to deactivate key');
        } finally {
            setSaving(false);
        }
    };

    const handleDeleteKey = async (keyObj) => {
        if (!window.confirm(`Delete inactive key '${keyObj.keyLabel}' (Key #${keyObj.id})?`)) return;
        try {
            setSaving(true);
            setError(null);
            await deleteSignerKey(signer.id, keyObj.id);
            if (selectedKeyId === keyObj.id) setSelectedKeyId(null);
            setSuccess(`Deleted inactive Key #${keyObj.id} ('${keyObj.keyLabel}').`);
            await fetchSigner();
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to delete key');
        } finally {
            setSaving(false);
        }
    };

    const handleToggleSignerActive = async () => {
        if (!signer) return;
        if (signer.active) {
            setDeactivateTarget({ type: 'signer', id: signer.id, label: signer.name });
            setDeactivateScope('ALL_NODES');
            return;
        }
        try {
            setSaving(true);
            setError(null);
            await activateSigner(signer.id);
            setSuccess(`Signer '${signer.name}' activated across cluster.`);
            await fetchSigner();
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to activate signer');
        } finally {
            setSaving(false);
        }
    };

    const handleConfirmDeactivate = async () => {
        if (!deactivateTarget) return;
        try {
            setSaving(true);
            setError(null);
            if (deactivateTarget.type === 'token') {
                await deactivateCryptoDevice(deactivateTarget.id, deactivateScope);
                setSuccess(deactivateScope === 'ALL_NODES'
                    ? `Crypto Token '${deactivateTarget.label}' deactivated CLUSTER-WIDE (disabled in DB + broadcast to all nodes).`
                    : `Crypto Token '${deactivateTarget.label}' deactivated on THIS NODE ONLY (C_Logout in local JVM).`);
            } else {
                await deactivateSigner(deactivateTarget.id, deactivateScope);
                setSuccess(deactivateScope === 'ALL_NODES'
                    ? `Signer '${deactivateTarget.label}' deactivated CLUSTER-WIDE (persisted in DB + broadcast to all nodes).`
                    : `Signer '${deactivateTarget.label}' paused on THIS NODE ONLY (other nodes keep signing).`);
            }
            setDeactivateTarget(null);
            await fetchSigner();
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to deactivate');
        } finally {
            setSaving(false);
        }
    };

    const handleUnlockToken = async (e) => {
        e.preventDefault();
        if (!unlockDeviceId || !unlockPin) return;
        const pin = unlockPin;
        setUnlockPin('');
        try {
            setSaving(true);
            setError(null);
            await activateCryptoDevice(unlockDeviceId, pin);
            setUnlockDeviceId(null);
            setSuccess(`Crypto Token '${unlockDeviceId}' activated (unlocked via C_Login).`);
            await fetchSigner();
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to unlock Crypto Token');
        } finally {
            setSaving(false);
        }
    };

    const handleLockToken = (deviceId) => {
        setDeactivateTarget({ type: 'token', id: deviceId, label: deviceId });
        setDeactivateScope('THIS_NODE');
    };

    const availableTokensToLink = useMemo(() => {
        if (!signer) return [];
        const boundIds = new Set((signer.tokens || []).map((t) => t.deviceId));
        return allDevices
            .filter((d) => !boundIds.has(d.deviceId))
            .map((d) => ({
                value: d.deviceId,
                label: `${d.deviceId} (${d.providerCode} · ${d.tokenLabel || 'slot ' + d.slotId} · ${d.activationState})`,
            }));
    }, [allDevices, signer]);

    const handleLinkToken = async (e) => {
        e.preventDefault();
        if (!signer || !linkTokenDeviceId) return;
        try {
            setSaving(true);
            setError(null);
            await linkTokenToSigner(signer.id, linkTokenDeviceId);
            setLinkTokenModalOpen(false);
            setLinkTokenDeviceId('');
            setSuccess(`Linked HSM Token '${linkTokenDeviceId}' to signer '${signer.name}'.`);
            await fetchSigner();
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to link HSM Token');
        } finally {
            setSaving(false);
        }
    };

    const handleUnlinkToken = async (deviceId) => {
        const tokenKeys = signerKeys.filter((k) => k.tokenDeviceCode === deviceId);
        const promptMsg = tokenKeys.length > 0
            ? `Unlink HSM Token '${deviceId}' from signer '${signer.name}' and delete its ${tokenKeys.length} non-active key(s) on this token?`
            : `Unlink HSM Token '${deviceId}' from signer '${signer.name}'?`;
        if (!window.confirm(promptMsg)) return;
        try {
            setSaving(true);
            setError(null);
            await unlinkTokenFromSigner(signer.id, deviceId);
            if (selectedKey && selectedKey.tokenDeviceCode === deviceId) {
                setSelectedKeyId(null);
            }
            setSuccess(tokenKeys.length > 0
                ? `Unlinked HSM Token '${deviceId}' and deleted ${tokenKeys.length} associated key(s) from signer '${signer.name}'.`
                : `Unlinked HSM Token '${deviceId}' from signer '${signer.name}'.`);
            await fetchSigner();
        } catch (err) {
            setError(err?.response?.data?.error || err?.message || 'Failed to unlink HSM Token');
        } finally {
            setSaving(false);
        }
    };

    if (loading && !signer) {
        return (
            <Container size="xl" py="xl">
                <Group justify="center" p="xl"><Loader size="md" /></Group>
            </Container>
        );
    }

    if (!signer) {
        return (
            <Container size="xl" py="md">
                <Stack gap="md">
                    <Button variant="subtle" leftSection={<IconArrowLeft size={16} />} onClick={() => navigate('/signers')} w="fit-content">
                        Back to OCSP Signers
                    </Button>
                    <Alert color="red" icon={<IconAlertCircle size={18} />} title="Signer Not Found">
                        {error || `OCSP Signer #${id} could not be loaded.`}
                    </Alert>
                </Stack>
            </Container>
        );
    }

    return (
        <Container size="xl" py="md">
            <Stack gap="md">
                {/* Top Breadcrumb + Header */}
                <Group justify="space-between" align="flex-start" wrap="wrap">
                    <Stack gap={6}>
                        <Button
                            variant="subtle"
                            size="compact-sm"
                            leftSection={<IconArrowLeft size={15} />}
                            onClick={() => navigate('/signers')}
                            w="fit-content"
                            px={4}
                        >
                            Back to OCSP Signers
                        </Button>
                        <Group gap="xs" wrap="wrap">
                            <ThemeIcon size={34} radius="md" variant="gradient" gradient={{ from: 'indigo', to: 'teal' }}>
                                <IconHierarchy2 size={20} />
                            </ThemeIcon>
                            <Title order={2} c="white">{signer.name}</Title>
                            <SignerStatusBadge status={signer.status} size="md" />
                            <Code>{signer.code}</Code>
                        </Group>
                        <Text size="xs" c="dimmed">
                            Subject DN: <b>{signer.subjectDn}</b> · Policy: <Code>{signer.keyAlgorithm} {signer.keySize}</Code> / <Code>{signer.signatureAlgorithm}</Code>
                            {signer.prehashInJvm && (
                                <> · <Tooltip
                                    label="Hashes OCSP responses in the JVM (SHA-256/384/512) and sends only the 32–64 byte digest to the HSM (CKM_RSA_PKCS / CKM_ECDSA) for faster signing."
                                    multiline
                                    maw={290}
                                    withArrow
                                    events={{ hover: true, focus: true, touch: true }}
                                >
                                    <Badge size="xs" color="violet" variant="light" style={{ cursor: 'help' }}>PREHASH IN JVM</Badge>
                                </Tooltip></>
                            )}
                        </Text>
                    </Stack>

                    <Group gap="xs" wrap="wrap">
                        <Button variant="default" size="sm" leftSection={<IconRefresh size={15} />} onClick={fetchSigner} loading={loading}>
                            Refresh
                        </Button>
                        {canOperate && (
                            <ActionTooltip label={!anyTokenActive ? 'Activate at least one bound HSM Crypto Token first' : 'Generate a new non-extractable keypair & PKCS#10 CSR for zero-downtime rollover'}>
                                <Button
                                    variant="light"
                                    color="cyan"
                                    size="sm"
                                    leftSection={<IconPlus size={15} />}
                                    disabled={!anyTokenActive}
                                    loading={saving}
                                    onClick={handleGenerateNextKeyCsr}
                                >
                                    Generate Next Key &amp; CSR
                                </Button>
                            </ActionTooltip>
                        )}
                        {isAdmin && signer.hasCertificate && (
                            <ActionTooltip
                                label={!signer.active && !anyTokenActive
                                    ? 'Activate a bound HSM Crypto Token first to activate this signer'
                                    : signer.active
                                        ? 'Pause or deactivate this OCSP signer'
                                        : 'Activate this OCSP signer to start signing OCSP responses'}
                            >
                                <Button
                                    size="sm"
                                    variant={signer.active ? 'light' : 'filled'}
                                    color={signer.active ? 'orange' : 'green'}
                                    leftSection={signer.active ? <IconPlayerPause size={15} /> : <IconPlayerPlay size={15} />}
                                    disabled={!signer.active && !anyTokenActive}
                                    loading={saving}
                                    onClick={handleToggleSignerActive}
                                >
                                    {signer.active ? 'Deactivate Signer' : 'Activate Signer'}
                                </Button>
                            </ActionTooltip>
                        )}
                    </Group>
                </Group>

                {error && (
                    <Alert icon={<IconAlertCircle size={18} />} title="Error" color="red" withCloseButton onClose={() => setError(null)}>
                        {error}
                    </Alert>
                )}
                {success && (
                    <Alert icon={<IconCheck size={18} />} title="Success" color="teal" withCloseButton onClose={() => setSuccess(null)}>
                        {success}
                    </Alert>
                )}

                {/* ============================================================= */}
                {/* INTERACTIVE ARCHITECTURE GRAPH                                */}
                {/* ============================================================= */}
                <Paper withBorder p="md" radius="md" style={{ backgroundColor: 'rgba(15, 23, 42, 0.6)' }}>
                    <Group justify="space-between" mb="sm" wrap="wrap">
                        <Group gap="xs">
                            <IconHierarchy2 size={18} color="#818cf8" />
                            <Text fw={700} size="sm" c="white">Signer Architecture Graph (Live Topology)</Text>
                            <Badge size="xs" color="indigo" variant="light">CLICK NODES TO INSPECT OR ACT</Badge>
                        </Group>
                        <Group gap="sm" wrap="wrap">
                            <Group gap={5}><Box w={10} h={10} style={{ borderRadius: 99, background: '#22c55e' }} /><Text size="11px" c="dimmed">Active Signing Path</Text></Group>
                            <Group gap={5}><Box w={10} h={10} style={{ borderRadius: 99, background: '#14b8a6' }} /><Text size="11px" c="dimmed">Ready (Staged Next Key)</Text></Group>
                            <Group gap={5}><Box w={10} h={10} style={{ borderRadius: 99, background: '#38bdf8' }} /><Text size="11px" c="dimmed">CSR Pending / Failover</Text></Group>
                            <Group gap={5}><Box w={10} h={10} style={{ borderRadius: 99, background: '#f97316' }} /><Text size="11px" c="dimmed">Token Deactivated / Key Unavailable</Text></Group>
                        </Group>
                    </Group>

                    <Text size="xs" c="dimmed" hiddenFrom="md" mb="xs">
                        Swipe or scroll horizontally to inspect the full live topology →
                    </Text>

                    <SignerArchitectureGraph
                        signer={signer}
                        selectedKeyId={selectedKeyId}
                        onSelectKey={(k) => setSelectedKeyId((prev) => (prev === k.id ? null : k.id))}
                        onSelectToken={(t) => {
                            if (!isAdmin) return;
                            if (t.activationState === 'ACTIVE') {
                                handleLockToken(t.deviceId);
                            } else {
                                setUnlockPin('');
                                setUnlockDeviceId(t.deviceId);
                            }
                        }}
                    />

                    {/* Selected Key Contextual Action Bar */}
                    {selectedKey && (
                        <Paper withBorder p="sm" mt="sm" radius="sm" style={{ backgroundColor: 'rgba(30, 27, 75, 0.45)', borderColor: 'rgba(129, 140, 248, 0.45)' }}>
                            <Group justify="space-between" wrap="wrap" gap="xs">
                                <Group gap="xs">
                                    <KeyStatusBadge status={selectedKey.status} />
                                    <Text size="xs" fw={700} c="white">Selected Key #{selectedKey.id}:</Text>
                                    <Code fz={11}>{selectedKey.keyLabel}</Code>
                                    <Badge size="xs" color="cyan" variant="light">{selectedKey.keyAlgorithm} {selectedKey.keySize}</Badge>
                                    <Text size="xs" c="dimmed">Token: <Code fz={11}>{selectedKey.tokenDeviceCode || 'HSM'}</Code></Text>
                                </Group>
                                <Group gap="xs">
                                    <Button size="compact-xs" variant="light" color="cyan" leftSection={<IconEye size={13} />} onClick={() => setViewKeyModal(selectedKey)}>
                                        Public Key
                                    </Button>
                                    {selectedKey.hasCsr && (
                                        <Button
                                            size="compact-xs"
                                            variant="light"
                                            color="blue"
                                            leftSection={<IconFileCertificate size={13} />}
                                            onClick={() => setCsrModalData({
                                                tokenDeviceId: selectedKey.tokenDeviceCode,
                                                keyId: selectedKey.id,
                                                keyLabel: selectedKey.keyLabel,
                                                keyAlgorithm: selectedKey.keyAlgorithm,
                                                keySize: selectedKey.keySize,
                                                signatureAlgorithm: signer.signatureAlgorithm,
                                                csrPem: selectedKey.csrPem,
                                            })}
                                        >
                                            View CSR
                                        </Button>
                                    )}
                                    {canOperate && (
                                        <Button
                                            size="compact-xs"
                                            variant="light"
                                            color="indigo"
                                            leftSection={<IconCertificate size={13} />}
                                            onClick={() => { setCertModalKey(selectedKey); setCertPemInput(''); setCertActivateNow(false); }}
                                        >
                                            {selectedKey.hasCertificate ? 'View / Replace Cert' : 'Import Cert'}
                                        </Button>
                                    )}
                                    {isAdmin && selectedKey.hasCertificate && selectedKey.status !== 'ACTIVE' && (
                                        <ActionTooltip label={!selectedKey.tokenActive ? 'Token is deactivated — activate token with PIN first' : 'Make this key the active signing key on its HSM token'}>
                                            <Button
                                                size="compact-xs"
                                                variant="filled"
                                                color="green"
                                                disabled={!selectedKey.tokenActive}
                                                loading={saving}
                                                onClick={() => handleActivateKey(selectedKey)}
                                            >
                                                Set Active
                                            </Button>
                                        </ActionTooltip>
                                    )}
                                    {isAdmin && (selectedKey.status === 'ACTIVE' || selectedKey.active) && (
                                        <Button
                                            size="compact-xs"
                                            variant="light"
                                            color="orange"
                                            loading={saving}
                                            onClick={() => handleDeactivateKey(selectedKey)}
                                        >
                                            Deactivate Key
                                        </Button>
                                    )}
                                </Group>
                            </Group>
                        </Paper>
                    )}
                </Paper>

                {/* ============================================================= */}
                {/* BOUND TOKENS TABLE                                            */}
                {/* ============================================================= */}
                <Paper withBorder p="md" radius="md" style={{ backgroundColor: 'rgba(15, 23, 42, 0.5)' }}>
                    <Group justify="space-between" mb="sm">
                        <Group gap="xs">
                            <IconCpu size={18} color="#38bdf8" />
                            <Title order={4} c="white">Bound HSM Crypto Tokens ({(signer.tokens || []).length})</Title>
                        </Group>
                        <Group gap="xs">
                            <Text size="xs" c="dimmed">Deactivating a token disables all keys inside it</Text>
                            {canOperate && (
                                <ActionTooltip label={availableTokensToLink.length === 0 ? 'All configured HSM Crypto Tokens are already linked to this signer' : 'Attach another peer HSM Crypto Token to this signer'}>
                                    <Button
                                        size="compact-xs"
                                        variant="light"
                                        color="blue"
                                        leftSection={<IconLink size={13} />}
                                        disabled={availableTokensToLink.length === 0}
                                        onClick={() => {
                                            setLinkTokenDeviceId(availableTokensToLink[0]?.value || '');
                                            setLinkTokenModalOpen(true);
                                        }}
                                    >
                                        Link Token
                                    </Button>
                                </ActionTooltip>
                            )}
                        </Group>
                    </Group>

                    {(signer.tokens || []).length === 0 ? (
                        <Text size="sm" c="dimmed" py="sm" ta="center">
                            No HSM Crypto Tokens linked to this signer. Click <b>Link Token</b> to attach an HSM token.
                        </Text>
                    ) : (
                        <Table.ScrollContainer minWidth={720}>
                            <Table verticalSpacing="xs" highlightOnHover>
                                <Table.Thead>
                                    <Table.Tr>
                                        <Table.Th style={{ width: 80 }}>Order</Table.Th>
                                        <Table.Th>Token Device ID</Table.Th>
                                        <Table.Th>Provider</Table.Th>
                                        <Table.Th>Token Label / Slot</Table.Th>
                                        <Table.Th>Status</Table.Th>
                                        <Table.Th style={{ textAlign: 'right' }}>Actions</Table.Th>
                                    </Table.Tr>
                                </Table.Thead>
                                <Table.Tbody>
                                    {(signer.tokens || []).map((t, tIdx) => {
                                        const isUp = t.activationState === 'ACTIVE';
                                        const hasActiveKeyOnToken = signerKeys.some(
                                            (k) => k.tokenDeviceCode === t.deviceId && (k.status === 'ACTIVE' || k.active)
                                        );
                                        return (
                                            <Table.Tr key={t.deviceId}>
                                                <Table.Td>
                                                    <Badge size="xs" color="indigo" variant="light">#{tIdx + 1}</Badge>
                                                </Table.Td>
                                                <Table.Td><Code>{t.deviceId}</Code></Table.Td>
                                                <Table.Td><Text size="xs">{t.providerName} (<Code fz={10}>{t.wrapperType}</Code>)</Text></Table.Td>
                                                <Table.Td>
                                                    <Text size="xs" c="dimmed">
                                                        <Code fz={11}>{t.tokenLabel || 'n/a'}</Code>
                                                        {t.slotId != null ? <> · Slot <Code fz={11}>{t.slotId}</Code></> : null}
                                                    </Text>
                                                </Table.Td>
                                                <Table.Td>
                                                    <Badge size="sm" color={isUp ? 'green' : 'orange'} variant="dot">
                                                        {isUp ? 'ACTIVE' : 'DEACTIVATED (LOCKED)'}
                                                    </Badge>
                                                </Table.Td>
                                                <Table.Td style={{ textAlign: 'right' }}>
                                                    <Group justify="flex-end" gap="xs">
                                                        {isAdmin && isUp && (
                                                            <Button
                                                                size="compact-xs"
                                                                variant="light"
                                                                color="orange"
                                                                leftSection={<IconLock size={13} />}
                                                                loading={saving}
                                                                onClick={() => handleLockToken(t.deviceId)}
                                                            >
                                                                Deactivate
                                                            </Button>
                                                        )}
                                                        {isAdmin && !isUp && (
                                                            <Button
                                                                size="compact-xs"
                                                                variant="filled"
                                                                color="green"
                                                                leftSection={<IconLockOpen size={13} />}
                                                                onClick={() => { setUnlockPin(''); setUnlockDeviceId(t.deviceId); }}
                                                            >
                                                                Activate (PIN)
                                                            </Button>
                                                        )}
                                                        {canOperate && (
                                                            <ActionTooltip
                                                                label={hasActiveKeyOnToken
                                                                    ? 'Cannot unlink token while it holds an ACTIVE key — deactivate the key first'
                                                                    : 'Unlink token and remove its non-active keys from this signer'}
                                                            >
                                                                <ActionIcon
                                                                    size="sm"
                                                                    variant="subtle"
                                                                    color="red"
                                                                    aria-label="Unlink HSM token"
                                                                    disabled={hasActiveKeyOnToken}
                                                                    loading={saving}
                                                                    onClick={() => handleUnlinkToken(t.deviceId)}
                                                                >
                                                                    <IconUnlink size={14} />
                                                                </ActionIcon>
                                                            </ActionTooltip>
                                                        )}
                                                    </Group>
                                                </Table.Td>
                                            </Table.Tr>
                                        );
                                    })}
                                </Table.Tbody>
                            </Table>
                        </Table.ScrollContainer>
                    )}
                </Paper>

                {/* ============================================================= */}
                {/* KEYS OWNED BY THIS SIGNER — GROUPED BY TOKEN & IN ORDER       */}
                {/* ============================================================= */}
                <Paper withBorder p="md" radius="md" style={{ backgroundColor: 'rgba(15, 23, 42, 0.5)' }}>
                    <Group justify="space-between" mb="sm" wrap="wrap">
                        <Group gap="xs">
                            <IconKey size={18} color="#818cf8" />
                            <Title order={4} c="white">Keys Owned by This Signer ({signerKeys.length})</Title>
                            <Badge size="xs" color="indigo" variant="light">EXCLUSIVE SIGNER ISOLATION</Badge>
                            <Badge size="xs" color="teal" variant="light">GROUPED BY TOKEN · ORDERED</Badge>
                        </Group>
                        {canOperate && (
                            <ActionTooltip label={!anyTokenActive ? 'Activate at least one bound HSM Crypto Token first' : 'Generate a new non-extractable keypair & PKCS#10 CSR'}>
                                <Button
                                    size="compact-xs"
                                    variant="light"
                                    color="cyan"
                                    leftSection={<IconPlus size={13} />}
                                    disabled={!anyTokenActive}
                                    loading={saving}
                                    onClick={handleGenerateNextKeyCsr}
                                >
                                    Generate Next Key &amp; CSR
                                </Button>
                            </ActionTooltip>
                        )}
                    </Group>

                    {tokenKeyGroups.length === 0 ? (
                        <Text size="sm" c="dimmed" py="md" ta="center">
                            No HSM Crypto Tokens linked to this signer yet.
                        </Text>
                    ) : (
                        <Stack gap="md">
                            {tokenKeyGroups.map(({ token, priorityIndex, keys: tokenKeys }) => {
                                const isTokenUp = token.activationState === 'ACTIVE';
                                return (
                                    <Paper
                                        key={`token-group-${token.deviceId}`}
                                        withBorder
                                        p="sm"
                                        radius="md"
                                        style={{
                                            backgroundColor: 'rgba(2, 6, 23, 0.45)',
                                            borderColor: isTokenUp ? 'rgba(56, 189, 248, 0.3)' : 'rgba(249, 115, 22, 0.3)',
                                        }}
                                    >
                                        <Group justify="space-between" mb="xs" wrap="wrap">
                                            <Group gap="xs">
                                                <Badge size="xs" color="indigo" variant="light">
                                                    TOKEN #{priorityIndex}
                                                </Badge>
                                                <Code>{token.deviceId}</Code>
                                                <Badge size="xs" color={isTokenUp ? 'green' : 'orange'} variant="dot">
                                                    {isTokenUp ? 'ACTIVE' : 'DEACTIVATED'}
                                                </Badge>
                                                <Text size="xs" c="dimmed">
                                                    ({tokenKeys.length} signer-owned key{tokenKeys.length === 1 ? '' : 's'})
                                                </Text>
                                            </Group>
                                            {canOperate && (
                                                <ActionTooltip label={!isTokenUp ? `Token ${token.deviceId} is deactivated — activate it with PIN first` : `Generate a new keypair & CSR directly inside ${token.deviceId}`}>
                                                    <Button
                                                        size="compact-xs"
                                                        variant="subtle"
                                                        color="cyan"
                                                        leftSection={<IconPlus size={12} />}
                                                        disabled={!isTokenUp}
                                                        loading={saving}
                                                        onClick={() => runGenerateNextKeyCsr(token.deviceId)}
                                                    >
                                                        Generate Key &amp; CSR in {token.deviceId}
                                                    </Button>
                                                </ActionTooltip>
                                            )}
                                        </Group>

                                        {tokenKeys.length === 0 ? (
                                            <Text size="xs" c="dimmed" py="xs" pl="xs">
                                                No keys generated for this signer in <Code fz={10}>{token.deviceId}</Code> yet. External or other signers&apos; keys on this token are strictly isolated and hidden.
                                            </Text>
                                        ) : (
                                            <Table.ScrollContainer minWidth={820}>
                                                <Table verticalSpacing="xs" highlightOnHover>
                                                    <Table.Thead>
                                                        <Table.Tr>
                                                            <Table.Th style={{ width: 64 }}>Order</Table.Th>
                                                            <Table.Th>Key Status</Table.Th>
                                                            <Table.Th>Key Alias</Table.Th>
                                                            <Table.Th>Algorithm</Table.Th>
                                                            <Table.Th visibleFrom="lg">
                                                                <Group gap={4} wrap="nowrap">
                                                                    <span>Public Key SHA-1 (SKI)</span>
                                                                    <InfoTooltip label="SHA-1 hash of SubjectPublicKeyInfo (Subject Key Identifier). Matches imported CA-signed certificates to this HSM keypair with 0 HSM calls." />
                                                                </Group>
                                                            </Table.Th>
                                                            <Table.Th>Certificate</Table.Th>
                                                            <Table.Th style={{ textAlign: 'right' }}>Actions</Table.Th>
                                                        </Table.Tr>
                                                    </Table.Thead>
                                                    <Table.Tbody>
                                                        {tokenKeys.map((k, kIdx) => {
                                                            const isKeyActive = k.status === 'ACTIVE' || k.active;
                                                            return (
                                                                <Table.Tr
                                                                    key={k.id}
                                                                    onClick={() => setSelectedKeyId(k.id)}
                                                                    style={{
                                                                        cursor: 'pointer',
                                                                        opacity: k.tokenActive ? 1 : 0.6,
                                                                        backgroundColor: selectedKeyId === k.id
                                                                            ? 'rgba(99, 102, 241, 0.14)'
                                                                            : isKeyActive
                                                                                ? 'rgba(34, 197, 94, 0.08)'
                                                                                : undefined,
                                                                    }}
                                                                >
                                                                    <Table.Td>
                                                                        <Badge size="xs" color="dark" variant="outline">{kIdx + 1}</Badge>
                                                                    </Table.Td>
                                                                    <Table.Td><KeyStatusBadge status={k.status} /></Table.Td>
                                                                    <Table.Td>
                                                                        <Code fz={11}>{k.keyLabel}</Code>
                                                                        <Text span size="10px" c="dimmed" ml={6}>#{k.id}</Text>
                                                                    </Table.Td>
                                                                    <Table.Td><Badge size="xs" color="cyan" variant="light">{k.keyAlgorithm} {k.keySize}</Badge></Table.Td>
                                                                    <Table.Td visibleFrom="lg"><Code fz={10}>{k.publicKeySha1}</Code></Table.Td>
                                                                    <Table.Td>
                                                                        {k.hasCertificate ? (
                                                                            <Group gap={5}>
                                                                                <Badge size="xs" color={k.status === 'EXPIRED' ? 'red' : 'teal'} variant="light">
                                                                                    {k.status === 'EXPIRED' ? 'Expired' : `${k.certDaysUntilExpiry}d left`}
                                                                                </Badge>
                                                                                <Code fz={10}>{k.certSerialNumber}</Code>
                                                                            </Group>
                                                                        ) : k.hasCsr ? (
                                                                            <Text size="xs" c="cyan.3">CSR ready</Text>
                                                                        ) : (
                                                                            <Text size="xs" c="dimmed">None</Text>
                                                                        )}
                                                                    </Table.Td>
                                                                    <Table.Td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                                                                        <Group justify="flex-end" gap={5} wrap="nowrap">
                                                                            <Tooltip label="Inspect Public Key">
                                                                                <ActionIcon size="sm" variant="subtle" color="cyan" onClick={() => setViewKeyModal(k)}>
                                                                                    <IconEye size={14} />
                                                                                </ActionIcon>
                                                                            </Tooltip>
                                                                            {k.hasCsr && (
                                                                                <Button
                                                                                    size="compact-xs"
                                                                                    variant="subtle"
                                                                                    color="cyan"
                                                                                    onClick={() => setCsrModalData({
                                                                                        tokenDeviceId: k.tokenDeviceCode,
                                                                                        keyId: k.id,
                                                                                        keyLabel: k.keyLabel,
                                                                                        keyAlgorithm: k.keyAlgorithm,
                                                                                        keySize: k.keySize,
                                                                                        signatureAlgorithm: signer.signatureAlgorithm,
                                                                                        csrPem: k.csrPem,
                                                                                    })}
                                                                                >
                                                                                    CSR
                                                                                </Button>
                                                                            )}
                                                                            {canOperate && (
                                                                                <Button
                                                                                    size="compact-xs"
                                                                                    variant="light"
                                                                                    color="indigo"
                                                                                    onClick={() => { setCertModalKey(k); setCertPemInput(''); setCertActivateNow(false); }}
                                                                                >
                                                                                    {k.hasCertificate ? 'Cert' : 'Import Cert'}
                                                                                </Button>
                                                                            )}
                                                                            {isAdmin && k.hasCertificate && !isKeyActive && (
                                                                                <ActionTooltip label={!k.tokenActive ? 'Token is deactivated — activate token with PIN first' : 'Activate this key on its HSM token (max 1 active key per token)'}>
                                                                                    <Button
                                                                                        size="compact-xs"
                                                                                        variant="filled"
                                                                                        color="green"
                                                                                        disabled={!k.tokenActive}
                                                                                        loading={saving}
                                                                                        onClick={() => handleActivateKey(k)}
                                                                                    >
                                                                                        Set Active
                                                                                    </Button>
                                                                                </ActionTooltip>
                                                                            )}
                                                                            {isAdmin && isKeyActive && (
                                                                                <Button
                                                                                    size="compact-xs"
                                                                                    variant="light"
                                                                                    color="orange"
                                                                                    loading={saving}
                                                                                    onClick={() => handleDeactivateKey(k)}
                                                                                >
                                                                                    Deactivate
                                                                                </Button>
                                                                            )}
                                                                            {isAdmin && !isKeyActive && (
                                                                                <ActionTooltip label="Delete inactive key">
                                                                                    <ActionIcon size="sm" variant="subtle" color="red" aria-label="Delete inactive key" onClick={() => handleDeleteKey(k)}>
                                                                                        <IconTrash size={14} />
                                                                                    </ActionIcon>
                                                                                </ActionTooltip>
                                                                            )}
                                                                        </Group>
                                                                    </Table.Td>
                                                                </Table.Tr>
                                                            );
                                                        })}
                                                    </Table.Tbody>
                                                </Table>
                                            </Table.ScrollContainer>
                                        )}
                                    </Paper>
                                );
                            })}
                        </Stack>
                    )}
                </Paper>
            </Stack>

            {/* Modal: View Public Key */}
            <Modal
                opened={Boolean(viewKeyModal)}
                onClose={() => setViewKeyModal(null)}
                title={<Group gap="xs"><IconKey size={20} color="#2dd4bf" /><Text fw={700}>Key #{viewKeyModal?.id}: {viewKeyModal?.keyLabel}</Text></Group>}
                size="lg"
            >
                {viewKeyModal && (
                    <Stack gap="sm">
                        <Group gap="xs">
                            <KeyStatusBadge status={viewKeyModal.status} />
                            <Badge size="sm" color={viewKeyModal.tokenActive ? 'green' : 'orange'} variant="dot">
                                Token {viewKeyModal.tokenDeviceCode || 'HSM'}: {viewKeyModal.tokenState}
                            </Badge>
                            <Badge size="sm" color="cyan" variant="light">{viewKeyModal.keyAlgorithm} {viewKeyModal.keySize}</Badge>
                        </Group>
                        <Text size="xs">Public Key SHA-1 (SKI): <Code>{viewKeyModal.publicKeySha1}</Code></Text>
                        <Group justify="space-between">
                            <Text size="xs" c="dimmed" fw={700}>SubjectPublicKeyInfo (PEM) — 0 HSM Calls</Text>
                            <CopyButton value={viewKeyModal.publicKeyPem}>
                                {({ copied, copy }) => (
                                    <Button size="compact-xs" variant="light" color={copied ? 'teal' : 'indigo'} leftSection={<IconCopy size={13} />} onClick={copy}>
                                        {copied ? 'Copied' : 'Copy Public Key'}
                                    </Button>
                                )}
                            </CopyButton>
                        </Group>
                        <Code block style={{ maxHeight: 240, overflowY: 'auto', whiteSpace: 'pre-wrap' }}>
                            {viewKeyModal.publicKeyPem}
                        </Code>
                    </Stack>
                )}
            </Modal>

            {/* Modal: View CSR */}
            <Modal
                opened={Boolean(csrModalData)}
                onClose={() => setCsrModalData(null)}
                title={<Group gap="xs"><IconFileCertificate size={20} color="#38bdf8" /><Text fw={700}>PKCS#10 CSR · Key #{csrModalData?.keyId}</Text></Group>}
                size="lg"
            >
                {csrModalData && (
                    <Stack gap="md">
                        <Alert color="teal" variant="light">
                            Token <Code>{csrModalData.tokenDeviceId}</Code> · Key <Code>{csrModalData.keyLabel}</Code> ({csrModalData.keyAlgorithm} {csrModalData.keySize}) · <Code>{csrModalData.signatureAlgorithm}</Code>
                        </Alert>
                        <Group justify="flex-end" gap="xs">
                            <CopyButton value={csrModalData.csrPem}>
                                {({ copied, copy }) => (
                                    <Button size="xs" variant="light" color={copied ? 'teal' : 'indigo'} leftSection={<IconCopy size={14} />} onClick={copy}>
                                        {copied ? 'Copied' : 'Copy CSR'}
                                    </Button>
                                )}
                            </CopyButton>
                            <Button size="xs" variant="filled" color="cyan" leftSection={<IconDownload size={14} />} onClick={() => downloadTextFile(csrModalData.csrPem, `${csrModalData.keyLabel}.csr.pem`)}>
                                Download .csr
                            </Button>
                        </Group>
                        <Code block style={{ maxHeight: 280, overflowY: 'auto', whiteSpace: 'pre-wrap' }}>
                            {csrModalData.csrPem}
                        </Code>
                    </Stack>
                )}
            </Modal>

            {/* Modal: View / Import Key Certificate */}
            <Modal
                opened={Boolean(certModalKey)}
                onClose={() => { setCertModalKey(null); setCertPemInput(''); }}
                title={<Group gap="xs"><IconCertificate size={20} color="#6366f1" /><Text fw={700}>Certificate for Key #{certModalKey?.id}: {certModalKey?.keyLabel}</Text></Group>}
                size="lg"
            >
                {certModalKey && (
                    <Stack gap="md">
                        {certModalKey.hasCertificate && certModalKey.certificatePem && (
                            <Paper withBorder p="sm" radius="sm" style={{ backgroundColor: 'rgba(0,0,0,0.22)' }}>
                                <Group justify="space-between" mb={6}>
                                    <Group gap="xs">
                                        <Badge color={certModalKey.status === 'EXPIRED' ? 'red' : 'teal'} variant="filled">
                                            {certModalKey.status === 'EXPIRED' ? 'EXPIRED' : `VALID (${certModalKey.certDaysUntilExpiry}d left)`}
                                        </Badge>
                                        <Code>{certModalKey.certSerialNumber}</Code>
                                    </Group>
                                    <Group gap="xs">
                                        <CopyButton value={certModalKey.certificatePem}>
                                            {({ copied, copy }) => (
                                                <Button size="compact-xs" variant="light" color={copied ? 'teal' : 'indigo'} leftSection={<IconCopy size={13} />} onClick={copy}>
                                                    {copied ? 'Copied' : 'Copy PEM'}
                                                </Button>
                                            )}
                                        </CopyButton>
                                        <Button size="compact-xs" variant="light" color="cyan" leftSection={<IconDownload size={13} />} onClick={() => downloadTextFile(certModalKey.certificatePem, `${certModalKey.keyLabel}.crt.pem`)}>
                                            Download
                                        </Button>
                                    </Group>
                                </Group>
                                <Text size="xs" c="dimmed">Issuer: <b>{certModalKey.certIssuerDn}</b></Text>
                                <Code block mt="xs" style={{ maxHeight: 160, overflowY: 'auto', whiteSpace: 'pre-wrap' }}>
                                    {certModalKey.certificatePem}
                                </Code>
                            </Paper>
                        )}

                        {canOperate && (
                            <>
                                <Divider label={certModalKey.hasCertificate ? 'Replace Certificate for This Key' : 'Import CA-Signed Certificate (0 HSM Calls)'} labelPosition="center" />
                                <form onSubmit={handleImportKeyCert}>
                                    <Stack gap="sm">
                                        <Group justify="space-between" wrap="wrap" gap="xs">
                                            <Group gap={6}>
                                                <Text size="sm" fw={500}>X.509 Certificate PEM (requires id-kp-OCSPSigning EKU)</Text>
                                                <InfoTooltip label="RFC 6960 requires delegated OCSP responder certificates to carry Extended Key Usage OID 1.3.6.1.5.5.7.3.9 (id-kp-OCSPSigning)." />
                                            </Group>
                                            <FileButton
                                                onChange={(file) => {
                                                    if (!file) return;
                                                    const r = new FileReader();
                                                    r.onload = () => { if (typeof r.result === 'string') setCertPemInput(r.result); };
                                                    r.readAsText(file);
                                                }}
                                                accept=".pem,.crt,.cer"
                                            >
                                                {(props) => <Button {...props} size="xs" variant="light" leftSection={<IconUpload size={14} />}>Upload .pem</Button>}
                                            </FileButton>
                                        </Group>
                                        <Textarea
                                            placeholder="-----BEGIN CERTIFICATE-----&#10;MIID...&#10;-----END CERTIFICATE-----"
                                            minRows={5}
                                            maxRows={9}
                                            value={certPemInput}
                                            onChange={(e) => setCertPemInput(e.currentTarget.value)}
                                            required
                                        />
                                        {isAdmin && (
                                            <Switch
                                                label="Activate this key immediately after import"
                                                checked={certActivateNow}
                                                onChange={(e) => setCertActivateNow(e.currentTarget.checked)}
                                                color="green"
                                            />
                                        )}
                                        <Group justify="flex-end">
                                            <Button variant="default" onClick={() => setCertModalKey(null)}>Close</Button>
                                            <Button type="submit" color="indigo" loading={certLoading} leftSection={<IconCertificate size={15} />}>
                                                Import Certificate
                                            </Button>
                                        </Group>
                                    </Stack>
                                </form>
                            </>
                        )}
                    </Stack>
                )}
            </Modal>

            {/* Modal: Select Target HSM Token for Key & CSR Generation */}
            <Modal
                opened={csrTokenPickerOpen}
                onClose={() => setCsrTokenPickerOpen(false)}
                title={<Group gap="xs"><IconFileCertificate size={20} color="#38bdf8" /><Text fw={700}>Select HSM Token for Key &amp; CSR</Text></Group>}
                size="md"
            >
                <form
                    onSubmit={(e) => {
                        e.preventDefault();
                        if (csrTargetTokenId) runGenerateNextKeyCsr(csrTargetTokenId);
                    }}
                >
                    <Stack gap="md">
                        <Alert color="cyan" variant="light">
                            This signer is linked to <b>{(signer.tokens || []).length} HSM Tokens</b>. Choose which unlocked token should generate the new non-extractable keypair and sign the PKCS#10 CSR.
                        </Alert>
                        <Select
                            label="Target HSM Crypto Token"
                            placeholder="Select an active HSM Token"
                            data={(signer.tokens || []).map((t, idx) => ({
                                value: t.deviceId,
                                label: `#${idx + 1} · ${t.deviceId} · ${t.tokenLabel || 'slot ' + t.slotId} (${t.activationState === 'ACTIVE' ? 'ACTIVE' : 'DEACTIVATED / LOCKED'})`,
                                disabled: t.activationState !== 'ACTIVE',
                            }))}
                            value={csrTargetTokenId}
                            onChange={(val) => setCsrTargetTokenId(val || '')}
                            required
                        />
                        <Group justify="flex-end">
                            <Button variant="default" onClick={() => setCsrTokenPickerOpen(false)}>Cancel</Button>
                            <Button type="submit" color="cyan" loading={saving} disabled={!csrTargetTokenId} leftSection={<IconFileCertificate size={15} />}>
                                Generate Key &amp; CSR
                            </Button>
                        </Group>
                    </Stack>
                </form>
            </Modal>

            {/* Modal: Link HSM Token to Signer */}
            <Modal
                opened={linkTokenModalOpen}
                onClose={() => setLinkTokenModalOpen(false)}
                title={<Group gap="xs"><IconCpu size={20} color="#38bdf8" /><Text fw={700}>Link HSM Token to {signer.name}</Text></Group>}
                size="md"
            >
                <form onSubmit={handleLinkToken}>
                    <Stack gap="md">
                        <Alert color="cyan" variant="light">
                            Link another HSM Crypto Token to this Signer. All bound tokens act as peer signing tokens ordered by priority.
                        </Alert>
                        <Select
                            label="Available HSM Crypto Tokens"
                            placeholder="Choose a token..."
                            data={availableTokensToLink}
                            value={linkTokenDeviceId}
                            onChange={(val) => setLinkTokenDeviceId(val || '')}
                            searchable
                            required
                        />
                        <Group justify="flex-end">
                            <Button variant="default" onClick={() => setLinkTokenModalOpen(false)}>Cancel</Button>
                            <Button type="submit" color="blue" loading={saving} leftSection={<IconLink size={15} />}>
                                Link Token
                            </Button>
                        </Group>
                    </Stack>
                </form>
            </Modal>

            {/* Modal: Deactivate Scope Choice (This Node vs All Nodes) */}
            <Modal
                opened={Boolean(deactivateTarget)}
                onClose={() => setDeactivateTarget(null)}
                title={
                    <Group gap="xs">
                        <IconLock size={20} color="#f97316" />
                        <Text fw={700}>
                            Deactivate {deactivateTarget?.type === 'token' ? 'Crypto Token' : 'OCSP Signer'}: {deactivateTarget?.label}
                        </Text>
                    </Group>
                }
                size="md"
            >
                <Stack gap="md">
                    <Radio.Group label="Choose Deactivation Scope" value={deactivateScope} onChange={setDeactivateScope}>
                        <Stack gap="sm" mt="xs">
                            <Paper withBorder p="sm" radius="sm" style={{ backgroundColor: 'rgba(0,0,0,0.2)' }}>
                                <Radio
                                    value="THIS_NODE"
                                    label={deactivateTarget?.type === 'token' ? 'This Node Only (JVM Session C_Logout)' : 'This Node Only (Pause in local JVM)'}
                                    description={deactivateTarget?.type === 'token'
                                        ? 'Logs out PKCS#11 on this instance only. /ocsp/health returns 503 so your Load Balancer drains this node while other nodes stay ACTIVE.'
                                        : 'Pauses this signer on this instance only. Other cluster instances and MariaDB remain ACTIVE.'}
                                />
                            </Paper>
                            <Paper withBorder p="sm" radius="sm" style={{ backgroundColor: 'rgba(249, 115, 22, 0.08)', borderColor: 'rgba(249, 115, 22, 0.35)' }}>
                                <Radio
                                    value="ALL_NODES"
                                    label={deactivateTarget?.type === 'token' ? 'All Nodes — Cluster-Wide (Disable in DB + Broadcast)' : 'All Nodes — Cluster-Wide (Deactivate in DB + Broadcast)'}
                                    description={deactivateTarget?.type === 'token'
                                        ? 'Disables the token in MariaDB and broadcasts via RabbitMQ fanout so ALL responder instances immediately execute C_Logout.'
                                        : 'Marks the signer INACTIVE in MariaDB and broadcasts via RabbitMQ fanout so ALL responder instances stop signing with it immediately.'}
                                />
                            </Paper>
                        </Stack>
                    </Radio.Group>
                    <Group justify="flex-end">
                        <Button variant="default" onClick={() => setDeactivateTarget(null)}>Cancel</Button>
                        <Button color="orange" loading={saving} leftSection={<IconLock size={15} />} onClick={handleConfirmDeactivate}>
                            Confirm Deactivation
                        </Button>
                    </Group>
                </Stack>
            </Modal>

            {/* Modal: Quick Unlock Token */}
            <Modal
                opened={Boolean(unlockDeviceId)}
                onClose={() => { setUnlockPin(''); setUnlockDeviceId(null); }}
                title={<Group gap="xs"><IconLockOpen size={20} color="#22c55e" /><Text fw={700}>Activate Crypto Token: {unlockDeviceId}</Text></Group>}
            >
                <form onSubmit={handleUnlockToken}>
                    <Stack gap="md">
                        <Alert color="cyan" variant="light">
                            Enter User PIN for <Code>{unlockDeviceId}</Code>. PIN is used once for <Code>C_Login</Code> and immediately wiped from memory.
                        </Alert>
                        <PasswordInput label="PKCS#11 User PIN" placeholder="Enter PIN" value={unlockPin} onChange={(e) => setUnlockPin(e.currentTarget.value)} autoFocus required />
                        <Group justify="flex-end">
                            <Button variant="default" onClick={() => { setUnlockPin(''); setUnlockDeviceId(null); }}>Cancel</Button>
                            <Button type="submit" color="green" loading={saving} leftSection={<IconLockOpen size={16} />}>Activate Token</Button>
                        </Group>
                    </Stack>
                </form>
            </Modal>
        </Container>
    );
};

