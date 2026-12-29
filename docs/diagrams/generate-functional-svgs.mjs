#!/usr/bin/env node
/**
 * Generates publication-grade, custom-icon vector SVGs matching the visual style of
 * Incert-OCSP-Functional-Documentation.pdf — with deeper architectural and technical detail.
 *
 * Outputs:
 *   docs/diagrams/01-global-system-context.svg ... 12-database-er-architecture.svg
 *   and syncs them to docs/modules/ROOT/assets/images/diagrams/ for Antora.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '../..');
const OUT_DIR = path.join(ROOT, 'docs', 'diagrams');
const ANTORA_DIR = path.join(ROOT, 'docs', 'modules', 'ROOT', 'assets', 'images', 'diagrams');

// ---------------------------------------------------------------------------
// Reusable Custom SVG Icons (matching Incert-OCSP-Functional-Documentation.pdf)
// Each icon is drawn in a 48x48 local coordinate space centered at (24,24).
// ---------------------------------------------------------------------------
export const ICONS = {
  relyingParty: `
    <g>
      <rect x="7" y="9" width="34" height="23" rx="3" fill="#1e293b"/>
      <rect x="10" y="12" width="28" height="17" rx="1.5" fill="#3b82f6"/>
      <rect x="20.5" y="18.5" width="7" height="6" rx="1" fill="#f8fafc"/>
      <path d="M22 18.5v-1.8a2 2 0 0 1 4 0v1.8" fill="none" stroke="#f8fafc" stroke-width="1.6"/>
      <path d="M3 34h42l-3 4H6z" fill="#475569"/>
    </g>`,

  ocspResponder: `
    <g>
      <rect x="14" y="2" width="20" height="8" rx="4" fill="#0f172a"/>
      <text x="24" y="8" text-anchor="middle" font-size="6" font-weight="800" fill="#ffffff" font-family="sans-serif">OCSP</text>
      <rect x="8" y="12" width="32" height="9" rx="2.5" fill="#2563eb"/>
      <circle cx="13" cy="16.5" r="1.5" fill="#93c5fd"/><rect x="18" y="15.5" width="17" height="2" rx="1" fill="#bfdbfe"/>
      <rect x="8" y="23" width="32" height="9" rx="2.5" fill="#1d4ed8"/>
      <circle cx="13" cy="27.5" r="1.5" fill="#93c5fd"/><rect x="18" y="26.5" width="17" height="2" rx="1" fill="#bfdbfe"/>
      <rect x="8" y="34" width="32" height="9" rx="2.5" fill="#1e40af"/>
      <circle cx="13" cy="38.5" r="1.5" fill="#93c5fd"/><rect x="18" y="37.5" width="17" height="2" rx="1" fill="#bfdbfe"/>
    </g>`,

  hsm: `
    <g>
      <rect x="7" y="7" width="34" height="34" rx="5" fill="#1c1917"/>
      <g stroke="#f59e0b" stroke-width="2" stroke-linecap="round">
        <line x1="15" y1="3" x2="15" y2="7"/><line x1="21" y1="3" x2="21" y2="7"/><line x1="27" y1="3" x2="27" y2="7"/><line x1="33" y1="3" x2="33" y2="7"/>
        <line x1="15" y1="41" x2="15" y2="45"/><line x1="21" y1="41" x2="21" y2="45"/><line x1="27" y1="41" x2="27" y2="45"/><line x1="33" y1="41" x2="33" y2="45"/>
        <line x1="3" y1="15" x2="7" y2="15"/><line x1="3" y1="21" x2="7" y2="21"/><line x1="3" y1="27" x2="7" y2="27"/><line x1="3" y1="33" x2="7" y2="33"/>
        <line x1="41" y1="15" x2="45" y2="15"/><line x1="41" y1="21" x2="45" y2="21"/><line x1="41" y1="27" x2="45" y2="27"/><line x1="41" y1="33" x2="45" y2="33"/>
      </g>
      <rect x="16" y="21" width="16" height="12" rx="2" fill="#f59e0b"/>
      <path d="M19 21v-3a5 5 0 0 1 10 0v3" fill="none" stroke="#f59e0b" stroke-width="2.5"/>
      <circle cx="24" cy="27" r="1.8" fill="#1c1917"/>
      <circle cx="37" cy="37" r="2.2" fill="#22c55e"/>
    </g>`,

  rabbitmq: `
    <g>
      <path d="M11 8h5a2 2 0 0 1 2 2v12h5V10a2 2 0 0 1 2-2h5a2 2 0 0 1 2 2v12h5a3 3 0 0 1 3 3v12a3 3 0 0 1-3 3H11a3 3 0 0 1-3-3V11a3 3 0 0 1 3-3z" fill="#ea580c"/>
      <rect x="27" y="28" width="7" height="7" rx="1.5" fill="#ffffff"/>
    </g>`,

  kmsCa: `
    <g>
      <path d="M24 4L8 10v13c0 10.5 6.8 18.2 16 21 9.2-2.8 16-10.5 16-21V10L24 4z" fill="#dc2626"/>
      <rect x="16" y="14" width="16" height="13" rx="1.5" fill="#ffffff"/>
      <line x1="19" y1="18" x2="29" y2="18" stroke="#dc2626" stroke-width="1.8"/>
      <line x1="19" y1="22" x2="26" y2="22" stroke="#dc2626" stroke-width="1.8"/>
      <circle cx="28" cy="30" r="3.5" fill="#facc15"/>
      <path d="M26.5 33l-1 5 2.5-1.5 2.5 1.5-1-5" fill="#facc15"/>
    </g>`,

  database: `
    <g>
      <ellipse cx="24" cy="11" rx="15" ry="5.5" fill="#14b8a6"/>
      <path d="M9 11v9c0 3 6.7 5.5 15 5.5s15-2.5 15-5.5v-9c0 3-6.7 5.5-15 5.5S9 14 9 11z" fill="#0d9488"/>
      <path d="M9 20v9c0 3 6.7 5.5 15 5.5s15-2.5 15-5.5v-9c0 3-6.7 5.5-15 5.5S9 23 9 20z" fill="#0f766e"/>
      <path d="M9 29v7c0 3 6.7 5.5 15 5.5s15-2.5 15-5.5v-7c0 3-6.7 5.5-15 5.5S9 32 9 29z" fill="#115e59"/>
    </g>`,

  keycloak: `
    <g>
      <polygon points="15,6 33,6 42,24 33,42 15,42 6,24" fill="#f8fafc" stroke="#475569" stroke-width="3.5"/>
      <circle cx="19" cy="24" r="5" fill="none" stroke="#0284c7" stroke-width="3"/>
      <line x1="24" y1="24" x2="35" y2="24" stroke="#0284c7" stroke-width="3" stroke-linecap="round"/>
      <line x1="30" y1="24" x2="30" y2="29" stroke="#0284c7" stroke-width="2.8" stroke-linecap="round"/>
      <line x1="34" y1="24" x2="34" y2="28" stroke="#0284c7" stroke-width="2.8" stroke-linecap="round"/>
    </g>`,

  user: `
    <g>
      <circle cx="24" cy="14" r="8" fill="#4f46e5"/>
      <path d="M9 40c0-8.5 6.7-14 15-14s15 5.5 15 14v2H9v-2z" fill="#4f46e5"/>
    </g>`,

  signer: `
    <g>
      <circle cx="24" cy="20" r="13" fill="#1e3a8a"/>
      <path d="M18 30l-3 13 9-4 9 4-3-13" fill="#1d4ed8"/>
      <path d="M18 20l4 4 8-8" fill="none" stroke="#ffffff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
    </g>`,

  keyGreen: `
    <g>
      <circle cx="15" cy="24" r="8" fill="none" stroke="#16a34a" stroke-width="3.5"/>
      <line x1="23" y1="24" x2="42" y2="24" stroke="#16a34a" stroke-width="3.5" stroke-linecap="round"/>
      <line x1="34" y1="24" x2="34" y2="31" stroke="#16a34a" stroke-width="3.2" stroke-linecap="round"/>
      <line x1="40" y1="24" x2="40" y2="29" stroke="#16a34a" stroke-width="3.2" stroke-linecap="round"/>
    </g>`,

  keyTeal: `
    <g>
      <circle cx="15" cy="24" r="8" fill="none" stroke="#0f766e" stroke-width="3.5"/>
      <line x1="23" y1="24" x2="42" y2="24" stroke="#0f766e" stroke-width="3.5" stroke-linecap="round"/>
      <line x1="34" y1="24" x2="34" y2="31" stroke="#0f766e" stroke-width="3.2" stroke-linecap="round"/>
      <line x1="40" y1="24" x2="40" y2="29" stroke="#0f766e" stroke-width="3.2" stroke-linecap="round"/>
    </g>`,

  keyAmber: `
    <g>
      <circle cx="15" cy="24" r="8" fill="none" stroke="#ea580c" stroke-width="3.5"/>
      <line x1="23" y1="24" x2="42" y2="24" stroke="#ea580c" stroke-width="3.5" stroke-linecap="round"/>
      <line x1="34" y1="24" x2="34" y2="31" stroke="#ea580c" stroke-width="3.2" stroke-linecap="round"/>
      <line x1="40" y1="24" x2="40" y2="29" stroke="#ea580c" stroke-width="3.2" stroke-linecap="round"/>
    </g>`,

  keyBlue: `
    <g>
      <circle cx="15" cy="24" r="8" fill="none" stroke="#0284c7" stroke-width="3.5"/>
      <line x1="23" y1="24" x2="42" y2="24" stroke="#0284c7" stroke-width="3.5" stroke-linecap="round"/>
      <line x1="34" y1="24" x2="34" y2="31" stroke="#0284c7" stroke-width="3.2" stroke-linecap="round"/>
      <line x1="40" y1="24" x2="40" y2="29" stroke="#0284c7" stroke-width="3.2" stroke-linecap="round"/>
    </g>`,

  cert: `
    <g>
      <rect x="9" y="6" width="28" height="34" rx="3" fill="#ffffff" stroke="#0284c7" stroke-width="2.5"/>
      <line x1="15" y1="14" x2="31" y2="14" stroke="#0284c7" stroke-width="2.2" stroke-linecap="round"/>
      <line x1="15" y1="20" x2="29" y2="20" stroke="#0284c7" stroke-width="2.2" stroke-linecap="round"/>
      <line x1="15" y1="26" x2="23" y2="26" stroke="#94a3b8" stroke-width="2" stroke-linecap="round"/>
      <circle cx="31" cy="31" r="5" fill="#0284c7"/>
      <path d="M29 35l-1 7 3-2 3 2-1-7" fill="#0284c7"/>
    </g>`,

  certGreen: `
    <g>
      <rect x="9" y="6" width="28" height="34" rx="3" fill="#ffffff" stroke="#16a34a" stroke-width="2.5"/>
      <line x1="15" y1="14" x2="31" y2="14" stroke="#16a34a" stroke-width="2.2" stroke-linecap="round"/>
      <line x1="15" y1="20" x2="29" y2="20" stroke="#16a34a" stroke-width="2.2" stroke-linecap="round"/>
      <circle cx="31" cy="31" r="5" fill="#16a34a"/>
      <path d="M29 35l-1 7 3-2 3 2-1-7" fill="#16a34a"/>
    </g>`,

  certGray: `
    <g>
      <rect x="9" y="6" width="28" height="34" rx="3" fill="#f8fafc" stroke="#94a3b8" stroke-width="2.5"/>
      <line x1="15" y1="14" x2="31" y2="14" stroke="#94a3b8" stroke-width="2.2" stroke-linecap="round"/>
      <line x1="15" y1="20" x2="27" y2="20" stroke="#cbd5e1" stroke-width="2.2" stroke-linecap="round"/>
      <line x1="15" y1="26" x2="23" y2="26" stroke="#cbd5e1" stroke-width="2" stroke-linecap="round"/>
    </g>`,

  console: `
    <g>
      <rect x="5" y="9" width="38" height="30" rx="4" fill="#0f766e"/>
      <circle cx="11" cy="14" r="1.6" fill="#f87171"/>
      <circle cx="16" cy="14" r="1.6" fill="#facc15"/>
      <circle cx="21" cy="14" r="1.6" fill="#4ade80"/>
      <rect x="9" y="19" width="9" height="16" rx="1.5" fill="#ccfbf1"/>
      <rect x="21" y="19" width="18" height="7" rx="1.5" fill="#ffffff"/>
      <rect x="21" y="28" width="18" height="7" rx="1.5" fill="#99f6e4"/>
    </g>`,

  loadBalancer: `
    <g>
      <circle cx="24" cy="24" r="18" fill="#7c3aed"/>
      <line x1="11" y1="24" x2="23" y2="24" stroke="#ffffff" stroke-width="2.8" stroke-linecap="round"/>
      <path d="M23 24l11-8M23 24l11 8M23 24h12" stroke="#ffffff" stroke-width="2.5" stroke-linecap="round"/>
      <circle cx="35" cy="16" r="2.2" fill="#ffffff"/>
      <circle cx="36" cy="24" r="2.2" fill="#ffffff"/>
      <circle cx="35" cy="32" r="2.2" fill="#ffffff"/>
    </g>`,

  observability: `
    <g>
      <rect x="6" y="8" width="36" height="32" rx="4" fill="#0f172a"/>
      <polyline points="11,30 18,22 24,26 31,15 37,20" fill="none" stroke="#38bdf8" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="18" cy="22" r="2.2" fill="#f472b6"/>
      <circle cx="31" cy="15" r="2.2" fill="#4ade80"/>
    </g>`,
};

function placeIcon(name, cx, cy, scale = 1) {
  const s = 24 * scale;
  return `<g transform="translate(${(cx - s).toFixed(1)},${(cy - s).toFixed(1)}) scale(${scale})">${ICONS[name]}</g>`;
}

function wrapSvg(w, h, body) {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif">
  <defs>
    <marker id="arr-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1L10 5L0 9z" fill="#2563eb"/></marker>
    <marker id="arr-green" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1L10 5L0 9z" fill="#16a34a"/></marker>
    <marker id="arr-amber" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1L10 5L0 9z" fill="#d97706"/></marker>
    <marker id="arr-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1L10 5L0 9z" fill="#dc2626"/></marker>
    <marker id="arr-purple" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1L10 5L0 9z" fill="#7c3aed"/></marker>
    <marker id="arr-teal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1L10 5L0 9z" fill="#0d9488"/></marker>
    <marker id="arr-slate" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1L10 5L0 9z" fill="#475569"/></marker>
  </defs>
  <rect width="${w}" height="${h}" rx="12" fill="#ffffff"/>
  ${body}
</svg>`;
}

// ---------------------------------------------------------------------------
// 12 Publication-Grade Architectural SVGs
// ---------------------------------------------------------------------------

function diag01GlobalContext() {
  return wrapSvg(980, 488, `
    <!-- Zone 1: INTERNET / CLIENTS -->
    <rect x="16" y="16" width="215" height="456" rx="10" fill="#fff5f5" stroke="#fca5a5" stroke-width="1.6" stroke-dasharray="6,4"/>
    <text x="28" y="36" font-size="10.5" font-weight="800" fill="#b91c1c" letter-spacing="0.6">INTERNET / CLIENTS</text>

    <!-- Zone 2: INCERT OCSP PLATFORM -->
    <rect x="247" y="16" width="420" height="456" rx="10" fill="#eff6ff" stroke="#93c5fd" stroke-width="1.6" stroke-dasharray="6,4"/>
    <text x="259" y="36" font-size="10.5" font-weight="800" fill="#1d4ed8" letter-spacing="0.6">INCERT OCSP PLATFORM (OCSP-NET)</text>

    <!-- Zone 3: PROTECTED ZONE -->
    <rect x="683" y="16" width="281" height="456" rx="10" fill="#fffbeb" stroke="#fcd34d" stroke-width="1.6" stroke-dasharray="6,4"/>
    <text x="695" y="36" font-size="10.5" font-weight="800" fill="#b45309" letter-spacing="0.6">PROTECTED ZONE (HSM · KMS · IDP)</text>

    <!-- Icons in Zone 1 -->
    ${placeIcon('relyingParty', 118, 92, 1.1)}
    <text x="118" y="132" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">Relying Party</text>
    <text x="118" y="147" text-anchor="middle" font-size="9.5" fill="#64748b">Browser · VPN · OpenSSL</text>

    ${placeIcon('user', 118, 224, 1.05)}
    <text x="118" y="262" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">Administrator</text>
    <text x="118" y="276" text-anchor="middle" font-size="9.5" fill="#64748b">Admin · Agent · Auditor</text>

    ${placeIcon('console', 118, 344, 1.05)}
    <text x="118" y="382" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">Admin Console</text>
    <text x="118" y="396" text-anchor="middle" font-size="9.5" fill="#64748b">React 18 · Mantine 7 SPA</text>

    <!-- Icons in Zone 2 -->
    ${placeIcon('ocspResponder', 452, 92, 1.15)}
    <text x="452" y="134" text-anchor="middle" font-size="12.5" font-weight="800" fill="#0f172a">OCSP Responder</text>
    <text x="452" y="149" text-anchor="middle" font-size="9.5" fill="#64748b">Java 25 · Spring Boot 4.0 · RFC 6960/9654</text>

    ${placeIcon('database', 345, 290, 1.1)}
    <text x="345" y="330" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">MariaDB / PG 16</text>
    <text x="345" y="345" text-anchor="middle" font-size="9.5" fill="#64748b">17 tables · Flyway {vendor}</text>

    ${placeIcon('rabbitmq', 555, 290, 1.1)}
    <text x="555" y="330" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">RabbitMQ 3.13</text>
    <text x="555" y="345" text-anchor="middle" font-size="9.5" fill="#64748b">AMQPS mTLS :5671 · DLQ · Fanout</text>

    ${placeIcon('observability', 452, 380, 0.85)}
    <text x="452" y="414" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">OTel Collector → Jaeger &amp; Prometheus</text>

    <!-- Icons in Zone 3 -->
    ${placeIcon('hsm', 822, 92, 1.15)}
    <text x="822" y="134" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">Multi-HSM (PKCS#11)</text>
    <text x="822" y="149" text-anchor="middle" font-size="9.5" fill="#64748b">SoftHSM2 · p11-kit · Utimaco R3</text>

    ${placeIcon('keycloak', 822, 214, 1.0)}
    <text x="822" y="250" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">Keycloak 24</text>
    <text x="822" y="264" text-anchor="middle" font-size="9.5" fill="#64748b">OIDC PKCE S256 · incert realm</text>

    ${placeIcon('kmsCa', 822, 326, 1.05)}
    <text x="822" y="364" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">KMS / Issuing CAs</text>
    <text x="822" y="378" text-anchor="middle" font-size="9.5" fill="#64748b">Single source of truth · CSR signing</text>

    <!-- Arrows -->
    <line x1="154" y1="82" x2="412" y2="82" stroke="#2563eb" stroke-width="2.2" marker-end="url(#arr-blue)"/>
    <text x="282" y="74" text-anchor="middle" font-size="9.8" font-weight="700" fill="#1d4ed8">1  OCSP request (CertID, RFC 9654 nonce)</text>

    <line x1="412" y1="104" x2="154" y2="104" stroke="#16a34a" stroke-width="2.2" marker-end="url(#arr-green)"/>
    <text x="282" y="118" text-anchor="middle" font-size="9.8" font-weight="700" fill="#15803d">4  signed BasicOCSPResponse (good / revoked / unknown)</text>

    <line x1="490" y1="92" x2="782" y2="92" stroke="#d97706" stroke-width="2.2" marker-end="url(#arr-amber)"/>
    <text x="636" y="84" text-anchor="middle" font-size="9.8" font-weight="700" fill="#b45309">3  sign via PKCS#11 (private keys never leave)</text>

    <line x1="430" y1="154" x2="360" y2="255" stroke="#0d9488" stroke-width="2" marker-end="url(#arr-teal)"/>
    <text x="366" y="205" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f766e">2  read status</text>
    <text x="366" y="218" text-anchor="middle" font-size="8.8" fill="#0f766e">(zero cache)</text>

    <line x1="540" y1="255" x2="475" y2="154" stroke="#7c3aed" stroke-width="2" marker-end="url(#arr-purple)"/>
    <text x="536" y="206" text-anchor="middle" font-size="9.5" font-weight="700" fill="#6d28d9">consume inbox &amp;</text>
    <text x="536" y="219" text-anchor="middle" font-size="8.8" fill="#6d28d9">cluster fanout</text>

    <line x1="784" y1="312" x2="594" y2="294" stroke="#dc2626" stroke-width="2" marker-end="url(#arr-red)"/>
    <text x="692" y="293" text-anchor="middle" font-size="9.3" font-weight="700" fill="#b91c1c">status events &amp; manifests</text>

    <line x1="118" y1="282" x2="118" y2="314" stroke="#475569" stroke-width="1.8" marker-end="url(#arr-slate)"/>
    <path d="M150 335 L420 156" fill="none" stroke="#0d9488" stroke-width="1.8" marker-end="url(#arr-teal)"/>
    <text x="275" y="246" text-anchor="middle" font-size="9.3" font-weight="700" fill="#0f766e" transform="rotate(-31,275,246)">REST /api/v1/admin/** (RBAC)</text>

    <path d="M118 402 L118 456 L948 456 L948 214 L856 214" fill="none" stroke="#475569" stroke-width="1.6" stroke-dasharray="5,4" marker-end="url(#arr-slate)"/>
    <text x="550" y="449" text-anchor="middle" font-size="9.2" font-weight="600" fill="#475569">OIDC Authorization Code + PKCE (S256) login · JWKS validation</text>
  `);
}

function diag02Components() {
  return wrapSvg(960, 440, `
    <rect x="20" y="16" width="920" height="68" rx="8" fill="#f0fdfa" stroke="#14b8a6" stroke-width="1.5"/>
    <text x="34" y="34" font-size="10" font-weight="800" fill="#0f766e">PRESENTATION LAYER — ocsp-console (React 18 · Mantine 7 · Vite 5 · Light/Dark)</text>
    <text x="34" y="54" font-size="10.5" fill="#1e293b">12 Pages: Login · Dashboard · Revocations · Inbox Audit · HSM Devices · Signers · Signer Detail SVG · Signing Certs · Validity · Cert Checker · Trusted CAs · Users</text>
    <text x="34" y="71" font-size="9.2" fill="#64748b">Embedded into Spring Boot JAR (/static/console/) or standalone Nginx container</text>

    <!-- Web Filter Bar -->
    <rect x="20" y="102" width="920" height="58" rx="8" fill="#f8fafc" stroke="#64748b" stroke-width="1.5"/>
    <text x="34" y="120" font-size="10" font-weight="800" fill="#334155">CROSS-CUTTING HTTP &amp; SECURITY FILTER PIPELINE</text>
    <rect x="34" y="128" width="265" height="24" rx="4" fill="#1e293b"/><text x="166" y="144" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">1. PortIsolationFilter (HIGHEST_PRECEDENCE)</text>
    <rect x="315" y="128" width="285" height="24" rx="4" fill="#334155"/><text x="457" y="144" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">2. CorrelationIdFilter + ObservationInterceptor</text>
    <rect x="616" y="128" width="310" height="24" rx="4" fill="#1e3a8a"/><text x="771" y="144" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">3. 3 Ordered Stateless SecurityFilterChains</text>

    <!-- Core Domains -->
    <rect x="20" y="178" width="560" height="162" rx="8" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.6"/>
    <text x="34" y="196" font-size="10" font-weight="800" fill="#1d4ed8">CORE DOMAINS (ArchUnit: ZERO dependency on auth or rabbitmq)</text>

    <rect x="34" y="206" width="166" height="54" rx="6" fill="#ffffff" stroke="#2563eb" stroke-width="1.2"/>
    <text x="117" y="224" text-anchor="middle" font-size="10.5" font-weight="700" fill="#1e3a8a">responder</text>
    <text x="117" y="238" text-anchor="middle" font-size="8.6" fill="#475569">OcspResponderController</text>
    <text x="117" y="250" text-anchor="middle" font-size="8.6" fill="#475569">OcspResponderService</text>

    <rect x="214" y="206" width="174" height="54" rx="6" fill="#ffffff" stroke="#0d9488" stroke-width="1.4"/>
    <text x="301" y="224" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0f766e">signing</text>
    <text x="301" y="238" text-anchor="middle" font-size="8.6" fill="#475569">CaSignerMatcher · Pkcs11Engine</text>
    <text x="301" y="250" text-anchor="middle" font-size="8.6" fill="#475569">OcspSignerManagementService</text>

    <rect x="402" y="206" width="164" height="54" rx="6" fill="#ffffff" stroke="#2563eb" stroke-width="1.2"/>
    <text x="484" y="224" text-anchor="middle" font-size="10.5" font-weight="700" fill="#1e3a8a">status</text>
    <text x="484" y="238" text-anchor="middle" font-size="8.6" fill="#475569">CertificateStatusService</text>
    <text x="484" y="250" text-anchor="middle" font-size="8.6" fill="#475569">RevocationStatus (SHA-1/256)</text>

    <rect x="34" y="272" width="256" height="54" rx="6" fill="#ffffff" stroke="#64748b" stroke-width="1.2"/>
    <text x="162" y="290" text-anchor="middle" font-size="10.5" font-weight="700" fill="#1e293b">client (Embedded OCSP Tester)</text>
    <text x="162" y="304" text-anchor="middle" font-size="8.6" fill="#475569">OcspClientService · Multi-CertID · SSRF Guard</text>
    <text x="162" y="316" text-anchor="middle" font-size="8.6" fill="#475569">UNKNOWN Diagnostics · 32B RFC 9654 Nonce</text>

    <rect x="304" y="272" width="262" height="54" rx="6" fill="#ffffff" stroke="#64748b" stroke-width="1.2"/>
    <text x="435" y="290" text-anchor="middle" font-size="10.5" font-weight="700" fill="#1e293b">dashboard + schedule</text>
    <text x="435" y="304" text-anchor="middle" font-size="8.6" fill="#475569">AdminDashboardController (Micrometer RPS/Lat)</text>
    <text x="435" y="316" text-anchor="middle" font-size="8.6" fill="#475569">ScheduledJobsConfig (Daily 00:00 Expiry Check)</text>

    <!-- Edge Domains -->
    <rect x="600" y="178" width="340" height="162" rx="8" fill="#faf5ff" stroke="#a855f7" stroke-width="1.6"/>
    <text x="614" y="196" font-size="10" font-weight="800" fill="#6b21a8">EDGE &amp; INTEGRATION DOMAINS</text>

    <rect x="614" y="206" width="312" height="36" rx="6" fill="#ffffff" stroke="#7c3aed" stroke-width="1.2"/>
    <text x="770" y="222" text-anchor="middle" font-size="10" font-weight="700" fill="#4c1d95">auth — Keycloak JWT · Local HS256 · mTLS · 19 Permissions</text>
    <text x="770" y="235" text-anchor="middle" font-size="8.4" fill="#64748b">SecurityConfig · OcspPermissionEvaluator · LocalIdentityService</text>

    <rect x="614" y="250" width="312" height="36" rx="6" fill="#ffffff" stroke="#c026d3" stroke-width="1.2"/>
    <text x="770" y="266" text-anchor="middle" font-size="10" font-weight="700" fill="#701a75">trust — TrustedCaService · TomcatNativeMtlsConfig</text>
    <text x="770" y="279" text-anchor="middle" font-size="8.4" fill="#64748b">Zero-restart Tomcat SSL truststore hot-reload (TrustedCasReloadedEvent)</text>

    <rect x="614" y="294" width="312" height="36" rx="6" fill="#ffffff" stroke="#ea580c" stroke-width="1.2"/>
    <text x="770" y="310" text-anchor="middle" font-size="10" font-weight="700" fill="#9a3412">rabbitmq — Inbox · Auto-Replay Reconciliation · Fanout</text>
    <text x="770" y="323" text-anchor="middle" font-size="8.4" fill="#64748b">CertificateStatusConsumer · OutboxReconciliation · ClusterControl</text>

    <!-- ArchUnit divider badge -->
    <rect x="556" y="246" width="68" height="22" rx="4" fill="#fee2e2" stroke="#ef4444"/>
    <text x="590" y="260" text-anchor="middle" font-size="8.2" font-weight="800" fill="#b91c1c">ArchUnit ✕</text>

    <!-- Shared Kernel -->
    <rect x="20" y="358" width="920" height="64" rx="8" fill="#f1f5f9" stroke="#94a3b8" stroke-width="1.5"/>
    <text x="34" y="376" font-size="10" font-weight="800" fill="#334155">SHARED KERNEL (ArchUnit: ZERO dependency on feature domains)</text>
    <text x="34" y="395" font-size="9.5" fill="#1e293b">ProductionSecretsValidator · GlobalExceptionHandler · PatternValidation · CanonicalizeSerialHexUseCase · OpenApiConfig · JacksonConfig · SpaWebMvcConfig</text>
    <text x="34" y="411" font-size="9" fill="#64748b">Cross-domain communication via Spring ApplicationEvents (SigningConfigurationChangedEvent, TrustedCasReloadedEvent, ClusterControlBroadcastEvent)</text>
  `);
}

function diag03Deployment() {
  return wrapSvg(980, 440, `
    <!-- Zone 1 -->
    <rect x="14" y="16" width="188" height="230" rx="9" fill="#fff5f5" stroke="#fca5a5" stroke-width="1.5" stroke-dasharray="5,4"/>
    <text x="24" y="34" font-size="9.5" font-weight="800" fill="#b91c1c">ZONE 1 · PUBLIC</text>
    ${placeIcon('relyingParty', 108, 76, 0.9)}
    <text x="108" y="110" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0f172a">External Clients</text>
    ${placeIcon('loadBalancer', 108, 174, 0.95)}
    <text x="108" y="210" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0f172a">Public L7 LB</text>
    <text x="108" y="223" text-anchor="middle" font-size="8.5" fill="#64748b">Health: GET /ocsp/health</text>

    <!-- Zone 2 -->
    <rect x="14" y="262" width="188" height="162" rx="9" fill="#f5f3ff" stroke="#c4b5fd" stroke-width="1.5" stroke-dasharray="5,4"/>
    <text x="24" y="280" font-size="9.5" font-weight="800" fill="#6d28d9">ZONE 2 · ADMIN / VPN</text>
    ${placeIcon('user', 62, 326, 0.85)}
    <text x="62" y="360" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Operators</text>
    ${placeIcon('keycloak', 150, 326, 0.85)}
    <text x="150" y="360" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Keycloak</text>
    <text x="150" y="373" text-anchor="middle" font-size="8.3" fill="#64748b">:8081 / HTTPS</text>
    <text x="108" y="408" text-anchor="middle" font-size="8.5" fill="#5b21b6">OIDC PKCE + Optional mTLS</text>

    <!-- Zone 3: App Container -->
    <rect x="226" y="16" width="318" height="408" rx="9" fill="#eff6ff" stroke="#60a5fa" stroke-width="1.6" stroke-dasharray="5,4"/>
    <text x="238" y="34" font-size="9.5" font-weight="800" fill="#1d4ed8">ZONE 3 · APP RUNTIME (UID 10001 NON-ROOT)</text>
    ${placeIcon('ocspResponder', 385, 76, 1.05)}
    <text x="385" y="114" text-anchor="middle" font-size="12" font-weight="800" fill="#0f172a">ocsp-responder (JRE 25)</text>
    <text x="385" y="128" text-anchor="middle" font-size="8.8" fill="#475569">ocsp/responder:local · MaxRAMPercentage=75%</text>

    <rect x="244" y="144" width="282" height="62" rx="7" fill="#ffffff" stroke="#2563eb" stroke-width="1.4"/>
    <text x="256" y="162" font-size="10" font-weight="800" fill="#1d4ed8">Port 8080 — Public OCSP Listener</text>
    <text x="256" y="177" font-size="8.8" fill="#334155">PortIsolationFilter: ONLY /ocsp &amp; /ocsp/**</text>
    <text x="256" y="191" font-size="8.5" fill="#64748b">All /api/**, /console/**, /actuator/** → 404</text>

    <rect x="244" y="218" width="282" height="66" rx="7" fill="#ffffff" stroke="#7c3aed" stroke-width="1.4"/>
    <text x="256" y="236" font-size="10" font-weight="800" fill="#6d28d9">Port 9090 (8089 dev) — Admin Listener</text>
    <text x="256" y="251" font-size="8.8" fill="#334155">/console/** · /api/v1/admin/** · /api/v1/auth/**</text>
    <text x="256" y="265" font-size="8.5" fill="#64748b">/actuator/prometheus · /ocsp/health (/ocsp → 404)</text>

    <rect x="244" y="296" width="282" height="54" rx="7" fill="#ffffff" stroke="#0d9488" stroke-width="1.4"/>
    <text x="256" y="314" font-size="10" font-weight="800" fill="#0f766e">Port 8443 — Native Tomcat mTLS (Optional)</text>
    <text x="256" y="329" font-size="8.6" fill="#334155">TLSv1.2+1.3 · WANT · Hot-reloaded trusted_cas</text>

    <rect x="244" y="362" width="282" height="46" rx="7" fill="#fef2f2" stroke="#f87171" stroke-width="1.2"/>
    <text x="385" y="380" text-anchor="middle" font-size="9.2" font-weight="800" fill="#b91c1c">Startup &amp; Runtime Guards</text>
    <text x="385" y="395" text-anchor="middle" font-size="8.3" fill="#7f1d1d">ProductionSecretsValidator · LibraryPathAllowlist</text>

    <!-- Zone 4: Data & HSM -->
    <rect x="568" y="16" width="398" height="278" rx="9" fill="#fffbeb" stroke="#fbbf24" stroke-width="1.6" stroke-dasharray="5,4"/>
    <text x="580" y="34" font-size="9.5" font-weight="800" fill="#b45309">ZONE 4 · RESTRICTED DATA, MESSAGING &amp; MULTI-HSM</text>

    ${placeIcon('database', 642, 82, 0.95)}
    <text x="642" y="118" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">MariaDB :3307</text>
    <text x="642" y="131" text-anchor="middle" font-size="8.5" fill="#64748b">or PostgreSQL :5432</text>

    ${placeIcon('rabbitmq', 772, 82, 0.95)}
    <text x="772" y="118" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">RabbitMQ</text>
    <text x="772" y="131" text-anchor="middle" font-size="8.5" fill="#64748b">AMQPS mTLS :5671</text>

    ${placeIcon('kmsCa', 898, 82, 0.95)}
    <text x="898" y="118" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">External KMS</text>
    <text x="898" y="131" text-anchor="middle" font-size="8.5" fill="#64748b">Outbox &amp; CA</text>

    ${placeIcon('hsm', 642, 200, 0.95)}
    <text x="642" y="236" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">ocsp-hsm (SoftHSM2)</text>
    <text x="642" y="249" text-anchor="middle" font-size="8.3" fill="#64748b">Shared vol chmod 750</text>
    <text x="642" y="261" text-anchor="middle" font-size="8.1" fill="#64748b">ocsp-signing &amp; -2</text>

    ${placeIcon('hsm', 772, 200, 0.95)}
    <text x="772" y="236" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">ocsp-hsm-2 (p11-kit)</text>
    <text x="772" y="249" text-anchor="middle" font-size="8.3" fill="#64748b">Unix socket /run/p11-kit</text>
    <text x="772" y="261" text-anchor="middle" font-size="8.1" fill="#64748b">ocsp-signing-hsm2</text>

    ${placeIcon('hsm', 898, 200, 0.95)}
    <text x="898" y="236" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">Utimaco R3</text>
    <text x="898" y="249" text-anchor="middle" font-size="8.3" fill="#64748b">TCP :3001 (/opt/utimaco)</text>
    <text x="898" y="261" text-anchor="middle" font-size="8.1" fill="#64748b">libcs_pkcs11_R3.so</text>

    <!-- Zone 5: Observability -->
    <rect x="568" y="310" width="398" height="114" rx="9" fill="#f0f9ff" stroke="#38bdf8" stroke-width="1.5" stroke-dasharray="5,4"/>
    <text x="580" y="328" font-size="9.5" font-weight="800" fill="#0369a1">ZONE 5 · OBSERVABILITY PLANE</text>
    ${placeIcon('observability', 636, 370, 0.9)}
    <text x="636" y="405" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">OTel Collector</text>
    <text x="636" y="417" text-anchor="middle" font-size="8.2" fill="#64748b">:4318 OTLP + spanmetrics</text>

    <rect x="716" y="346" width="110" height="58" rx="6" fill="#ffffff" stroke="#0284c7"/>
    <text x="771" y="368" text-anchor="middle" font-size="10" font-weight="700" fill="#0369a1">Jaeger 1.62</text>
    <text x="771" y="384" text-anchor="middle" font-size="8.4" fill="#64748b">UI :16686</text>
    <text x="771" y="396" text-anchor="middle" font-size="8.1" fill="#64748b">Traces + SPM</text>

    <rect x="842" y="346" width="110" height="58" rx="6" fill="#ffffff" stroke="#ea580c"/>
    <text x="897" y="368" text-anchor="middle" font-size="10" font-weight="700" fill="#c2410c">Prometheus</text>
    <text x="897" y="384" text-anchor="middle" font-size="8.4" fill="#64748b">UI :9091</text>
    <text x="897" y="396" text-anchor="middle" font-size="8.1" fill="#64748b">10s scrape</text>

    <!-- Connecting Arrows -->
    <line x1="108" y1="114" x2="108" y2="146" stroke="#2563eb" stroke-width="1.8" marker-end="url(#arr-blue)"/>
    <line x1="142" y1="174" x2="242" y2="174" stroke="#2563eb" stroke-width="2" marker-end="url(#arr-blue)"/>
    <line x1="202" y1="296" x2="242" y2="254" stroke="#7c3aed" stroke-width="2" marker-end="url(#arr-purple)"/>
    <line x1="544" y1="110" x2="608" y2="88" stroke="#0d9488" stroke-width="1.8" marker-end="url(#arr-teal)"/>
    <line x1="544" y1="196" x2="608" y2="196" stroke="#d97706" stroke-width="1.8" marker-end="url(#arr-amber)"/>
    <line x1="544" y1="366" x2="606" y2="366" stroke="#0284c7" stroke-width="1.8" marker-end="url(#arr-blue)"/>
    <line x1="668" y1="370" x2="714" y2="370" stroke="#0284c7" stroke-width="1.6" marker-end="url(#arr-blue)"/>
    <line x1="864" y1="82" x2="806" y2="82" stroke="#dc2626" stroke-width="1.8" marker-end="url(#arr-red)"/>
  `);
}

function diag04Rfc6960Decision() {
  return wrapSvg(920, 560, `
    <!-- Start pill -->
    <rect x="290" y="14" width="240" height="36" rx="18" fill="#0f172a"/>
    <text x="410" y="36" text-anchor="middle" font-size="11.5" font-weight="700" fill="#ffffff">OCSP Request Received (POST / GET)</text>
    <line x1="410" y1="50" x2="410" y2="74" stroke="#2563eb" stroke-width="2" marker-end="url(#arr-blue)"/>

    <!-- Diamond 1 -->
    <polygon points="410,76 550,114 410,152 270,114" fill="#eff6ff" stroke="#2563eb" stroke-width="1.8"/>
    <text x="410" y="108" text-anchor="middle" font-size="10" font-weight="700" fill="#1e3a8a">Valid DER (&lt;=10KB)? 1-10 CertIDs?</text>
    <text x="410" y="122" text-anchor="middle" font-size="9.2" fill="#1e40af">RFC 9654 nonce 1-128B? No unknown critical ext?</text>

    <line x1="550" y1="114" x2="646" y2="114" stroke="#dc2626" stroke-width="1.8" marker-end="url(#arr-red)"/>
    <text x="596" y="107" text-anchor="middle" font-size="9.5" font-weight="700" fill="#dc2626">no</text>
    <rect x="648" y="90" width="248" height="48" rx="7" fill="#fef2f2" stroke="#ef4444" stroke-width="1.5"/>
    <text x="772" y="111" text-anchor="middle" font-size="11" font-weight="800" fill="#991b1b">malformedRequest (1)</text>
    <text x="772" y="127" text-anchor="middle" font-size="9" fill="#b91c1c">unsigned · protects HSM from bad input</text>

    <!-- Diamond 2 -->
    <line x1="410" y1="152" x2="410" y2="178" stroke="#2563eb" stroke-width="2" marker-end="url(#arr-blue)"/>
    <text x="424" y="168" font-size="9.5" font-weight="700" fill="#1d4ed8">yes</text>
    <polygon points="410,180 540,214 410,248 280,214" fill="#eff6ff" stroke="#2563eb" stroke-width="1.8"/>
    <text x="410" y="211" text-anchor="middle" font-size="10" font-weight="700" fill="#1e3a8a">All CertIDs from the</text>
    <text x="410" y="224" text-anchor="middle" font-size="10" font-weight="700" fill="#1e3a8a">same Issuing CA?</text>

    <!-- Diamond 3 -->
    <line x1="410" y1="248" x2="410" y2="274" stroke="#2563eb" stroke-width="2" marker-end="url(#arr-blue)"/>
    <text x="424" y="264" font-size="9.5" font-weight="700" fill="#1d4ed8">yes</text>
    <polygon points="410,276 544,310 410,344 276,310" fill="#eff6ff" stroke="#2563eb" stroke-width="1.8"/>
    <text x="410" y="306" text-anchor="middle" font-size="10" font-weight="700" fill="#1e3a8a">Active signer authorised</text>
    <text x="410" y="320" text-anchor="middle" font-size="9.4" fill="#1e40af">for this CA? (CaSignerMatcher + EKU)</text>

    <line x1="540" y1="214" x2="646" y2="248" stroke="#d97706" stroke-width="1.8" marker-end="url(#arr-amber)"/>
    <text x="596" y="223" font-size="9.5" font-weight="700" fill="#d97706">no</text>
    <line x1="544" y1="310" x2="646" y2="274" stroke="#d97706" stroke-width="1.8" marker-end="url(#arr-amber)"/>
    <text x="596" y="304" font-size="9.5" font-weight="700" fill="#d97706">no</text>
    <rect x="648" y="236" width="248" height="48" rx="7" fill="#fff7ed" stroke="#f97316" stroke-width="1.5"/>
    <text x="772" y="257" text-anchor="middle" font-size="11" font-weight="800" fill="#9a3412">unauthorized (6)</text>
    <text x="772" y="273" text-anchor="middle" font-size="9" fill="#c2410c">unsigned · RFC 6960 §2.3 / §4.2.2.2</text>

    <!-- Diamond 4 -->
    <line x1="410" y1="344" x2="410" y2="370" stroke="#2563eb" stroke-width="2" marker-end="url(#arr-blue)"/>
    <text x="424" y="360" font-size="9.5" font-weight="700" fill="#1d4ed8">yes</text>
    <polygon points="410,372 540,404 410,436 280,404" fill="#eff6ff" stroke="#2563eb" stroke-width="1.8"/>
    <text x="410" y="401" text-anchor="middle" font-size="10" font-weight="700" fill="#1e3a8a">Signer key usable?</text>
    <text x="410" y="415" text-anchor="middle" font-size="9.2" fill="#1e40af">(HSM token unlocked / Pass 1 or 2)</text>

    <line x1="540" y1="404" x2="646" y2="404" stroke="#d97706" stroke-width="1.8" marker-end="url(#arr-amber)"/>
    <text x="596" y="397" text-anchor="middle" font-size="9.5" font-weight="700" fill="#b45309">no</text>
    <rect x="648" y="380" width="248" height="48" rx="7" fill="#fefce8" stroke="#eab308" stroke-width="1.5"/>
    <text x="772" y="401" text-anchor="middle" font-size="11" font-weight="800" fill="#854d0e">tryLater (3)</text>
    <text x="772" y="417" text-anchor="middle" font-size="9" fill="#a16207">unsigned · /ocsp/health = 503</text>

    <!-- Success Box -->
    <line x1="410" y1="436" x2="410" y2="458" stroke="#16a34a" stroke-width="2.2" marker-end="url(#arr-green)"/>
    <text x="424" y="451" font-size="9.5" font-weight="700" fill="#15803d">yes</text>

    <rect x="24" y="460" width="872" height="88" rx="10" fill="#f0fdf4" stroke="#22c55e" stroke-width="1.8"/>
    <text x="40" y="478" font-size="9.5" font-weight="800" fill="#15803d" letter-spacing="0.5">SUCCESSFUL PATH (FRESH · ZERO CACHE)</text>

    ${placeIcon('database', 110, 504, 0.85)}
    <text x="110" y="534" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">1 · Read Status</text>
    <text x="110" y="544" text-anchor="middle" font-size="8.2" fill="#475569">SHA-1 / SHA-256+fallback</text>
    <line x1="158" y1="504" x2="278" y2="504" stroke="#16a34a" stroke-width="1.8" marker-end="url(#arr-green)"/>

    ${placeIcon('certGreen', 330, 504, 0.85)}
    <text x="330" y="534" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">2 · Build Response</text>
    <text x="330" y="544" text-anchor="middle" font-size="8.2" fill="#475569">good / revoked / unknown</text>
    <line x1="382" y1="504" x2="502" y2="504" stroke="#16a34a" stroke-width="1.8" marker-end="url(#arr-green)"/>

    ${placeIcon('hsm', 555, 504, 0.85)}
    <text x="555" y="534" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">3 · Sign in HSM</text>
    <text x="555" y="544" text-anchor="middle" font-size="8.2" fill="#475569">PKCS#11 active key + nonce</text>
    <line x1="606" y1="504" x2="726" y2="504" stroke="#16a34a" stroke-width="1.8" marker-end="url(#arr-green)"/>

    ${placeIcon('relyingParty', 782, 504, 0.85)}
    <text x="782" y="534" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">4 · successful (0)</text>
    <text x="782" y="544" text-anchor="middle" font-size="8.2" fill="#475569">Signed BasicOCSPResponse</text>
  `);
}

function diag05DelegatedResponder() {
  return wrapSvg(920, 310, `
    ${placeIcon('kmsCa', 100, 148, 1.1)}
    <text x="100" y="186" text-anchor="middle" font-size="11.5" font-weight="800" fill="#0f172a">Issuing CA "X"</text>
    <text x="100" y="200" text-anchor="middle" font-size="9" fill="#64748b">KMS / Root or Sub-CA</text>

    ${placeIcon('certGreen', 330, 68, 1.0)}
    <text x="330" y="106" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">Delegated Signer Cert</text>
    <text x="330" y="119" text-anchor="middle" font-size="8.8" fill="#15803d">EKU id-kp-OCSPSigning + ocsp-nocheck</text>
    <text x="330" y="131" text-anchor="middle" font-size="8.6" fill="#64748b">Issued by CA X · AKI = hash(CA X key)</text>

    ${placeIcon('cert', 330, 212, 1.0)}
    <text x="330" y="248" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">End-Entity Certificate</text>
    <text x="330" y="261" text-anchor="middle" font-size="8.8" fill="#64748b">Serial 0x1A2B · Issued by CA X</text>

    ${placeIcon('ocspResponder', 575, 138, 1.1)}
    <text x="575" y="178" text-anchor="middle" font-size="11.5" font-weight="800" fill="#0f172a">OCSP Responder</text>
    <text x="575" y="192" text-anchor="middle" font-size="8.8" fill="#475569">CaSignerMatcher key-first scoring</text>

    ${placeIcon('hsm', 815, 74, 1.05)}
    <text x="815" y="112" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">HSM (PKCS#11)</text>
    <text x="815" y="125" text-anchor="middle" font-size="8.8" fill="#64748b">Signer private key</text>

    ${placeIcon('relyingParty', 815, 212, 1.05)}
    <text x="815" y="248" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">Relying Party</text>
    <text x="815" y="261" text-anchor="middle" font-size="8.8" fill="#64748b">Verifies chain &amp; EKU</text>

    <line x1="136" y1="134" x2="294" y2="78" stroke="#dc2626" stroke-width="1.8" marker-end="url(#arr-red)"/>
    <text x="208" y="96" text-anchor="middle" font-size="9.2" font-weight="700" fill="#dc2626">issues</text>
    <line x1="136" y1="160" x2="294" y2="206" stroke="#dc2626" stroke-width="1.8" marker-end="url(#arr-red)"/>
    <text x="208" y="196" text-anchor="middle" font-size="9.2" font-weight="700" fill="#dc2626">issues</text>

    <line x1="366" y1="74" x2="538" y2="124" stroke="#16a34a" stroke-width="1.8" stroke-dasharray="5,3" marker-end="url(#arr-green)"/>
    <text x="462" y="88" text-anchor="middle" font-size="9.2" font-weight="700" fill="#15803d">match ✔ same CA + EKU</text>

    <line x1="612" y1="126" x2="778" y2="82" stroke="#d97706" stroke-width="2" marker-end="url(#arr-amber)"/>
    <text x="698" y="93" text-anchor="middle" font-size="9.2" font-weight="700" fill="#b45309">sign in HSM</text>

    <line x1="778" y1="202" x2="612" y2="152" stroke="#2563eb" stroke-width="1.8" marker-end="url(#arr-blue)"/>
    <text x="716" y="166" text-anchor="middle" font-size="8.8" font-weight="700" fill="#1d4ed8">CertID: issuerKeyHash</text>
    <line x1="612" y1="162" x2="778" y2="212" stroke="#16a34a" stroke-width="1.8" marker-end="url(#arr-green)"/>
    <text x="676" y="212" text-anchor="middle" font-size="8.8" font-weight="700" fill="#15803d">signed response + cert chain</text>

    <rect x="175" y="274" width="570" height="28" rx="6" fill="#fff7ed" stroke="#f97316" stroke-width="1.3"/>
    <text x="460" y="292" text-anchor="middle" font-size="9.5" font-weight="700" fill="#9a3412">No matching authorised signer → unsigned unauthorized (6) · never signs with a wrong CA key</text>
  `);
}

function diag06SignerModel() {
  return wrapSvg(920, 340, `
    <text x="115" y="26" text-anchor="middle" font-size="9.5" font-weight="800" fill="#64748b" letter-spacing="0.8">1 · SIGNER</text>
    <text x="345" y="26" text-anchor="middle" font-size="9.5" font-weight="800" fill="#64748b" letter-spacing="0.8">2 · CRYPTO TOKENS</text>
    <text x="585" y="26" text-anchor="middle" font-size="9.5" font-weight="800" fill="#64748b" letter-spacing="0.8">3 · HSM KEYS (ocsp_keys)</text>
    <text x="805" y="26" text-anchor="middle" font-size="9.5" font-weight="800" fill="#64748b" letter-spacing="0.8">4 · CERTIFICATES</text>

    <!-- Col 1 -->
    ${placeIcon('signer', 115, 160, 1.15)}
    <text x="115" y="200" text-anchor="middle" font-size="11.5" font-weight="800" fill="#0f172a">OCSP Signer</text>
    <text x="115" y="214" text-anchor="middle" font-size="8.8" fill="#475569">RSA/EC · key size</text>
    <text x="115" y="226" text-anchor="middle" font-size="8.8" fill="#475569">prehashInJvm flag</text>

    <!-- Col 2 -->
    ${placeIcon('hsm', 345, 98, 1.05)}
    <text x="345" y="136" text-anchor="middle" font-size="10.5" font-weight="800" fill="#0f172a">Token A · PRIMARY</text>
    <text x="345" y="149" text-anchor="middle" font-size="8.8" fill="#15803d">ACTIVE (unlocked)</text>

    ${placeIcon('hsm', 345, 224, 1.05)}
    <text x="345" y="262" text-anchor="middle" font-size="10.5" font-weight="800" fill="#0f172a">Token B · FAILOVER</text>
    <text x="345" y="275" text-anchor="middle" font-size="8.8" fill="#15803d">ACTIVE (unlocked)</text>

    <!-- Col 3 -->
    ${placeIcon('keyGreen', 585, 68, 0.95)}
    <text x="585" y="102" text-anchor="middle" font-size="10.5" font-weight="800" fill="#15803d">Key #1 · ACTIVE</text>
    <text x="585" y="114" text-anchor="middle" font-size="8.5" fill="#475569">signing live /ocsp now</text>

    ${placeIcon('keyTeal', 585, 152, 0.95)}
    <text x="585" y="186" text-anchor="middle" font-size="10.5" font-weight="800" fill="#0f766e">Key #2 · READY</text>
    <text x="585" y="198" text-anchor="middle" font-size="8.5" fill="#475569">next key (staged rollover)</text>

    ${placeIcon('keyBlue', 585, 232, 0.95)}
    <text x="585" y="266" text-anchor="middle" font-size="10.5" font-weight="800" fill="#0369a1">Key #3 · CSR PENDING</text>
    <text x="585" y="278" text-anchor="middle" font-size="8.5" fill="#475569">awaiting CA-signed cert</text>

    <!-- Col 4 -->
    ${placeIcon('certGreen', 805, 68, 0.95)}
    <text x="805" y="102" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">Certificate</text>
    <text x="805" y="114" text-anchor="middle" font-size="8.4" fill="#15803d">valid · id-kp-OCSPSigning</text>

    ${placeIcon('cert', 805, 152, 0.95)}
    <text x="805" y="186" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">Certificate</text>
    <text x="805" y="198" text-anchor="middle" font-size="8.4" fill="#0f766e">SPKI verified (0 HSM calls)</text>

    ${placeIcon('certGray', 805, 232, 0.95)}
    <text x="805" y="266" text-anchor="middle" font-size="10" font-weight="700" fill="#475569">PKCS#10 CSR only</text>
    <text x="805" y="278" text-anchor="middle" font-size="8.4" fill="#64748b">submitted to KMS / CA</text>

    <!-- Arrows -->
    <line x1="150" y1="148" x2="310" y2="102" stroke="#16a34a" stroke-width="2.4" marker-end="url(#arr-green)"/>
    <line x1="150" y1="170" x2="310" y2="218" stroke="#16a34a" stroke-width="2" marker-end="url(#arr-green)"/>

    <line x1="382" y1="92" x2="548" y2="70" stroke="#16a34a" stroke-width="2.4" marker-end="url(#arr-green)"/>
    <line x1="382" y1="108" x2="548" y2="148" stroke="#0d9488" stroke-width="2" marker-end="url(#arr-teal)"/>
    <line x1="382" y1="224" x2="548" y2="230" stroke="#64748b" stroke-width="1.8" stroke-dasharray="5,4" marker-end="url(#arr-slate)"/>

    <line x1="624" y1="68" x2="770" y2="68" stroke="#16a34a" stroke-width="2.4" marker-end="url(#arr-green)"/>
    <line x1="624" y1="152" x2="770" y2="152" stroke="#0d9488" stroke-width="2" marker-end="url(#arr-teal)"/>
    <line x1="624" y1="232" x2="770" y2="232" stroke="#64748b" stroke-width="1.8" stroke-dasharray="5,4" marker-end="url(#arr-slate)"/>

    <rect x="44" y="298" width="832" height="28" rx="6" fill="#f8fafc" stroke="#cbd5e1"/>
    <text x="460" y="316" text-anchor="middle" font-size="9.4" font-weight="600" fill="#334155">Solid green = active signing path · teal = staged ready rollover · dashed = pending/locked · max 1 ACTIVE key per signer per HSM token</text>
  `);
}

function diag07Lifecycles() {
  return wrapSvg(920, 320, `
    <!-- Top: Signer Lifecycle -->
    <text x="24" y="24" font-size="10" font-weight="800" fill="#1e3a8a">A · OCSP SIGNER LIFECYCLE</text>
    <rect x="24" y="42" width="136" height="48" rx="8" fill="#f1f5f9" stroke="#64748b" stroke-width="1.5"/>
    <text x="92" y="63" text-anchor="middle" font-size="10.5" font-weight="800" fill="#334155">DRAFT</text>
    <text x="92" y="78" text-anchor="middle" font-size="8.5" fill="#64748b">created · tokens bound</text>

    <rect x="224" y="42" width="152" height="48" rx="8" fill="#e0f2fe" stroke="#0284c7" stroke-width="1.5"/>
    <text x="300" y="63" text-anchor="middle" font-size="10.5" font-weight="800" fill="#0369a1">CSR_GENERATED</text>
    <text x="300" y="78" text-anchor="middle" font-size="8.5" fill="#0284c7">keypair in HSM · CSR ready</text>

    <rect x="440" y="42" width="156" height="48" rx="8" fill="#ccfbf1" stroke="#0d9488" stroke-width="1.5"/>
    <text x="518" y="63" text-anchor="middle" font-size="10.5" font-weight="800" fill="#0f766e">CERT_IMPORTED</text>
    <text x="518" y="78" text-anchor="middle" font-size="8.5" fill="#0d9488">SPKI + EKU verified (0 HSM)</text>

    <rect x="664" y="42" width="180" height="48" rx="8" fill="#dcfce7" stroke="#16a34a" stroke-width="2"/>
    <text x="754" y="63" text-anchor="middle" font-size="11" font-weight="800" fill="#166534">ACTIVE</text>
    <text x="754" y="78" text-anchor="middle" font-size="8.5" fill="#15803d">signs live /ocsp responses</text>

    <line x1="160" y1="66" x2="222" y2="66" stroke="#475569" stroke-width="1.8" marker-end="url(#arr-slate)"/>
    <text x="191" y="59" text-anchor="middle" font-size="8.5" font-weight="600" fill="#475569">POST /csr</text>
    <line x1="376" y1="66" x2="438" y2="66" stroke="#475569" stroke-width="1.8" marker-end="url(#arr-slate)"/>
    <text x="407" y="59" text-anchor="middle" font-size="8.5" font-weight="600" fill="#475569">POST /cert</text>
    <line x1="596" y1="66" x2="662" y2="66" stroke="#16a34a" stroke-width="2" marker-end="url(#arr-green)"/>
    <text x="629" y="59" text-anchor="middle" font-size="8.5" font-weight="700" fill="#15803d">PUT /activate</text>

    <!-- Secondary states -->
    <rect x="260" y="148" width="196" height="48" rx="8" fill="#fff7ed" stroke="#f97316" stroke-width="1.5"/>
    <text x="358" y="169" text-anchor="middle" font-size="10" font-weight="800" fill="#c2410c">TOKEN_LOCKED</text>
    <text x="358" y="184" text-anchor="middle" font-size="8.5" fill="#9a3412">tryLater (3) until PIN unlock</text>

    <rect x="488" y="148" width="176" height="48" rx="8" fill="#f1f5f9" stroke="#64748b" stroke-width="1.5"/>
    <text x="576" y="169" text-anchor="middle" font-size="10" font-weight="800" fill="#334155">INACTIVE</text>
    <text x="576" y="184" text-anchor="middle" font-size="8.5" fill="#64748b">paused (THIS_NODE / ALL)</text>

    <rect x="696" y="148" width="184" height="48" rx="8" fill="#fef2f2" stroke="#ef4444" stroke-width="1.5"/>
    <text x="788" y="169" text-anchor="middle" font-size="10" font-weight="800" fill="#b91c1c">EXPIRED</text>
    <text x="788" y="184" text-anchor="middle" font-size="8.5" fill="#dc2626">now &gt; notAfter (cron alerts 3d)</text>

    <line x1="684" y1="90" x2="412" y2="147" stroke="#ea580c" stroke-width="1.7" stroke-dasharray="5,3" marker-end="url(#arr-amber)"/>
    <text x="525" y="114" font-size="8.3" font-weight="700" fill="#c2410c">token locked</text>
    <line x1="432" y1="148" x2="704" y2="92" stroke="#16a34a" stroke-width="1.7" marker-end="url(#arr-green)"/>
    <text x="582" y="131" font-size="8.3" font-weight="700" fill="#15803d">PIN unlocked</text>

    <line x1="726" y1="90" x2="604" y2="146" stroke="#475569" stroke-width="1.6" marker-end="url(#arr-slate)"/>
    <line x1="772" y1="90" x2="788" y2="146" stroke="#dc2626" stroke-width="1.6" marker-end="url(#arr-red)"/>

    ${placeIcon('signer', 92, 162, 0.9)}
    <text x="92" y="198" text-anchor="middle" font-size="8.5" font-weight="700" fill="#b45309">Daily 00:00 cron alerts</text>
    <text x="92" y="210" text-anchor="middle" font-size="8.2" fill="#b45309">&lt;= 3 days before expiry</text>

    <!-- Bottom: Pattern 2 HSM Device Lifecycle -->
    <rect x="24" y="232" width="872" height="74" rx="9" fill="#fffbeb" stroke="#fbbf24" stroke-width="1.5"/>
    <text x="40" y="250" font-size="9.5" font-weight="800" fill="#b45309">B · CRYPTO DEVICE LIFECYCLE (PATTERN 2 ZERO-PIN AT REST)</text>

    <rect x="44" y="260" width="160" height="34" rx="6" fill="#ffffff" stroke="#d97706" stroke-width="1.5"/>
    <text x="124" y="281" text-anchor="middle" font-size="10" font-weight="800" fill="#92400e">LOCKED (Boot State)</text>

    <rect x="366" y="260" width="180" height="34" rx="6" fill="#dcfce7" stroke="#16a34a" stroke-width="1.8"/>
    <text x="456" y="281" text-anchor="middle" font-size="10" font-weight="800" fill="#166534">ACTIVE (C_Login Pool)</text>

    <rect x="706" y="260" width="168" height="34" rx="6" fill="#fef2f2" stroke="#ef4444" stroke-width="1.5"/>
    <text x="790" y="281" text-anchor="middle" font-size="10" font-weight="800" fill="#b91c1c">ERROR (Health DOWN)</text>

    <line x1="204" y1="270" x2="364" y2="270" stroke="#16a34a" stroke-width="1.8" marker-end="url(#arr-green)"/>
    <text x="284" y="264" text-anchor="middle" font-size="8.2" font-weight="700" fill="#15803d">POST /activate (wipe PIN)</text>
    <line x1="364" y1="286" x2="204" y2="286" stroke="#d97706" stroke-width="1.8" marker-end="url(#arr-amber)"/>
    <text x="284" y="298" text-anchor="middle" font-size="8.2" font-weight="700" fill="#b45309">C_Logout / USER_NOT_LOGGED_IN</text>
    <line x1="546" y1="277" x2="704" y2="277" stroke="#dc2626" stroke-width="1.6" stroke-dasharray="4,3" marker-end="url(#arr-red)"/>
    <text x="625" y="271" text-anchor="middle" font-size="8.2" fill="#b91c1c">PKCS#11 transport fault</text>
  `);
}

function diag08RolloverAndScope() {
  return wrapSvg(920, 445, `
    <!-- Top: Rollover timeline -->
    <text x="24" y="24" font-size="10" font-weight="800" fill="#1e3a8a">A · ZERO-DOWNTIME KEY ROLLOVER TIMELINE</text>
    <line x1="140" y1="48" x2="880" y2="48" stroke="#cbd5e1" stroke-width="1.5"/>
    <circle cx="240" cy="48" r="4" fill="#1e3a8a"/><text x="240" y="40" text-anchor="middle" font-size="8.8" font-weight="700" fill="#1e3a8a">T1 generate key #2 + CSR</text>
    <circle cx="445" cy="48" r="4" fill="#1e3a8a"/><text x="445" y="40" text-anchor="middle" font-size="8.8" font-weight="700" fill="#1e3a8a">T2 CA issues cert #2</text>
    <circle cx="620" cy="48" r="4" fill="#1e3a8a"/><text x="620" y="40" text-anchor="middle" font-size="8.8" font-weight="700" fill="#1e3a8a">T3 import cert #2</text>
    <circle cx="775" cy="48" r="4" fill="#16a34a"/><text x="775" y="40" text-anchor="middle" font-size="8.8" font-weight="700" fill="#15803d">T4 activate key #2</text>

    ${placeIcon('keyGreen', 68, 86, 0.78)}
    <text x="68" y="114" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Key #1</text>
    <rect x="140" y="70" width="635" height="28" rx="5" fill="#16a34a"/>
    <text x="457" y="88" text-anchor="middle" font-size="10" font-weight="700" fill="#ffffff">ACTIVE: signing every live /ocsp response</text>
    <rect x="779" y="70" width="104" height="28" rx="5" fill="#e2e8f0" stroke="#94a3b8"/>
    <text x="831" y="88" text-anchor="middle" font-size="9.5" font-weight="700" fill="#475569">STANDBY</text>

    ${placeIcon('keyTeal', 68, 144, 0.78)}
    <text x="68" y="172" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Key #2</text>
    <rect x="240" y="128" width="380" height="28" rx="5" fill="#e0f2fe" stroke="#0284c7"/>
    <text x="430" y="146" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0369a1">CSR PENDING (private key inside HSM)</text>
    <rect x="624" y="128" width="151" height="28" rx="5" fill="#ccfbf1" stroke="#0d9488"/>
    <text x="699" y="146" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f766e">READY</text>
    <rect x="779" y="128" width="104" height="28" rx="5" fill="#16a34a"/>
    <text x="831" y="146" text-anchor="middle" font-size="9.5" font-weight="700" fill="#ffffff">ACTIVE</text>

    <rect x="140" y="166" width="743" height="22" rx="4" fill="#f0fdf4" stroke="#86efac"/>
    <text x="511" y="181" text-anchor="middle" font-size="9" font-weight="700" fill="#166534">Zero downtime: atomic swap on AFTER_COMMIT + RabbitMQ SIGNER_SYNC fanout across cluster replicas</text>

    <!-- Bottom: THIS_NODE vs ALL_NODES -->
    <rect x="20" y="206" width="428" height="224" rx="9" fill="#f8fafc" stroke="#94a3b8" stroke-width="1.4" stroke-dasharray="5,4"/>
    <text x="34" y="224" font-size="9.5" font-weight="800" fill="#334155">B1 · SCOPE: THIS_NODE (LOCAL MAINTENANCE)</text>
    ${placeIcon('user', 78, 286, 0.85)}
    <text x="78" y="320" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Operator</text>
    <text x="78" y="332" text-anchor="middle" font-size="8.2" fill="#64748b">deactivate</text>

    ${placeIcon('ocspResponder', 228, 258, 0.8)}
    <circle cx="256" cy="242" r="8" fill="#ea580c"/><text x="256" y="245.5" text-anchor="middle" font-size="9" font-weight="800" fill="#fff">✕</text>
    <text x="228" y="290" text-anchor="middle" font-size="9" font-weight="700" fill="#0f172a">Node 1 · 503 drained</text>

    ${placeIcon('ocspResponder', 228, 326, 0.8)}
    <circle cx="256" cy="310" r="8" fill="#16a34a"/><text x="256" y="313.5" text-anchor="middle" font-size="9" font-weight="800" fill="#fff">✓</text>
    <text x="228" y="358" text-anchor="middle" font-size="9" font-weight="700" fill="#0f172a">Node 2 · 200 READY</text>

    ${placeIcon('ocspResponder', 228, 392, 0.8)}
    <circle cx="256" cy="376" r="8" fill="#16a34a"/><text x="256" y="379.5" text-anchor="middle" font-size="9" font-weight="800" fill="#fff">✓</text>
    <text x="228" y="422" text-anchor="middle" font-size="9" font-weight="700" fill="#0f172a">Node 3 · 200 READY</text>

    ${placeIcon('loadBalancer', 376, 326, 0.9)}
    <text x="376" y="362" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Load Balancer</text>
    <text x="376" y="374" text-anchor="middle" font-size="8.2" fill="#64748b">polls /ocsp/health</text>

    <line x1="106" y1="274" x2="196" y2="260" stroke="#ea580c" stroke-width="1.8" marker-end="url(#arr-amber)"/>
    <text x="150" y="259" text-anchor="middle" font-size="8.2" font-weight="700" fill="#c2410c">local only</text>
    <line x1="348" y1="326" x2="262" y2="326" stroke="#16a34a" stroke-width="1.8" marker-end="url(#arr-green)"/>
    <line x1="348" y1="340" x2="262" y2="388" stroke="#16a34a" stroke-width="1.8" marker-end="url(#arr-green)"/>
    <line x1="348" y1="310" x2="266" y2="262" stroke="#ea580c" stroke-width="1.5" stroke-dasharray="4,3"/>

    <!-- ALL_NODES -->
    <rect x="468" y="206" width="432" height="224" rx="9" fill="#f8fafc" stroke="#94a3b8" stroke-width="1.4" stroke-dasharray="5,4"/>
    <text x="482" y="224" font-size="9.5" font-weight="800" fill="#334155">B2 · SCOPE: ALL_NODES (CLUSTER FANOUT)</text>
    ${placeIcon('user', 526, 272, 0.85)}
    <text x="526" y="306" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Operator</text>
    ${placeIcon('rabbitmq', 526, 368, 0.85)}
    <text x="526" y="402" text-anchor="middle" font-size="9" font-weight="700" fill="#0f172a">RabbitMQ Fanout</text>
    <text x="526" y="414" text-anchor="middle" font-size="8" fill="#64748b">ocsp.cluster.control</text>

    ${placeIcon('ocspResponder', 682, 258, 0.8)}
    <circle cx="710" cy="242" r="8" fill="#ea580c"/><text x="710" y="245.5" text-anchor="middle" font-size="9" font-weight="800" fill="#fff">✕</text>
    <text x="682" y="290" text-anchor="middle" font-size="9" font-weight="700" fill="#0f172a">Node 1 · 503 drained</text>

    ${placeIcon('ocspResponder', 682, 326, 0.8)}
    <circle cx="710" cy="310" r="8" fill="#ea580c"/><text x="710" y="313.5" text-anchor="middle" font-size="9" font-weight="800" fill="#fff">✕</text>
    <text x="682" y="358" text-anchor="middle" font-size="9" font-weight="700" fill="#0f172a">Node 2 · 503 drained</text>

    ${placeIcon('ocspResponder', 682, 392, 0.8)}
    <circle cx="710" cy="376" r="8" fill="#ea580c"/><text x="710" y="379.5" text-anchor="middle" font-size="9" font-weight="800" fill="#fff">✕</text>
    <text x="682" y="422" text-anchor="middle" font-size="9" font-weight="700" fill="#0f172a">Node 3 · 503 drained</text>

    ${placeIcon('loadBalancer', 828, 326, 0.9)}
    <text x="828" y="362" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Load Balancer</text>
    <text x="828" y="374" text-anchor="middle" font-size="8.2" fill="#64748b">all nodes drained</text>

    <line x1="526" y1="312" x2="526" y2="338" stroke="#7c3aed" stroke-width="1.8" marker-end="url(#arr-purple)"/>
    <line x1="556" y1="358" x2="646" y2="266" stroke="#7c3aed" stroke-width="1.8" marker-end="url(#arr-purple)"/>
    <line x1="556" y1="368" x2="646" y2="328" stroke="#7c3aed" stroke-width="1.8" marker-end="url(#arr-purple)"/>
    <line x1="556" y1="378" x2="646" y2="392" stroke="#7c3aed" stroke-width="1.8" marker-end="url(#arr-purple)"/>
    <line x1="800" y1="310" x2="720" y2="262" stroke="#ea580c" stroke-width="1.5" stroke-dasharray="4,3"/>
    <line x1="800" y1="326" x2="720" y2="326" stroke="#ea580c" stroke-width="1.5" stroke-dasharray="4,3"/>
    <line x1="800" y1="342" x2="720" y2="390" stroke="#ea580c" stroke-width="1.5" stroke-dasharray="4,3"/>
  `);
}

function diag09BestMatch() {
  return wrapSvg(980, 430, `
    <!-- Left Column: Two-Pass Orchestration -->
    <rect x="16" y="16" width="466" height="398" rx="10" fill="#eff6ff" stroke="#60a5fa" stroke-width="1.6"/>
    <text x="30" y="36" font-size="10.5" font-weight="800" fill="#1d4ed8">1 · MultiProviderOcspSigner.selectSigner (Two-Pass)</text>

    <rect x="34" y="50" width="430" height="34" rx="6" fill="#0f172a"/>
    <text x="249" y="71" text-anchor="middle" font-size="10" font-weight="700" fill="#ffffff">Input: primaryCertId + registeredSigners (ordered activatedAt DESC)</text>

    <rect x="34" y="98" width="210" height="40" rx="6" fill="#ffffff" stroke="#2563eb"/>
    <text x="139" y="116" text-anchor="middle" font-size="9.5" font-weight="700" fill="#1e3a8a">registeredSigners empty?</text>
    <text x="139" y="130" text-anchor="middle" font-size="8.4" fill="#64748b">No active signing certs in DB</text>
    <line x1="244" y1="118" x2="278" y2="118" stroke="#dc2626" stroke-width="1.8" marker-end="url(#arr-red)"/>
    <rect x="280" y="98" width="184" height="40" rx="6" fill="#fefce8" stroke="#eab308"/>
    <text x="372" y="116" text-anchor="middle" font-size="9.5" font-weight="800" fill="#854d0e">TRY_LATER (3)</text>
    <text x="372" y="130" text-anchor="middle" font-size="8.2" fill="#a16207">SignerNotConfiguredException</text>

    <rect x="34" y="152" width="430" height="44" rx="6" fill="#dcfce7" stroke="#16a34a" stroke-width="1.6"/>
    <text x="249" y="170" text-anchor="middle" font-size="10" font-weight="800" fill="#166534">PASS 1 (Unlocked Only): filter isAnyProviderUnlocked == true</text>
    <text x="249" y="185" text-anchor="middle" font-size="8.8" fill="#15803d">Run CaSignerMatcher.selectBest(unlocked, certId) → if hit, go to Failover</text>

    <rect x="34" y="210" width="246" height="48" rx="6" fill="#fff7ed" stroke="#f97316" stroke-width="1.5"/>
    <text x="157" y="229" text-anchor="middle" font-size="9.8" font-weight="800" fill="#9a3412">PASS 2 (Locked Fallback)</text>
    <text x="157" y="244" text-anchor="middle" font-size="8.5" fill="#c2410c">selectBest(ALL signers incl. locked)</text>
    <line x1="280" y1="234" x2="306" y2="234" stroke="#dc2626" stroke-width="1.8" marker-end="url(#arr-red)"/>
    <rect x="308" y="210" width="156" height="48" rx="6" fill="#fef2f2" stroke="#ef4444"/>
    <text x="386" y="229" text-anchor="middle" font-size="9.6" font-weight="800" fill="#991b1b">UNAUTHORIZED (6)</text>
    <text x="386" y="244" text-anchor="middle" font-size="8.2" fill="#b91c1c">if Pass 2 also empty</text>

    <rect x="34" y="272" width="430" height="46" rx="6" fill="#ffffff" stroke="#0d9488" stroke-width="1.5"/>
    <text x="249" y="291" text-anchor="middle" font-size="9.8" font-weight="800" fill="#0f766e">HA Failover + SHA-1 Bridge</text>
    <text x="249" y="306" text-anchor="middle" font-size="8.6" fill="#475569">resolveFailoverProvider(providerIds) · computeSha1IssuerHashes(matched)</text>

    <rect x="34" y="332" width="212" height="66" rx="6" fill="#dcfce7" stroke="#16a34a" stroke-width="1.8"/>
    <text x="140" y="355" text-anchor="middle" font-size="10" font-weight="800" fill="#166534">Provider ACTIVE ✔</text>
    <text x="140" y="370" text-anchor="middle" font-size="8.6" fill="#15803d">Return SelectedSigner</text>
    <text x="140" y="384" text-anchor="middle" font-size="8.2" fill="#15803d">(ContentSigner + chain + SHA-1)</text>

    <rect x="260" y="332" width="204" height="66" rx="6" fill="#fefce8" stroke="#eab308" stroke-width="1.5"/>
    <text x="362" y="355" text-anchor="middle" font-size="10" font-weight="800" fill="#854d0e">Provider LOCKED ✕</text>
    <text x="362" y="370" text-anchor="middle" font-size="8.6" fill="#a16207">Throw DeviceLockedException</text>
    <text x="362" y="384" text-anchor="middle" font-size="8.5" font-weight="700" fill="#a16207">→ TRY_LATER (3)</text>

    <!-- Right Column: CaSignerMatcher Scoring -->
    <rect x="500" y="16" width="464" height="398" rx="10" fill="#f0fdfa" stroke="#14b8a6" stroke-width="1.6"/>
    <text x="514" y="36" font-size="10.5" font-weight="800" fill="#0f766e">2 · CaSignerMatcher.selectBest Candidate Scoring</text>

    <rect x="518" y="50" width="428" height="44" rx="6" fill="#ffffff" stroke="#0d9488"/>
    <text x="530" y="68" font-size="9.6" font-weight="800" fill="#0f766e">Pre-Checks (Exclude if failed)</text>
    <text x="530" y="83" font-size="8.6" fill="#334155">1) Hash OID in {SHA-1, SHA-256, SHA-384, SHA-512}   2) notBefore &lt;= now &lt;= notAfter</text>

    <rect x="518" y="106" width="428" height="60" rx="6" fill="#dcfce7" stroke="#16a34a" stroke-width="1.6"/>
    <text x="530" y="123" font-size="9.8" font-weight="800" fill="#166534">Case 1 · Direct Issuing CA (RFC 6960 §4.2.2.2)</text>
    <text x="530" y="138" font-size="8.6" fill="#15803d">digest(subjectPublicKeyBits) == reqIssuerKeyHash</text>
    <text x="530" y="152" font-size="8.6" fill="#15803d">AND digest(subjectEncoded) == reqIssuerNameHash</text>
    <rect x="844" y="116" width="90" height="40" rx="5" fill="#16a34a"/>
    <text x="889" y="131" text-anchor="middle" font-size="9.5" font-weight="800" fill="#ffffff">Base: 4</text>
    <text x="889" y="145" text-anchor="middle" font-size="8.3" fill="#dcfce7">+1 pref = 5</text>

    <rect x="518" y="176" width="428" height="62" rx="6" fill="#e0f2fe" stroke="#0284c7" stroke-width="1.6"/>
    <text x="530" y="194" font-size="10" font-weight="800" fill="#0369a1">Case 2a · Delegated Signer (SHA-1 + AKI)</text>
    <text x="530" y="209" font-size="8.6" fill="#075985">hasOcspSigningEku == true AND SHA-1 AND AKI != null:</text>
    <text x="530" y="223" font-size="8.6" fill="#075985">rejects if AKI != reqKeyHash; matches if digest(issuer) == reqNameHash</text>
    <rect x="844" y="186" width="90" height="40" rx="5" fill="#0284c7"/>
    <text x="889" y="203" text-anchor="middle" font-size="9.5" font-weight="800" fill="#ffffff">Base: 3</text>
    <text x="889" y="217" text-anchor="middle" font-size="8.3" fill="#e0f2fe">+1 pref = 4</text>

    <rect x="518" y="250" width="428" height="58" rx="6" fill="#f8fafc" stroke="#64748b" stroke-width="1.5"/>
    <text x="530" y="268" font-size="10" font-weight="800" fill="#334155">Case 2b · Delegated Signer (No AKI or SHA-256/384/512)</text>
    <text x="530" y="283" font-size="8.6" fill="#475569">hasOcspSigningEku == true AND (AKI == null OR non-SHA-1):</text>
    <text x="530" y="297" font-size="8.6" fill="#475569">matches if digest(issuerEncoded) == reqIssuerNameHash</text>
    <rect x="844" y="258" width="90" height="40" rx="5" fill="#475569"/>
    <text x="889" y="275" text-anchor="middle" font-size="9.5" font-weight="800" fill="#ffffff">Base: 1</text>
    <text x="889" y="289" text-anchor="middle" font-size="8.3" fill="#f1f5f9">+1 pref = 2</text>

    <rect x="518" y="322" width="428" height="76" rx="6" fill="#fff7ed" stroke="#f97316" stroke-width="1.4"/>
    <text x="530" y="341" font-size="10" font-weight="800" fill="#9a3412">Preferred Bonus &amp; Tie-Break Rule (CaSignerMatcher.java:140-146)</text>
    <text x="530" y="357" font-size="8.7" fill="#7c2d12">• preferred (+1): true when c.providerId == signer.tokens[0].deviceId (primary token)</text>
    <text x="530" y="372" font-size="8.7" fill="#7c2d12">• Strict comparison: if (score &gt; bestScore) → first-seen (activatedAt DESC) wins ties</text>
    <text x="530" y="387" font-size="8.5" fill="#b45309">• Note: preferred Delegated+AKI (4) ties non-preferred Direct CA (4) → recency decides</text>

    <!-- Connector between Pass 1 and Matcher -->
    <line x1="464" y1="174" x2="498" y2="174" stroke="#0d9488" stroke-width="2.2" stroke-dasharray="4,3" marker-end="url(#arr-teal)"/>
  `);
}

function diag10RevocationReconciliation() {
  return wrapSvg(920, 340, `
    ${placeIcon('kmsCa', 100, 68, 1.05)}
    <text x="100" y="106" text-anchor="middle" font-size="11" font-weight="800" fill="#0f172a">KMS / CA</text>
    <text x="100" y="119" text-anchor="middle" font-size="8.6" fill="#64748b">Outbox events &amp; manifests</text>

    ${placeIcon('rabbitmq', 330, 68, 1.05)}
    <text x="330" y="106" text-anchor="middle" font-size="11" font-weight="800" fill="#0f172a">RabbitMQ</text>
    <text x="330" y="119" text-anchor="middle" font-size="8.6" fill="#64748b">AMQPS mTLS :5671 · durable</text>

    ${placeIcon('ocspResponder', 575, 68, 1.05)}
    <text x="575" y="106" text-anchor="middle" font-size="11" font-weight="800" fill="#0f172a">OCSP Responder</text>
    <text x="575" y="119" text-anchor="middle" font-size="8.6" fill="#64748b">Transactional Inbox Listener</text>

    ${placeIcon('database', 815, 68, 1.05)}
    <text x="815" y="106" text-anchor="middle" font-size="11" font-weight="800" fill="#0f172a">MariaDB / PG 16</text>
    <text x="815" y="119" text-anchor="middle" font-size="8.6" fill="#64748b">inbox_event + revocation_status</text>

    <line x1="138" y1="68" x2="292" y2="68" stroke="#dc2626" stroke-width="2" marker-end="url(#arr-red)"/>
    <text x="215" y="60" text-anchor="middle" font-size="9" font-weight="700" fill="#b91c1c">1  status event (v1)</text>
    <line x1="368" y1="68" x2="538" y2="68" stroke="#7c3aed" stroke-width="2" marker-end="url(#arr-purple)"/>
    <text x="453" y="60" text-anchor="middle" font-size="9" font-weight="700" fill="#6d28d9">2  deliver (mTLS)</text>
    <line x1="612" y1="68" x2="778" y2="68" stroke="#0d9488" stroke-width="2" marker-end="url(#arr-teal)"/>
    <text x="695" y="60" text-anchor="middle" font-size="9" font-weight="700" fill="#0f766e">3  dedupe + monotonic upsert</text>

    <!-- DLQ & Reconciliation boxes -->
    <rect x="216" y="154" width="228" height="46" rx="7" fill="#fef2f2" stroke="#ef4444" stroke-width="1.4"/>
    <text x="330" y="173" text-anchor="middle" font-size="10" font-weight="800" fill="#991b1b">Dead-Letter Queue (DLQ)</text>
    <text x="330" y="188" text-anchor="middle" font-size="8.5" fill="#b91c1c">3 retries (500ms×2) → REQUIRES_NEW FAILED</text>
    <line x1="330" y1="124" x2="330" y2="152" stroke="#dc2626" stroke-width="1.6" stroke-dasharray="4,3" marker-end="url(#arr-red)"/>

    <rect x="492" y="154" width="336" height="46" rx="7" fill="#eff6ff" stroke="#2563eb" stroke-width="1.4"/>
    <text x="660" y="173" text-anchor="middle" font-size="10" font-weight="800" fill="#1e3a8a">Zero-REST Auto-Replay Reconciliation</text>
    <text x="660" y="188" text-anchor="middle" font-size="8.5" fill="#1d4ed8">manifest_state (id=1) → compare → REPLAY_EVENTS (15s cooldown)</text>
    <line x1="575" y1="124" x2="575" y2="152" stroke="#2563eb" stroke-width="1.6" stroke-dasharray="4,3" marker-end="url(#arr-blue)"/>

    <!-- Immediate OCSP query strip -->
    <rect x="30" y="228" width="860" height="96" rx="10" fill="#f0fdf4" stroke="#22c55e" stroke-width="1.8"/>
    ${placeIcon('relyingParty', 130, 270, 0.95)}
    <text x="130" y="308" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0f172a">Relying Party</text>

    ${placeIcon('ocspResponder', 515, 270, 0.95)}
    <text x="515" y="308" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0f172a">Next OCSP Request</text>

    ${placeIcon('database', 785, 270, 0.95)}
    <text x="785" y="308" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0f172a">Direct SQL Read (No Cache)</text>

    <line x1="170" y1="262" x2="476" y2="262" stroke="#2563eb" stroke-width="2" marker-end="url(#arr-blue)"/>
    <text x="323" y="254" text-anchor="middle" font-size="9.2" font-weight="700" fill="#1d4ed8">4  is certificate revoked?</text>
    <line x1="476" y1="280" x2="170" y2="280" stroke="#16a34a" stroke-width="2" marker-end="url(#arr-green)"/>
    <text x="323" y="294" text-anchor="middle" font-size="9.2" font-weight="700" fill="#15803d">5  revoked (HSM-signed), visible immediately</text>
    <line x1="554" y1="270" x2="746" y2="270" stroke="#0d9488" stroke-width="2" marker-end="url(#arr-teal)"/>
  `);
}

function diag11AuthRbac() {
  return wrapSvg(920, 340, `
    <!-- Admin Zone -->
    <rect x="18" y="16" width="596" height="308" rx="10" fill="#f0fdfa" stroke="#14b8a6" stroke-width="1.6" stroke-dasharray="6,4"/>
    <text x="32" y="36" font-size="10" font-weight="800" fill="#0f766e">ADMINISTRATION — LOGIN REQUIRED (CHAINS 2 &amp; 3 · STATELESS)</text>

    ${placeIcon('user', 78, 146, 0.95)}
    <text x="78" y="182" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">Administrator</text>
    ${placeIcon('console', 200, 146, 0.95)}
    <text x="200" y="182" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">Admin Console</text>

    ${placeIcon('keycloak', 366, 86, 0.95)}
    <text x="366" y="122" text-anchor="middle" font-size="10" font-weight="800" fill="#0f172a">Mode KEYCLOAK</text>
    <text x="366" y="135" text-anchor="middle" font-size="8.4" fill="#64748b">OIDC PKCE S256 · aud=ocsp-responder</text>

    ${placeIcon('cert', 366, 206, 0.95)}
    <text x="366" y="242" text-anchor="middle" font-size="10" font-weight="800" fill="#0f172a">Mode SELF_MANAGEMENT / mTLS</text>
    <text x="366" y="255" text-anchor="middle" font-size="8.4" fill="#64748b">BCrypt + HS256 JWT (8h) · Tomcat :8443</text>

    ${placeIcon('ocspResponder', 538, 146, 1.0)}
    <text x="538" y="184" text-anchor="middle" font-size="10.5" font-weight="800" fill="#0f172a">Admin API</text>
    <text x="538" y="197" text-anchor="middle" font-size="8.4" fill="#475569">19 @PreAuthorize perms</text>

    <line x1="108" y1="146" x2="168" y2="146" stroke="#475569" stroke-width="1.8" marker-end="url(#arr-slate)"/>
    <line x1="232" y1="134" x2="332" y2="92" stroke="#0d9488" stroke-width="1.8" marker-end="url(#arr-teal)"/>
    <line x1="232" y1="158" x2="332" y2="200" stroke="#0d9488" stroke-width="1.8" marker-end="url(#arr-teal)"/>
    <line x1="402" y1="92" x2="504" y2="136" stroke="#475569" stroke-width="1.8" marker-end="url(#arr-slate)"/>
    <text x="462" y="106" font-size="8.4" font-weight="700" fill="#475569">RS256 JWT</text>
    <line x1="402" y1="200" x2="504" y2="156" stroke="#0d9488" stroke-width="1.8" marker-end="url(#arr-teal)"/>
    <text x="444" y="198" text-anchor="middle" font-size="8.4" font-weight="700" fill="#0f766e">HS256 / mTLS</text>

    <!-- Role Pills -->
    <rect x="44" y="280" width="166" height="28" rx="14" fill="#1e3a8a"/>
    <text x="127" y="298" text-anchor="middle" font-size="9.5" font-weight="800" fill="#ffffff">ROLE_ADMIN (19/19)</text>
    <rect x="228" y="280" width="180" height="28" rx="14" fill="#0f766e"/>
    <text x="318" y="298" text-anchor="middle" font-size="9.5" font-weight="800" fill="#ffffff">AGENT / OPERATOR (12/19)</text>
    <rect x="426" y="280" width="166" height="28" rx="14" fill="#64748b"/>
    <text x="509" y="298" text-anchor="middle" font-size="9.5" font-weight="800" fill="#ffffff">ROLE_AUDITOR (7/19)</text>

    <!-- Public Zone -->
    <rect x="632" y="16" width="270" height="308" rx="10" fill="#eff6ff" stroke="#60a5fa" stroke-width="1.6" stroke-dasharray="6,4"/>
    <text x="646" y="36" font-size="10" font-weight="800" fill="#1d4ed8">PUBLIC OCSP — NO LOGIN (CHAIN 1)</text>
    ${placeIcon('relyingParty', 706, 114, 0.95)}
    <text x="706" y="150" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">Relying Party</text>
    ${placeIcon('ocspResponder', 834, 114, 0.95)}
    <text x="834" y="150" text-anchor="middle" font-size="10" font-weight="700" fill="#0f172a">/ocsp (:8080)</text>
    <line x1="740" y1="114" x2="800" y2="114" stroke="#2563eb" stroke-width="2" marker-end="url(#arr-blue)"/>
    <text x="767" y="196" text-anchor="middle" font-size="9.2" font-weight="600" fill="#1e3a8a">RFC 6960 clients are anonymous;</text>
    <text x="767" y="211" text-anchor="middle" font-size="9.2" font-weight="600" fill="#1e3a8a">trust comes from the HSM signature</text>
    <text x="767" y="226" text-anchor="middle" font-size="9.2" font-weight="600" fill="#1e3a8a">on the response, not from a login.</text>
    <rect x="652" y="254" width="230" height="48" rx="7" fill="#ffffff" stroke="#93c5fd"/>
    <text x="767" y="274" text-anchor="middle" font-size="8.8" font-weight="700" fill="#1d4ed8">Protections: PortIsolationFilter (:8080)</text>
    <text x="767" y="289" text-anchor="middle" font-size="8.4" fill="#475569">10KB max · 10 CertIDs · 128B nonce · SSRF guard</text>
  `);
}

function diag12DatabaseEr() {
  return wrapSvg(980, 440, `
    <!-- Domain 1: HSM & Signers (6 tables) -->
    <rect x="16" y="16" width="464" height="262" rx="10" fill="#fffbeb" stroke="#f59e0b" stroke-width="1.6"/>
    <text x="30" y="36" font-size="10.2" font-weight="800" fill="#b45309">HSM, CRYPTO DEVICES &amp; SIGNERS DOMAIN (6 TABLES)</text>

    <rect x="30" y="50" width="198" height="62" rx="6" fill="#ffffff" stroke="#d97706"/>
    <text x="129" y="67" text-anchor="middle" font-size="10" font-weight="800" fill="#92400e">crypto_providers</text>
    <text x="129" y="81" text-anchor="middle" font-size="8.3" fill="#475569">PK id · UK code · library_path</text>
    <text x="129" y="94" text-anchor="middle" font-size="8.3" fill="#475569">library_wrapper_path · enabled</text>

    <rect x="30" y="130" width="198" height="68" rx="6" fill="#ffffff" stroke="#d97706"/>
    <text x="129" y="147" text-anchor="middle" font-size="10" font-weight="800" fill="#92400e">crypto_devices</text>
    <text x="129" y="161" text-anchor="middle" font-size="8.3" fill="#475569">PK id · UK device_id · FK provider_id</text>
    <text x="129" y="174" text-anchor="middle" font-size="8.3" fill="#475569">token_label · slot_id · pool_size</text>
    <text x="129" y="187" text-anchor="middle" font-size="8.1" fill="#15803d">ZERO PIN columns (Pattern 2)</text>

    <rect x="30" y="214" width="198" height="50" rx="6" fill="#ffffff" stroke="#0d9488"/>
    <text x="129" y="231" text-anchor="middle" font-size="10" font-weight="800" fill="#0f766e">ocsp_signer_tokens</text>
    <text x="129" y="245" text-anchor="middle" font-size="8.3" fill="#475569">FK signer_id · FK token_device_id</text>
    <text x="129" y="257" text-anchor="middle" font-size="8.3" fill="#475569">priority_order · role (UQ pair)</text>

    <rect x="266" y="50" width="198" height="66" rx="6" fill="#ffffff" stroke="#0d9488"/>
    <text x="365" y="67" text-anchor="middle" font-size="10" font-weight="800" fill="#0f766e">ocsp_signers</text>
    <text x="365" y="81" text-anchor="middle" font-size="8.3" fill="#475569">PK id · UK code · status · subject_dn</text>
    <text x="365" y="94" text-anchor="middle" font-size="8.3" fill="#475569">key_id · sig_alg · prehash_in_jvm</text>
    <text x="365" y="107" text-anchor="middle" font-size="8.3" fill="#475569">signing_certificate_id · active</text>

    <rect x="266" y="130" width="198" height="68" rx="6" fill="#ffffff" stroke="#0d9488"/>
    <text x="365" y="147" text-anchor="middle" font-size="10" font-weight="800" fill="#0f766e">ocsp_keys</text>
    <text x="365" y="161" text-anchor="middle" font-size="8.3" fill="#475569">PK id · UK key_label · FK signer_id</text>
    <text x="365" y="174" text-anchor="middle" font-size="8.3" fill="#475569">FK token_device_id · public_key_pem</text>
    <text x="365" y="187" text-anchor="middle" font-size="8.3" fill="#475569">csr_pem · certificate_pem · active</text>

    <rect x="266" y="214" width="198" height="50" rx="6" fill="#ffffff" stroke="#2563eb"/>
    <text x="365" y="231" text-anchor="middle" font-size="10" font-weight="800" fill="#1e3a8a">signing_certificates</text>
    <text x="365" y="245" text-anchor="middle" font-size="8.3" fill="#475569">PK id · UK alias · provider_id · key_label</text>
    <text x="365" y="257" text-anchor="middle" font-size="8.3" fill="#475569">certificate_pem · not_after · active</text>

    <line x1="129" y1="112" x2="129" y2="128" stroke="#d97706" stroke-width="1.6" marker-end="url(#arr-amber)"/>
    <line x1="129" y1="198" x2="129" y2="212" stroke="#0d9488" stroke-width="1.6" marker-end="url(#arr-teal)"/>
    <line x1="228" y1="164" x2="264" y2="164" stroke="#0d9488" stroke-width="1.6" marker-end="url(#arr-teal)"/>
    <line x1="365" y1="116" x2="365" y2="128" stroke="#0d9488" stroke-width="1.6" marker-end="url(#arr-teal)"/>
    <line x1="365" y1="198" x2="365" y2="212" stroke="#2563eb" stroke-width="1.4" stroke-dasharray="3,2" marker-end="url(#arr-blue)"/>
    <line x1="266" y1="84" x2="230" y2="232" stroke="#0d9488" stroke-width="1.4" marker-end="url(#arr-teal)"/>

    <!-- Domain 2: Revocation & Inbox (3 tables) -->
    <rect x="498" y="16" width="466" height="126" rx="10" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.6"/>
    <text x="512" y="36" font-size="10.2" font-weight="800" fill="#1d4ed8">REVOCATION, INBOX &amp; RECONCILIATION DOMAIN (3 TABLES)</text>

    <rect x="512" y="50" width="150" height="78" rx="6" fill="#ffffff" stroke="#2563eb"/>
    <text x="587" y="67" text-anchor="middle" font-size="9.6" font-weight="800" fill="#1e3a8a">revocation_status</text>
    <text x="587" y="81" text-anchor="middle" font-size="8" fill="#475569">UQ (nameHash,keyHash,serial)</text>
    <text x="587" y="94" text-anchor="middle" font-size="8" fill="#475569">SHA-1 &amp; SHA-256 hashes</text>
    <text x="587" y="107" text-anchor="middle" font-size="8" fill="#475569">status · reason · sequence</text>
    <text x="587" y="120" text-anchor="middle" font-size="8" fill="#475569">UQ source_event_id</text>

    <rect x="672" y="50" width="138" height="78" rx="6" fill="#ffffff" stroke="#7c3aed"/>
    <text x="741" y="67" text-anchor="middle" font-size="9.6" font-weight="800" fill="#5b21b6">inbox_event</text>
    <text x="741" y="81" text-anchor="middle" font-size="8" fill="#475569">PK event_id (idempotent)</text>
    <text x="741" y="94" text-anchor="middle" font-size="8" fill="#475569">certificate_serial · seq</text>
    <text x="741" y="107" text-anchor="middle" font-size="8" fill="#475569">processing_status</text>
    <text x="741" y="120" text-anchor="middle" font-size="8" fill="#475569">delivery_tag · redelivered</text>

    <rect x="820" y="50" width="132" height="78" rx="6" fill="#ffffff" stroke="#0284c7"/>
    <text x="886" y="67" text-anchor="middle" font-size="9" font-weight="800" fill="#0369a1">reconciliation_</text>
    <text x="886" y="79" text-anchor="middle" font-size="9" font-weight="800" fill="#0369a1">manifest_state</text>
    <text x="886" y="94" text-anchor="middle" font-size="8" fill="#475569">PK id = 1 (singleton)</text>
    <text x="886" y="107" text-anchor="middle" font-size="8" fill="#475569">total_certs · outbox</text>
    <text x="886" y="120" text-anchor="middle" font-size="8" fill="#475569">manifest_json (TEXT)</text>

    <!-- Domain 3: Identity & mTLS Trust (5 tables) -->
    <rect x="498" y="156" width="466" height="122" rx="10" fill="#faf5ff" stroke="#a855f7" stroke-width="1.6"/>
    <text x="512" y="176" font-size="10.2" font-weight="800" fill="#6b21a8">IDENTITY, RBAC &amp; mTLS TRUST DOMAIN (5 TABLES)</text>

    <rect x="512" y="190" width="106" height="74" rx="6" fill="#ffffff" stroke="#7c3aed"/>
    <text x="565" y="207" text-anchor="middle" font-size="9.5" font-weight="800" fill="#4c1d95">users</text>
    <text x="565" y="221" text-anchor="middle" font-size="7.9" fill="#475569">PK id (UUID)</text>
    <text x="565" y="233" text-anchor="middle" font-size="7.9" fill="#475569">UK username</text>
    <text x="565" y="245" text-anchor="middle" font-size="7.9" fill="#475569">password_hash</text>
    <text x="565" y="257" text-anchor="middle" font-size="7.9" fill="#475569">deleted_at</text>

    <rect x="630" y="190" width="84" height="34" rx="6" fill="#ffffff" stroke="#7c3aed"/>
    <text x="672" y="205" text-anchor="middle" font-size="9" font-weight="800" fill="#4c1d95">user_roles</text>
    <text x="672" y="218" text-anchor="middle" font-size="7.6" fill="#475569">FK user · role</text>

    <rect x="726" y="190" width="86" height="34" rx="6" fill="#ffffff" stroke="#7c3aed"/>
    <text x="769" y="205" text-anchor="middle" font-size="9" font-weight="800" fill="#4c1d95">roles</text>
    <text x="769" y="218" text-anchor="middle" font-size="7.6" fill="#475569">ADMIN/AGENT/AUD</text>

    <rect x="630" y="232" width="182" height="32" rx="6" fill="#ffffff" stroke="#c026d3"/>
    <text x="721" y="246" text-anchor="middle" font-size="9" font-weight="800" fill="#701a75">user_certificates</text>
    <text x="721" y="258" text-anchor="middle" font-size="7.7" fill="#475569">FK user_id · UK fingerprint_sha256 · TEXT</text>

    <rect x="824" y="190" width="128" height="74" rx="6" fill="#ffffff" stroke="#c026d3"/>
    <text x="888" y="207" text-anchor="middle" font-size="9.5" font-weight="800" fill="#701a75">trusted_cas</text>
    <text x="888" y="221" text-anchor="middle" font-size="7.9" fill="#475569">PK id (UUID)</text>
    <text x="888" y="233" text-anchor="middle" font-size="7.9" fill="#475569">UK alias · sha256</text>
    <text x="888" y="245" text-anchor="middle" font-size="7.9" fill="#475569">certificate_pem</text>
    <text x="888" y="257" text-anchor="middle" font-size="7.9" fill="#475569">enabled (hot-reload)</text>

    <!-- Bottom Strip: Legacy + Vendor Parity -->
    <rect x="16" y="294" width="464" height="128" rx="10" fill="#f8fafc" stroke="#94a3b8" stroke-width="1.4" stroke-dasharray="5,4"/>
    <text x="30" y="314" font-size="9.8" font-weight="800" fill="#475569">UNMAPPED LEGACY TABLES IN V1 (3 TABLES — ZERO JAVA REFS)</text>
    <text x="30" y="336" font-size="9" fill="#334155">• cert_event_audit (PK event_id) — superseded by inbox_event</text>
    <text x="30" y="354" font-size="9" fill="#334155">• ocsp_signing_cert (PK id) — superseded by signing_certificates &amp; ocsp_signers</text>
    <text x="30" y="372" font-size="9" fill="#334155">• identity_outbox (PK id) — legacy Keycloak sync table (unused)</text>
    <text x="30" y="402" font-size="8.6" font-weight="700" fill="#64748b">Recommendation (P3): prune in clean V3 migration after confirming zero external SQL consumers.</text>

    <rect x="498" y="294" width="466" height="128" rx="10" fill="#f0fdfa" stroke="#14b8a6" stroke-width="1.5"/>
    <text x="512" y="314" font-size="9.8" font-weight="800" fill="#0f766e">DUAL-VENDOR FLYWAY {vendor} PARITY (MARIADB 10.11 vs POSTGRESQL 16)</text>
    <text x="512" y="336" font-size="8.9" fill="#1e293b">• UUIDs: CHAR(36) in MariaDB vs VARCHAR(36) in PostgreSQL (Hibernate validate)</text>
    <text x="512" y="354" font-size="8.9" fill="#1e293b">• Binary: BINARY(20/32)/VARBINARY(64) vs BYTEA · Booleans: TINYINT(1) vs BOOLEAN</text>
    <text x="512" y="372" font-size="8.9" fill="#1e293b">• TEXT PEMs: @Lob removed in 4eaa0c0 to prevent PostgreSQL OID auto-commit error</text>
    <text x="512" y="390" font-size="8.9" fill="#1e293b">• Seed V2: 3 roles, 2 providers (softhsm2, p11kit-hsm2), 3 devices</text>
    <text x="512" y="408" font-size="8.6" font-weight="700" fill="#b45309">• Gap (P2): add secondary FK indexes to PostgreSQL V1/V3 to match MariaDB</text>
  `);
}

export function generateAllSvgs() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  fs.mkdirSync(ANTORA_DIR, { recursive: true });

  const diagrams = [
    ['01-global-system-context', diag01GlobalContext()],
    ['02-component-architecture', diag02Components()],
    ['03-deployment-network-zones', diag03Deployment()],
    ['04-rfc6960-decision-flow', diag04Rfc6960Decision()],
    ['05-delegated-responder-trust', diag05DelegatedResponder()],
    ['06-signer-model-topology', diag06SignerModel()],
    ['07-signer-device-lifecycle', diag07Lifecycles()],
    ['08-zero-downtime-rollover', diag08RolloverAndScope()],
    ['09-best-match-signer-flowchart', diag09BestMatch()],
    ['10-revocation-reconciliation-flow', diag10RevocationReconciliation()],
    ['11-auth-rbac-security', diag11AuthRbac()],
    ['12-database-er-architecture', diag12DatabaseEr()],
  ];

  for (const [name, svg] of diagrams) {
    fs.writeFileSync(path.join(OUT_DIR, `${name}.svg`), svg, 'utf8');
    fs.writeFileSync(path.join(ANTORA_DIR, `${name}.svg`), svg, 'utf8');
  }
  console.log(`Generated ${diagrams.length} custom-icon vector SVGs in docs/diagrams/ and synced to Antora assets.`);
}

if (process.argv[1] === __filename) {
  generateAllSvgs();
}
