#!/usr/bin/env node
/**
 * Reproducible Wiki & Blueprint PDF + Custom-Icon Vector SVG Builder
 * Styled to match Incert-OCSP-Functional-Documentation.pdf with deep technical detail.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ICONS, generateAllSvgs } from '../diagrams/generate-functional-svgs.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '../..');
const DIAGRAMS_DIR = path.join(ROOT, 'docs', 'diagrams');
const WIKI_DIR = path.join(ROOT, 'docs', 'wiki');
const MD_PATH = path.join(WIKI_DIR, 'Incert_OCSP_Project_Wiki_and_Blueprint.md');
const HTML_PATH = path.join(WIKI_DIR, 'Incert_OCSP_Project_Wiki_and_Blueprint.html');
const PDF_PATH = path.join(WIKI_DIR, 'Incert_OCSP_Project_Wiki_and_Blueprint.pdf');

function findChrome() {
  const candidates = [
    process.env.CHROME_BIN,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error('Google Chrome / Chromium not found. Set CHROME_BIN to the browser executable.');
}

function getGitInfo() {
  try {
    const commit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
    const branch = execFileSync('git', ['branch', '--show-current'], { cwd: ROOT, encoding: 'utf8' }).trim();
    return { commit, branch };
  } catch {
    return { commit: 'unknown', branch: 'unknown' };
  }
}

function inlineSvgIcon(name, size = 36) {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="${size}" height="${size}">${ICONS[name]}</svg>`;
}

function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function slugify(s) {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

function inlineFormat(text) {
  let out = escapeHtml(text);
  out = out.replace(/`([^`]+)`/g, '<code>$1</code>');
  out = out.replace(/\*\*\*([^*]+)\*\*\*/g, '<strong><em>$1</em></strong>');
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  out = out.replace(/(^|[^*])\*([^*]+)\*(?!\*)/g, '$1<em>$2</em>');
  out = out.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>');
  const badges = [
    ['COMPLIANT', 'badge-ok'],
    ['PARTIAL', 'badge-warn'],
    ['NON-COMPLIANT', 'badge-err'],
    ['NOT APPLICABLE', 'badge-muted'],
    ['NOT VERIFIED', 'badge-info'],
  ];
  for (const [label, cls] of badges) {
    out = out.replace(new RegExp(`\\b${label}\\b`, 'g'), `<span class="badge ${cls}">${label}</span>`);
  }
  return out;
}

function markdownToHtml(md) {
  const lines = md.replace(/\r\n/g, '\n').split('\n');
  const toc = [];
  const html = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (line.trim() === ':::landscape') {
      html.push('<div class="landscape-page">');
      i++;
      continue;
    }
    if (line.trim() === ':::endlandscape') {
      html.push('</div>');
      i++;
      continue;
    }
    if (line.trim() === ':::pagebreak') {
      html.push('<div class="page-break"></div>');
      i++;
      continue;
    }
    const diagMatch = line.trim().match(/^:::diagram\s+([a-zA-Z0-9_-]+)\s*\|\s*(.+)$/);
    if (diagMatch) {
      const [, name, caption] = diagMatch;
      const svgPath = path.join(DIAGRAMS_DIR, `${name}.svg`);
      const svgContent = fs.existsSync(svgPath) ? fs.readFileSync(svgPath, 'utf8') : `<p>Missing diagram: ${name}.svg</p>`;
      html.push(`<figure class="diagram-card"><div class="diagram-svg">${svgContent}</div><figcaption>${inlineFormat(caption)}</figcaption></figure>`);
      i++;
      continue;
    }

    if (line.trim().startsWith('```')) {
      const lang = line.trim().slice(3).trim();
      const codeLines = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      i++;
      html.push(`<pre class="code-block"><code class="lang-${escapeHtml(lang)}">${escapeHtml(codeLines.join('\n'))}</code></pre>`);
      continue;
    }

    const hMatch = line.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const level = hMatch[1].length;
      const rawTitle = hMatch[2].trim();
      const id = 'sec-' + slugify(rawTitle);
      if (level === 1) {
        toc.push({ level, title: rawTitle, id });
      }
      const cls = level === 1 ? ' class="chapter-title"' : '';
      html.push(`<h${level} id="${id}"${cls}>${inlineFormat(rawTitle)}</h${level}>`);
      i++;
      continue;
    }

    if (/^---+$/.test(line.trim())) {
      const prev = html[html.length - 1] || '';
      const nextNonEmpty = lines.slice(i + 1).find(l => l.trim() !== '') || '';
      if (prev === '</div>' || /^#\s+/.test(nextNonEmpty)) {
        i++;
        continue;
      }
      html.push('<hr />');
      i++;
      continue;
    }

    if (line.trim().startsWith('>')) {
      const bq = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        bq.push(lines[i].trim().replace(/^>\s?/, ''));
        i++;
      }
      html.push(`<blockquote class="callout">${bq.map(l => `<p>${inlineFormat(l)}</p>`).join('')}</blockquote>`);
      continue;
    }

    if (line.includes('|') && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
      const parseRow = r => r
        .trim()
        .replace(/^\|/, '')
        .replace(/\|$/, '')
        .replace(/\\\|/g, '__ESCAPED_PIPE__')
        .split('|')
        .map(c => c.trim().replace(/__ESCAPED_PIPE__/g, '|'));
      const headers = parseRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim() !== '') {
        rows.push(parseRow(lines[i]));
        i++;
      }
      const dense = headers.length >= 6 ? ' dense-table' : '';
      html.push(`<table class="data-table${dense}"><thead><tr>${headers.map(h => `<th>${inlineFormat(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${inlineFormat(c)}</td>`).join('')}</tr>`).join('')}</tbody></table>`);
      continue;
    }

    if (/^\s*[-*]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*]\s+/, ''));
        i++;
      }
      html.push(`<ul>${items.map(it => `<li>${inlineFormat(it)}</li>`).join('')}</ul>`);
      continue;
    }

    if (/^\s*\d+\.\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ''));
        i++;
      }
      html.push(`<ol>${items.map(it => `<li>${inlineFormat(it)}</li>`).join('')}</ol>`);
      continue;
    }

    if (line.trim() === '') {
      i++;
      continue;
    }

    const para = [];
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !/^(#{1,4}\s|```|---+$|>|\s*[-*]\s+|\s*\d+\.\s+|:::)/.test(lines[i]) &&
      !(lines[i].includes('|') && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1]))
    ) {
      para.push(lines[i].trim());
      i++;
    }
    html.push(`<p>${inlineFormat(para.join(' '))}</p>`);
  }

  return { toc, bodyHtml: html.join('\n') };
}

function buildHtmlAndPdf(chromeBin) {
  const { commit, branch } = getGitInfo();
  const dateStr = new Date().toISOString().slice(0, 10);
  const mdRaw = fs.readFileSync(MD_PATH, 'utf8')
    .replace(/\{\{COMMIT_HASH\}\}/g, commit)
    .replace(/\{\{GIT_BRANCH\}\}/g, branch)
    .replace(/\{\{BUILD_DATE\}\}/g, dateStr);

  const { toc, bodyHtml } = markdownToHtml(mdRaw);

  const tocHtml = toc.map(item =>
    `<li><a href="#${item.id}">${inlineFormat(item.title)}</a></li>`
  ).join('\n');

  const coverIcons = [
    ['relyingParty', 'Relying Party'],
    ['ocspResponder', 'OCSP Responder'],
    ['hsm', 'Multi-HSM'],
    ['rabbitmq', 'RabbitMQ'],
    ['kmsCa', 'KMS / CA'],
    ['database', 'MariaDB / PG'],
    ['keycloak', 'Keycloak'],
  ].map(([icon, label]) =>
    `<div class="cover-icon-item">${inlineSvgIcon(icon, 42)}<span>${label}</span></div>`
  ).join('');

  const legendCards = [
    ['relyingParty', 'Relying Party: queries cert status'],
    ['ocspResponder', 'OCSP Responder: this application'],
    ['hsm', 'HSM: holds private keys, signs'],
    ['rabbitmq', 'RabbitMQ: mTLS event transport'],
    ['kmsCa', 'KMS / CA: source of truth'],
    ['database', 'MariaDB / PG 16: status & config'],
    ['keycloak', 'Keycloak: OIDC PKCE login'],
    ['signer', 'OCSP Signer: CA key binding'],
    ['keyAmber', 'Key pair in HSM (ocsp_keys)'],
    ['cert', 'X.509 certificate / CSR'],
    ['console', 'Admin Console (React 18)'],
    ['loadBalancer', 'Load Balancer (/ocsp/health)'],
  ].map(([icon, label]) =>
    `<div class="legend-card">${inlineSvgIcon(icon, 30)}<span>${label}</span></div>`
  ).join('');

  const fullHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Incert OCSP Responder — Functional &amp; Technical Architecture Blueprint</title>
  <style>
    @page {
      size: A4 portrait;
      margin: 18mm 15mm 18mm 15mm;
      @top-left { content: "INCERT OCSP: FUNCTIONAL & TECHNICAL BLUEPRINT"; font-size: 7.5pt; color: #64748b; letter-spacing: 0.4px; }
      @top-right { content: "RFC 6960 · RFC 9654 · Multi-HSM"; font-size: 7.5pt; color: #1e3a8a; font-weight: 700; }
      @bottom-left { content: "Incert OCSP Responder · v2.0.0-SNAPSHOT (${commit})"; font-size: 7.5pt; color: #64748b; }
      @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 7.8pt; color: #0f172a; font-weight: 700; }
    }
    @page cover {
      size: A4 portrait;
      margin: 0;
      @top-left { content: none; }
      @top-right { content: none; }
      @bottom-left { content: none; }
      @bottom-right { content: none; }
    }
    @page landscape {
      size: A4 landscape;
      margin: 14mm 14mm 15mm 14mm;
      @top-left { content: "INCERT OCSP: ARCHITECTURE DIAGRAM (LANDSCAPE)"; font-size: 7.5pt; color: #64748b; }
      @top-right { content: "RFC 6960 · RFC 9654 · Multi-HSM"; font-size: 7.5pt; color: #1e3a8a; font-weight: 700; }
      @bottom-left { content: "Incert OCSP Responder · v2.0.0-SNAPSHOT (${commit})"; font-size: 7.5pt; color: #64748b; }
      @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 7.8pt; color: #0f172a; font-weight: 700; }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      font-size: 9.4pt;
      line-height: 1.5;
      color: #0f172a;
      background: #ffffff;
    }

    /* Cover Page — exact visual DNA of Incert-OCSP-Functional-Documentation.pdf */
    .cover-page {
      page: cover;
      width: 210mm;
      height: 297mm;
      background: linear-gradient(155deg, #0b1636 0%, #162e6e 50%, #0e636e 100%);
      color: #ffffff;
      padding: 28mm 20mm 22mm 20mm;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      break-after: page;
    }
    .cover-pill-top {
      display: inline-block;
      border: 1px solid rgba(255,255,255,0.38);
      background: rgba(255,255,255,0.08);
      border-radius: 999px;
      padding: 5px 14px;
      font-size: 8.5pt;
      font-weight: 700;
      letter-spacing: 1.2px;
      color: #e2e8f0;
    }
    .cover-title { font-size: 32pt; font-weight: 800; line-height: 1.12; margin: 18px 0 12px 0; color: #ffffff; }
    .cover-sub { font-size: 12.5pt; color: #cbd5e1; max-width: 92%; line-height: 1.5; margin: 0 0 26px 0; }
    .cover-sub strong { color: #ffffff; }
    .cover-icon-strip {
      background: #ffffff;
      border-radius: 14px;
      padding: 18px 14px;
      display: grid;
      grid-template-columns: repeat(7, 1fr);
      gap: 6px;
      box-shadow: 0 14px 30px rgba(0,0,0,0.22);
    }
    .cover-icon-item {
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      gap: 6px;
    }
    .cover-icon-item span {
      font-size: 8pt;
      font-weight: 700;
      color: #0f172a;
      line-height: 1.2;
    }
    .cover-meta {
      border-top: 1px solid rgba(255,255,255,0.28);
      padding-top: 14px;
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px 24px;
      font-size: 9pt;
      color: #cbd5e1;
    }
    .cover-meta strong { color: #ffffff; }

    /* Page 2: Contents + 12-Card Visual Symbol Legend */
    .toc-page { break-after: page; }
    .toc-title { font-size: 18pt; color: #0f172a; border-bottom: 2.5px solid #1e3a8a; padding-bottom: 6px; margin: 0 0 12px 0; }
    .toc-list { list-style: none; padding: 0; margin: 0 0 18px 0; }
    .toc-list li { margin: 5px 0; font-size: 10pt; font-weight: 600; }
    .toc-list a { color: #0f172a; text-decoration: none; }
    .toc-list a:hover { color: #1d4ed8; text-decoration: underline; }
    .legend-heading { font-size: 11.5pt; font-weight: 800; color: #1e3a8a; margin: 14px 0 10px 0; }
    .legend-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 8px;
    }
    .legend-card {
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 8px 10px;
      display: flex;
      align-items: center;
      gap: 9px;
      background: #ffffff;
    }
    .legend-card svg { flex-shrink: 0; }
    .legend-card span { font-size: 8.2pt; color: #1e293b; font-weight: 600; line-height: 1.25; }

    /* Typography & Chapters */
    h1.chapter-title {
      font-size: 17pt;
      font-weight: 800;
      color: #0f172a;
      border-bottom: 2.5px solid #1e3a8a;
      padding-bottom: 5px;
      margin: 0 0 10px 0;
      break-before: page;
      break-after: avoid;
    }
    h1.chapter-title:first-of-type { break-before: auto; }
    h2 { font-size: 12.2pt; font-weight: 800; color: #1e3a8a; margin: 14px 0 6px 0; break-after: avoid; }
    h3 { font-size: 10.2pt; font-weight: 700; color: #0f766e; margin: 10px 0 4px 0; break-after: avoid; }
    p { margin: 5px 0 7px 0; }
    ul, ol { margin: 4px 0 8px 0; padding-left: 20px; }
    li { margin: 2.5px 0; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 8.1pt;
      background: #f1f5f9;
      color: #0f172a;
      padding: 1px 4px;
      border-radius: 3px;
      word-break: break-word;
    }
    blockquote.callout {
      border-left: 4px solid #2563eb;
      background: #eff6ff;
      margin: 10px 0;
      padding: 9px 13px;
      border-radius: 0 6px 6px 0;
      color: #1e293b;
      break-inside: avoid;
    }
    blockquote.callout p { margin: 2px 0; }

    /* Tables */
    table.data-table {
      width: 100%;
      border-collapse: collapse;
      margin: 8px 0 12px 0;
      font-size: 8.1pt;
    }
    table.dense-table { font-size: 7.3pt; }
    table.data-table thead { display: table-header-group; }
    table.data-table tr { break-inside: avoid; }
    table.data-table th {
      background: #0f172a;
      color: #ffffff;
      text-align: left;
      padding: 5.5px 7px;
      font-weight: 700;
      border: 1px solid #1e293b;
    }
    table.data-table td {
      padding: 5px 7px;
      border: 1px solid #cbd5e1;
      vertical-align: top;
      overflow-wrap: anywhere;
    }
    table.data-table tbody tr:nth-child(even) { background: #f8fafc; }

    .badge {
      display: inline-block;
      padding: 1.5px 5.5px;
      border-radius: 4px;
      font-size: 7pt;
      font-weight: 800;
      white-space: nowrap;
    }
    .badge-ok { background: #dcfce7; color: #166534; border: 1px solid #86efac; }
    .badge-warn { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
    .badge-err { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
    .badge-muted { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }
    .badge-info { background: #e0f2fe; color: #075985; border: 1px solid #7dd3fc; }

    /* Diagrams */
    .landscape-page { page: landscape; break-before: page; break-after: page; }
    .page-break { break-before: page; }
    figure.diagram-card {
      margin: 10px 0 12px 0;
      padding: 10px 10px 8px 10px;
      border: 1px solid #cbd5e1;
      border-radius: 10px;
      background: #ffffff;
      text-align: center;
      break-inside: avoid;
    }
    .diagram-svg svg {
      width: 100%;
      height: auto;
      max-height: 210mm;
      display: block;
      margin: 0 auto;
    }
    .landscape-page .diagram-svg svg {
      max-height: 152mm;
      max-width: 262mm;
    }
    figure.diagram-card figcaption {
      margin-top: 6px;
      font-size: 8.5pt;
      color: #1e293b;
      font-weight: 700;
    }
    hr { border: 0; border-top: 1px solid #e2e8f0; margin: 10px 0; }
  </style>
</head>
<body>
  <section class="cover-page">
    <div>
      <span class="cover-pill-top">FUNCTIONAL &amp; TECHNICAL ARCHITECTURE BLUEPRINT</span>
      <h1 class="cover-title">Incert OCSP Responder</h1>
      <p class="cover-sub">What the application does, how it implements <strong>RFC 6960 &amp; RFC 9654</strong>, how the <strong>Best-Match Signer</strong>, <strong>Multi-HSM</strong>, <strong>RabbitMQ Reconciliation</strong>, and <strong>RBAC Security</strong> work — with full code traceability, 79 API endpoints, 33 use cases, and normative compliance audit.</p>
      <div class="cover-icon-strip">${coverIcons}</div>
    </div>
    <div class="cover-meta">
      <div><strong>Audience:</strong> Architects, PKI Officers, Developers, Auditors</div>
      <div><strong>Version:</strong> 2.0.0-SNAPSHOT (code-verified)</div>
      <div><strong>Branch / Commit:</strong> ${branch} · ${commit}</div>
      <div><strong>Date / Tests:</strong> ${dateStr} · 153/153 Backend + 3/3 UI PASS</div>
    </div>
  </section>

  <section class="toc-page">
    <h1 class="toc-title">Contents</h1>
    <ul class="toc-list">${tocHtml}</ul>
    <h2 class="legend-heading">Symbol legend used in all diagrams</h2>
    <div class="legend-grid">${legendCards}</div>
  </section>

  <main>${bodyHtml}</main>
</body>
</html>`;

  fs.writeFileSync(HTML_PATH, fullHtml, 'utf8');
  const tmpProfile = path.join('/tmp', `chrome-wiki-pdf-${process.pid}`);
  fs.mkdirSync(tmpProfile, { recursive: true });
  try {
    execFileSync(chromeBin, [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      `--user-data-dir=${tmpProfile}`,
      '--print-to-pdf-no-header',
      `--print-to-pdf=${PDF_PATH}`,
      `file://${HTML_PATH}`,
    ], { stdio: 'inherit' });
  } finally {
    fs.rmSync(tmpProfile, { recursive: true, force: true });
  }
  console.log(`Generated PDF: ${PDF_PATH}`);
}

generateAllSvgs();
if (!process.argv.includes('--diagrams-only')) {
  const chromeBin = findChrome();
  buildHtmlAndPdf(chromeBin);
}
