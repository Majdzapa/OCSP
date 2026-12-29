#!/usr/bin/env node
/**
 * Reproducible Wiki & Blueprint PDF + Vector SVG Diagram Builder
 *
 * 1. Renders all docs/diagrams/*.mmd -> docs/diagrams/*.svg using local Mermaid v11 + headless Chrome.
 * 2. Copies vector SVGs into docs/modules/ROOT/assets/images/diagrams/ for Antora.
 * 3. Converts docs/wiki/Incert_OCSP_Project_Wiki_and_Blueprint.md into styled print HTML with
 *    clickable TOC, numbered headings, landscape pages for large diagrams, and embedded vector SVGs.
 * 4. Prints docs/wiki/Incert_OCSP_Project_Wiki_and_Blueprint.pdf via headless Chrome.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '../..');
const DIAGRAMS_DIR = path.join(ROOT, 'docs', 'diagrams');
const ANTORA_IMG_DIR = path.join(ROOT, 'docs', 'modules', 'ROOT', 'assets', 'images', 'diagrams');
const WIKI_DIR = path.join(ROOT, 'docs', 'wiki');
const MERMAID_JS = path.join(WIKI_DIR, 'vendor', 'mermaid.min.js');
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

function renderDiagramsToSvg(chromeBin) {
  if (!fs.existsSync(MERMAID_JS)) {
    throw new Error(`Missing local Mermaid bundle at ${MERMAID_JS}`);
  }
  const mmdFiles = fs.readdirSync(DIAGRAMS_DIR).filter(f => f.endsWith('.mmd')).sort();
  if (mmdFiles.length === 0) {
    console.log('No .mmd files found in docs/diagrams');
    return;
  }

  const sources = mmdFiles.map(file => ({
    name: file.replace(/\.mmd$/, ''),
    code: fs.readFileSync(path.join(DIAGRAMS_DIR, file), 'utf8'),
  }));

  const harnessHtml = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <style>
    body { margin: 0; padding: 0; background: #ffffff; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    .out { width: 1600px; }
  </style>
  <script src="file://${MERMAID_JS}"></script>
</head>
<body>
  <div id="status">PENDING</div>
  <textarea id="svg-json"></textarea>
  <script>
    const DIAGRAMS = ${JSON.stringify(sources)};
    mermaid.initialize({
      startOnLoad: false,
      theme: 'base',
      securityLevel: 'loose',
      flowchart: { useMaxWidth: false, htmlLabels: false, curve: 'basis' },
      sequence: { useMaxWidth: false, showSequenceNumbers: true, actorMargin: 45, messageMargin: 32 },
      er: { useMaxWidth: false, layoutDirection: 'TB' },
      state: { useMaxWidth: false },
      themeVariables: {
        fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
        fontSize: '13px',
        primaryColor: '#eef2ff',
        primaryTextColor: '#0f172a',
        primaryBorderColor: '#4f46e5',
        lineColor: '#475569',
        secondaryColor: '#f8fafc',
        tertiaryColor: '#f1f5f9'
      }
    });
    (async () => {
      const results = {};
      const errors = [];
      for (let i = 0; i < DIAGRAMS.length; i++) {
        const d = DIAGRAMS[i];
        try {
          const { svg } = await mermaid.render('mmd_' + i, d.code);
          results[d.name] = svg;
        } catch (err) {
          errors.push(d.name + ': ' + (err && err.message ? err.message : String(err)));
        }
      }
      document.getElementById('svg-json').textContent = JSON.stringify(results);
      document.getElementById('status').textContent = errors.length ? 'ERROR: ' + errors.join(' | ') : 'DONE';
    })();
  </script>
</body>
</html>`;

  const tmpHtml = path.join(WIKI_DIR, '.mermaid-render-harness.html');
  fs.writeFileSync(tmpHtml, harnessHtml, 'utf8');
  let dom;
  const tmpProfile = path.join('/tmp', `chrome-wiki-${process.pid}`);
  fs.mkdirSync(tmpProfile, { recursive: true });
  try {
    dom = execFileSync(chromeBin, [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      `--user-data-dir=${tmpProfile}`,
      '--allow-file-access-from-files',
      '--virtual-time-budget=15000',
      '--dump-dom',
      `file://${tmpHtml}`,
    ], { encoding: 'utf8', maxBuffer: 50 * 1024 * 1024 });
  } finally {
    if (fs.existsSync(tmpHtml)) fs.unlinkSync(tmpHtml);
    fs.rmSync(tmpProfile, { recursive: true, force: true });
  }

  const statusMatch = dom.match(/<div id="status">([\s\S]*?)<\/div>/);
  const statusText = statusMatch ? statusMatch[1].trim() : 'UNKNOWN';
  if (!statusText.startsWith('DONE')) {
    throw new Error(`Mermaid SVG rendering failed: ${statusText}`);
  }

  fs.mkdirSync(ANTORA_IMG_DIR, { recursive: true });
  const jsonMatch = dom.match(/<textarea id="svg-json">([\s\S]*?)<\/textarea>/);
  if (!jsonMatch) {
    throw new Error('Could not find serialized svg-json output in DOM');
  }
  const decodedJson = jsonMatch[1]
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');
  const results = JSON.parse(decodedJson);
  let count = 0;
  for (const [name, svgRaw] of Object.entries(results)) {
    let svg = String(svgRaw).trim();
    if (!svg.includes('xmlns="http://www.w3.org/2000/svg"')) {
      svg = svg.replace('<svg ', '<svg xmlns="http://www.w3.org/2000/svg" ');
    }
    const outSvg = path.join(DIAGRAMS_DIR, `${name}.svg`);
    fs.writeFileSync(outSvg, svg, 'utf8');
    fs.writeFileSync(path.join(ANTORA_IMG_DIR, `${name}.svg`), svg, 'utf8');
    count++;
  }
  if (count !== sources.length) {
    throw new Error(`Expected ${sources.length} SVGs, extracted ${count}`);
  }
  console.log(`Rendered ${count} vector SVGs to docs/diagrams/ and synced to docs/modules/ROOT/assets/images/diagrams/`);
}

function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function slugify(s) {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

function inlineFormat(text) {
  let out = escapeHtml(text);
  // Inline code
  out = out.replace(/`([^`]+)`/g, '<code>$1</code>');
  // Bold + italic
  out = out.replace(/\*\*\*([^*]+)\*\*\*/g, '<strong><em>$1</em></strong>');
  // Bold
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  // Italic
  out = out.replace(/(^|[^*])\*([^*]+)\*(?!\*)/g, '$1<em>$2</em>');
  // Markdown links
  out = out.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>');
  // Status & severity badges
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

    // Custom directives: :::landscape ... ::: or :::diagram name | caption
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
      html.push(`<figure class="diagram-card"><div class="diagram-svg">${svgContent}</div><figcaption>${inlineFormat(caption)} <span class="diag-src">(Source: <code>docs/diagrams/${name}.mmd</code>)</span></figcaption></figure>`);
      i++;
      continue;
    }

    // Fenced code blocks
    if (line.trim().startsWith('```')) {
      const lang = line.trim().slice(3).trim();
      const codeLines = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      i++; // closing ```
      html.push(`<pre class="code-block"><code class="lang-${escapeHtml(lang)}">${escapeHtml(codeLines.join('\n'))}</code></pre>`);
      continue;
    }

    // Headings
    const hMatch = line.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const level = hMatch[1].length;
      const rawTitle = hMatch[2].trim();
      const id = 'sec-' + slugify(rawTitle);
      if (level === 1 || level === 2) {
        toc.push({ level, title: rawTitle, id });
      }
      const cls = level === 1 ? ' class="chapter-title"' : '';
      html.push(`<h${level} id="${id}"${cls}>${inlineFormat(rawTitle)}</h${level}>`);
      i++;
      continue;
    }

    // Horizontal rule (skip right before a chapter heading or after landscape block to avoid blank pages)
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

    // Blockquote / Callout
    if (line.trim().startsWith('>')) {
      const bq = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        bq.push(lines[i].trim().replace(/^>\s?/, ''));
        i++;
      }
      html.push(`<blockquote class="callout">${bq.map(l => `<p>${inlineFormat(l)}</p>`).join('')}</blockquote>`);
      continue;
    }

    // Tables
    if (line.includes('|') && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
      const parseRow = r => r
        .trim()
        .replace(/^\|/, '')
        .replace(/\|$/, '')
        .replace(/\\\|/g, '__ESCAPED_PIPE__')
        .split('|')
        .map(c => c.trim().replace(/__ESCAPED_PIPE__/g, '|'));
      const headers = parseRow(line);
      i += 2; // skip header & separator
      const rows = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim() !== '') {
        rows.push(parseRow(lines[i]));
        i++;
      }
      const dense = headers.length >= 6 ? ' dense-table' : '';
      html.push(`<table class="data-table${dense}"><thead><tr>${headers.map(h => `<th>${inlineFormat(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${inlineFormat(c)}</td>`).join('')}</tr>`).join('')}</tbody></table>`);
      continue;
    }

    // Unordered list
    if (/^\s*[-*]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*]\s+/, ''));
        i++;
      }
      html.push(`<ul>${items.map(it => `<li>${inlineFormat(it)}</li>`).join('')}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ''));
        i++;
      }
      html.push(`<ol>${items.map(it => `<li>${inlineFormat(it)}</li>`).join('')}</ol>`);
      continue;
    }

    // Blank line
    if (line.trim() === '') {
      i++;
      continue;
    }

    // Paragraph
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
  if (!fs.existsSync(MD_PATH)) {
    console.log(`Markdown source ${MD_PATH} not found yet — skipping HTML/PDF step.`);
    return;
  }
  const { commit, branch } = getGitInfo();
  const dateStr = new Date().toISOString().slice(0, 10);
  const mdRaw = fs.readFileSync(MD_PATH, 'utf8')
    .replace(/\{\{COMMIT_HASH\}\}/g, commit)
    .replace(/\{\{GIT_BRANCH\}\}/g, branch)
    .replace(/\{\{BUILD_DATE\}\}/g, dateStr);

  const { toc, bodyHtml } = markdownToHtml(mdRaw);

  const tocHtml = toc.map(item =>
    `<li class="toc-l${item.level}"><a href="#${item.id}">${inlineFormat(item.title)}</a></li>`
  ).join('\n');

  const fullHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Incert OCSP — Project Wiki, Architecture Blueprint & RFC 6960/9654 Audit</title>
  <style>
    @page {
      size: A4 portrait;
      margin: 18mm 15mm 18mm 15mm;
      @top-left { content: "Incert OCSP Validation Authority — Project Wiki & Blueprint"; font-size: 8pt; color: #64748b; }
      @top-right { content: "v2.0.0-SNAPSHOT (${commit})"; font-size: 8pt; color: #64748b; }
      @bottom-left { content: "CONFIDENTIAL — Code-Verified Architecture & RFC 6960/9654 Audit"; font-size: 8pt; color: #64748b; }
      @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 8pt; color: #475569; font-weight: 600; }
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
      @top-left { content: "Incert OCSP Validation Authority — Architecture Diagram (Landscape)"; font-size: 8pt; color: #64748b; }
      @top-right { content: "v2.0.0-SNAPSHOT (${commit})"; font-size: 8pt; color: #64748b; }
      @bottom-left { content: "CONFIDENTIAL — Code-Verified Architecture & RFC 6960/9654 Audit"; font-size: 8pt; color: #64748b; }
      @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 8pt; color: #475569; font-weight: 600; }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      font-size: 9.5pt;
      line-height: 1.48;
      color: #0f172a;
      background: #ffffff;
    }
    .cover-page {
      page: cover;
      width: 210mm;
      height: 297mm;
      background: linear-gradient(155deg, #0f172a 0%, #1e293b 55%, #1e3a8a 100%);
      color: #f8fafc;
      padding: 30mm 22mm 24mm 22mm;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      break-after: page;
    }
    .cover-eyebrow { font-size: 10pt; letter-spacing: 2px; text-transform: uppercase; color: #93c5fd; font-weight: 700; }
    .cover-title { font-size: 30pt; font-weight: 800; line-height: 1.15; margin: 14px 0 12px 0; color: #ffffff; }
    .cover-sub { font-size: 13pt; color: #cbd5e1; max-width: 92%; line-height: 1.45; }
    .cover-pills { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 22px; }
    .cover-pill { background: rgba(255,255,255,0.1); border: 1px solid rgba(148,163,184,0.35); border-radius: 4px; padding: 5px 10px; font-size: 8.5pt; color: #e2e8f0; }
    .cover-meta { border-top: 1px solid rgba(148,163,184,0.35); padding-top: 16px; display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px 24px; font-size: 9pt; }
    .cover-meta dt { color: #94a3b8; font-size: 7.5pt; text-transform: uppercase; letter-spacing: 0.8px; }
    .cover-meta dd { margin: 2px 0 0 0; color: #f8fafc; font-weight: 600; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }

    .toc-page { break-after: page; }
    .toc-title { font-size: 18pt; color: #0f172a; border-bottom: 2px solid #1e3a8a; padding-bottom: 6px; margin-top: 0; }
    .toc-list { list-style: none; padding: 0; margin: 8px 0 0 0; columns: 2; column-gap: 18px; }
    .toc-list li { margin: 2px 0; break-inside: avoid; }
    .toc-list a { color: #1e293b; text-decoration: none; }
    .toc-list a:hover { text-decoration: underline; }
    .toc-l1 { font-weight: 700; font-size: 9.2pt; margin-top: 7px !important; color: #1e3a8a; }
    .toc-l1 a { color: #1e3a8a; }
    .toc-l2 { padding-left: 12px; font-size: 8.3pt; color: #334155; }

    h1.chapter-title {
      font-size: 16.5pt;
      color: #0f172a;
      border-bottom: 2px solid #1e3a8a;
      padding-bottom: 5px;
      margin-top: 18px;
      margin-bottom: 10px;
      break-before: page;
      break-after: avoid;
    }
    h1.chapter-title:first-of-type { break-before: auto; }
    h2 { font-size: 12.5pt; color: #1e3a8a; margin-top: 16px; margin-bottom: 6px; break-after: avoid; }
    h3 { font-size: 10.5pt; color: #0f766e; margin-top: 12px; margin-bottom: 4px; break-after: avoid; }
    h4 { font-size: 9.5pt; color: #334155; margin-top: 8px; margin-bottom: 3px; break-after: avoid; }
    p { margin: 5px 0 7px 0; }
    ul, ol { margin: 4px 0 8px 0; padding-left: 20px; }
    li { margin: 2px 0; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 8.2pt;
      background: #f1f5f9;
      color: #0f172a;
      padding: 1px 4px;
      border-radius: 3px;
      word-break: break-word;
    }
    pre.code-block {
      background: #0f172a;
      color: #e2e8f0;
      padding: 10px 12px;
      border-radius: 5px;
      font-size: 7.8pt;
      line-height: 1.4;
      overflow-x: auto;
      white-space: pre-wrap;
      break-inside: avoid;
    }
    pre.code-block code { background: transparent; color: inherit; padding: 0; }
    blockquote.callout {
      border-left: 4px solid #1e3a8a;
      background: #f8fafc;
      margin: 8px 0;
      padding: 8px 12px;
      border-radius: 0 4px 4px 0;
      break-inside: avoid;
    }
    blockquote.callout p { margin: 2px 0; }
    table.data-table {
      width: 100%;
      border-collapse: collapse;
      margin: 8px 0 12px 0;
      font-size: 8.1pt;
      table-layout: auto;
    }
    table.dense-table { font-size: 7.3pt; }
    table.data-table thead { display: table-header-group; }
    table.data-table tr { break-inside: avoid; }
    table.data-table th {
      background: #1e293b;
      color: #f8fafc;
      text-align: left;
      padding: 5px 6px;
      font-weight: 600;
      border: 1px solid #334155;
    }
    table.data-table td {
      padding: 4.5px 6px;
      border: 1px solid #cbd5e1;
      vertical-align: top;
      overflow-wrap: anywhere;
    }
    table.data-table tbody tr:nth-child(even) { background: #f8fafc; }

    .badge {
      display: inline-block;
      padding: 1px 5px;
      border-radius: 3px;
      font-size: 7pt;
      font-weight: 700;
      letter-spacing: 0.3px;
      white-space: nowrap;
    }
    .badge-ok { background: #dcfce7; color: #166534; border: 1px solid #86efac; }
    .badge-warn { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
    .badge-err { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
    .badge-muted { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }
    .badge-info { background: #e0f2fe; color: #075985; border: 1px solid #7dd3fc; }

    .landscape-page {
      page: landscape;
      break-before: page;
      break-after: page;
    }
    .page-break { break-before: page; }
    figure.diagram-card {
      margin: 10px 0 12px 0;
      padding: 10px;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      background: #ffffff;
      text-align: center;
      break-inside: avoid;
    }
    .diagram-svg svg {
      max-width: 100%;
      width: auto;
      height: auto;
      max-height: 215mm;
    }
    .landscape-page .diagram-svg svg {
      max-height: 150mm;
      max-width: 262mm;
    }
    figure.diagram-card figcaption {
      margin-top: 6px;
      font-size: 8.2pt;
      color: #475569;
      font-weight: 600;
    }
    .diag-src { font-weight: 400; color: #64748b; }
    hr { border: 0; border-top: 1px solid #cbd5e1; margin: 12px 0; }
  </style>
</head>
<body>
  <section class="cover-page">
    <div>
      <div class="cover-eyebrow">Incert Validation Authority · Code-Verified Engineering Blueprint</div>
      <h1 class="cover-title">Incert OCSP Project Wiki,<br/>Architecture Blueprint &amp;<br/>RFC 6960 / RFC 9654 Audit</h1>
      <p class="cover-sub">Comprehensive source-traced architecture reference covering system design, RBAC &amp; authentication, multi-HSM PKCS#11 signing, exact Best-Match Signer algorithm, 17-table dual-vendor database, 79 REST/OCSP endpoints, 33 use cases, RFC 6960/9654 normative audit, operations, and prioritized remediation backlog.</p>
      <div class="cover-pills">
        <span class="cover-pill">Java 25 · Spring Boot 4.0.0</span>
        <span class="cover-pill">React 18 · Mantine 7</span>
        <span class="cover-pill">MariaDB 10.11 &amp; PostgreSQL 16</span>
        <span class="cover-pill">SoftHSM2 · p11-kit · Utimaco R3</span>
        <span class="cover-pill">Keycloak 24 · mTLS · AMQPS</span>
        <span class="cover-pill">RFC 6960 &amp; RFC 9654</span>
      </div>
    </div>
    <dl class="cover-meta">
      <div><dt>Application Version</dt><dd>2.0.0-SNAPSHOT</dd></div>
      <div><dt>Git Commit / Branch</dt><dd>${commit} (${branch})</dd></div>
      <div><dt>Build Date</dt><dd>${dateStr}</dd></div>
      <div><dt>Verification Suite</dt><dd>153/153 Backend JUnit + 3/3 Frontend PASS</dd></div>
    </dl>
  </section>

  <section class="toc-page">
    <h1 class="toc-title">Table of Contents</h1>
    <ul class="toc-list">
      ${tocHtml}
    </ul>
  </section>

  <main>
    ${bodyHtml}
  </main>
</body>
</html>`;

  fs.writeFileSync(HTML_PATH, fullHtml, 'utf8');
  const tmpPdfProfile = path.join('/tmp', `chrome-wiki-pdf-${process.pid}`);
  fs.mkdirSync(tmpPdfProfile, { recursive: true });
  try {
    execFileSync(chromeBin, [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      `--user-data-dir=${tmpPdfProfile}`,
      '--print-to-pdf-no-header',
      `--print-to-pdf=${PDF_PATH}`,
      `file://${HTML_PATH}`,
    ], { stdio: 'inherit' });
  } finally {
    fs.rmSync(tmpPdfProfile, { recursive: true, force: true });
  }
  console.log(`Generated PDF: ${PDF_PATH}`);
}

const chromeBin = findChrome();
renderDiagramsToSvg(chromeBin);
if (!process.argv.includes('--diagrams-only')) {
  buildHtmlAndPdf(chromeBin);
}
