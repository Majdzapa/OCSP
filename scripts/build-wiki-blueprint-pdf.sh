#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Rebuilding vector SVG diagrams (docs/diagrams/*.svg) and Project Wiki PDF..."
node docs/wiki/build-wiki.mjs "$@"
echo "==> Done: docs/wiki/Incert_OCSP_Project_Wiki_and_Blueprint.pdf"

