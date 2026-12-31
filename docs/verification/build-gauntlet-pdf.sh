#!/usr/bin/env bash
# Render the Verification Gauntlet report (verification-gauntlet.md) to a branded, print-grade PDF.
# Path: pandoc md->HTML (fragment) wrapped in a branded shell + _gauntlet-doc.css, then headless Chrome.
# NOT the LibreOffice/Times-New-Roman path. Re-run after any edit to verification-gauntlet.md.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$DIR/verification-gauntlet.md"
CSS="$DIR/_gauntlet-doc.css"
LOGO="file://$(cd "$DIR/../.." && pwd)/public/assets/veriark-logo-navy@2x.png"
HTML="$DIR/.gauntlet-render.html"
OUT="$DIR/Veriark-SOC-Verification-Gauntlet.pdf"
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

BODY="$(pandoc "$SRC" -f gfm -t html --no-highlight)"
cat > "$HTML" <<HTMLDOC
<!doctype html><html><head><meta charset="utf-8"><style>$(cat "$CSS")</style></head>
<body><div class="page">
<div class="masthead">
  <img src="$LOGO" alt="Veriark">
  <div class="mh-r"><div class="mh-title">Verification Gauntlet</div>
  <div class="mh-sub">Veriark SOC &middot; Launch-Readiness Report</div></div>
</div>
$BODY
</div></body></html>
HTMLDOC

"$CHROME" --headless=new --no-pdf-header-footer --virtual-time-budget=12000 \
  --print-to-pdf="$OUT" "file://$HTML" >/dev/null 2>&1
rm -f "$HTML"
echo "Rendered: $OUT ($(du -h "$OUT" | cut -f1))"
