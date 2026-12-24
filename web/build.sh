#!/bin/sh
# Packs EviForge for the browser into site/. It is the same Python code, run by Pyodide.
set -eu
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT

python3 -m pip install --quiet --no-compile --no-warn-conflicts --no-deps --target "$work" \
	passlib python-jose ecdsa rsa pyasn1 six python-multipart python-evtx hexdump python-registry
cp -r src/eviforge rules web/browser.py web/sample.py "$work"

mkdir -p site
cp web/index.html web/style.css web/page.js web/worker.js web/sw.js site
python3 - "$work" site/app.zip <<'PACK'
import sys
import zipfile
from pathlib import Path

folder = Path(sys.argv[1])
left_out = {'bin', '__pycache__', 'tests', 'ui'}
with zipfile.ZipFile(sys.argv[2], 'w', zipfile.ZIP_DEFLATED) as pack:
    for path in sorted(folder.rglob('*')):
        inside = path.relative_to(folder)
        if path.is_file() and not left_out.intersection(inside.parts):
            pack.write(path, inside)
PACK
echo "Done. Try it with: python3 -m http.server --directory site"
