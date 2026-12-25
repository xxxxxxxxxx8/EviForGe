#!/bin/sh
# Builds the browser version into site/. It needs Python 3.14, because the packs carry compiled code for the Python that Pyodide brings.
set -eu
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
python=$(command -v python3.14 || command -v python3)
"$python" -c 'import sys; sys.exit("Python 3.14 is needed for this." if sys.version_info[:2] != (3, 14) else 0)'
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT

for list in libraries readers; do
	"$python" -m pip install --quiet --disable-pip-version-check --no-compile --no-deps --require-hashes --only-binary :all: --python-version 3.14 --implementation cp --abi cp314 --abi none \
		--platform pyemscripten_2026_0_wasm32 --platform manylinux2014_x86_64 --target "$work/$list" --requirement "web/$list.txt"
done
"$python" web/pack.py "$work/libraries" "$work/readers"
echo "Done. Try it with: python3 -m http.server --directory site"
