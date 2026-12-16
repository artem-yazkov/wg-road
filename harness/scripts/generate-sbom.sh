#!/usr/bin/env bash
# Generate a deterministic CycloneDX-style SBOM for the Rust workspace and
# record system runtime dependencies from the packaging metadata.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="${1:-dist/sbom.json}"
mkdir -p "$(dirname "$OUT")"
python3 - "$OUT" <<'PY'
import json, re, sys
from pathlib import Path

out = Path(sys.argv[1])
lock = Path("Cargo.lock").read_text(encoding="utf-8")
components = []
current = None
for line in lock.splitlines():
    line = line.strip()
    if line == "[[package]]":
        if current:
            components.append(current)
        current = {}
    elif current is not None and "=" in line:
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"')
        if k in ("name", "version", "source", "checksum"):
            current[k] = v
if current:
    components.append(current)

bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "component": {
            "type": "application",
            "name": "wg-road",
            "version": "1.0.0",
        },
        "tools": [{"name": "generate-sbom.sh"}],
    },
    "components": [
        {
            "type": "library",
            "name": c.get("name", "unknown"),
            "version": c.get("version", "unknown"),
            "purl": f"pkg:cargo/{c.get('name', 'unknown')}@{c.get('version', 'unknown')}",
            **({"hashes": [{"alg": "SHA-256", "content": c["checksum"]}]} if c.get("checksum") else {}),
        }
        for c in sorted(components, key=lambda x: (x.get("name", ""), x.get("version", "")))
    ],
}
out.write_text(json.dumps(bom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
echo "wrote $OUT"
