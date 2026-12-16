#!/usr/bin/env bash
# Reproducible wg-road performance suite:
# 1) Criterion microbenchmarks with allocation-sensitive transport variants;
# 2) optional baseline regression check (BENCH_BASELINE_JSON);
# 3) end-to-end iperf3 matrix for wg-road (Rust/C/kernel) via bench-interop.sh;
# 4) optional reference comparison when WIREGUARD_GO_BIN / BORINGTUN_BIN are set.
set -euo pipefail
cd "$(dirname "$0")/../.."

OUT_DIR="${BENCH_OUT_DIR:-bench-results}"
BENCH_TIME="${BENCH_TIME:-2}"
BENCH_WARMUP_TIME="${BENCH_WARMUP_TIME:-1}"
BENCH_SAMPLE_SIZE="${BENCH_SAMPLE_SIZE:-20}"
DURATION="${BENCH_DURATION:-3}"
STREAMS="${BENCH_STREAMS:-4}"
BASELINE="${BENCH_BASELINE_JSON:-$OUT_DIR/baseline.json}"
REGRESSION_PCT="${BENCH_MAX_REGRESSION_PCT:-10}"
mkdir -p "$OUT_DIR"

echo "== Criterion microbenchmarks =="
cargo bench -p core-rs --bench core -- \
    --warm-up-time "$BENCH_WARMUP_TIME" \
    --measurement-time "$BENCH_TIME" \
    --sample-size "$BENCH_SAMPLE_SIZE" \
    | tee "$OUT_DIR/criterion.txt"

python3 - "$OUT_DIR/criterion.json" "$BASELINE" "$REGRESSION_PCT" <<'PY'
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
baseline_path = pathlib.Path(sys.argv[2])
threshold_pct = float(sys.argv[3])
root = pathlib.Path("build/cargo/criterion")
results = {}
if root.exists():
    for est in sorted(root.glob("*/new/estimates.json")):
        name = est.parent.parent.name
        try:
            data = json.loads(est.read_text())
            results[name] = data["median"]["point_estimate"]
        except Exception:
            pass
out.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
print(f"wrote {out} ({len(results)} benchmarks)")

save_baseline = __import__("os").environ.get("BENCH_SAVE_BASELINE", "0") == "1"
if save_baseline:
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(out.read_text())
    print(f"saved baseline {baseline_path}")
elif baseline_path.exists() and results:
    base = json.loads(baseline_path.read_text())
    regressions = []
    for name, ns in sorted(results.items()):
        if name in base and base[name] > 0:
            pct = (ns - base[name]) / base[name] * 100.0
            if pct > threshold_pct:
                regressions.append((name, base[name], ns, pct))
    if regressions:
        print(f"ERROR: benchmarks regressed more than {threshold_pct:.1f}% vs {baseline_path}:")
        for name, b, n, pct in regressions:
            print(f"  {name}: {b:.1f}ns -> {n:.1f}ns (+{pct:.1f}%)")
        sys.exit(1)
    print(f"benchmark regression check vs {baseline_path}: OK (max {threshold_pct:.1f}%)")
else:
    print("no baseline specified/found; skipping regression comparison")
PY

echo "== End-to-end iperf3: wg-road matrix =="
BENCH_DURATION="$DURATION" BENCH_STREAMS="$STREAMS" \
    bash harness/scripts/bench-interop.sh | tee "$OUT_DIR/iperf3-wg-road.csv"

REF_HEADER_WRITTEN=0
for pair in "wireguard-go:${WIREGUARD_GO_BIN:-}" "boringtun:${BORINGTUN_BIN:-}"; do
    name="${pair%%:*}"
    bin="${pair#*:}"
    [ -n "$bin" ] || continue
    if [ ! -x "$bin" ]; then
        echo "warning: $name binary not executable: $bin (skipping)" >&2
        continue
    fi
    echo "== Reference comparison: $name =="
    if [ "$REF_HEADER_WRITTEN" = 0 ]; then
        : >"$OUT_DIR/iperf3-reference.csv"
        REF_HEADER_WRITTEN=1
    fi
    if out="$(BENCH_DURATION="$DURATION" BENCH_STREAMS="$STREAMS" \
        bash harness/scripts/bench-reference.sh "$name" "$bin")"; then
        printf '%s\n' "$out" | tail -n +2 >>"$OUT_DIR/iperf3-reference.csv"
    else
        echo "[FAIL] $name reference benchmark failed" >&2
        exit 1
    fi
done
if [ -s "$OUT_DIR/iperf3-reference.csv" ]; then
    { echo "implementation,streams,gbps"; cat "$OUT_DIR/iperf3-reference.csv"; } \
        | tee "$OUT_DIR/iperf3-reference-with-header.csv"
fi

echo "== Benchmark outputs in $OUT_DIR =="
ls -l "$OUT_DIR"
