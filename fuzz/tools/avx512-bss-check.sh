#!/usr/bin/env bash
# Run the #300 AVX-512 BYTE_STREAM_SPLIT decoder for real (needs a CPU with AVX-512F, e.g. kuinox-desktop):
# BSA1 seeds (Plank round trips + Arrow, three read APIs) and every reader seed with a BSS column, with the default ISA
# and with AVX-512 disabled as the reference tier (DOTNET_EnableAVX512F=0). Both runs must report 0 faults.
# Usage: fuzz/tools/avx512-bss-check.sh <Plank.Fuzzing.Replay dir> [random-input-count]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPLAY="${1:?replay bin dir}/Plank.Fuzzing.Replay"
COUNT="${2:-2000}"
grep -q avx512f /proc/cpuinfo || { echo "no AVX-512F on this CPU: the #300 branch would not run" >&2; exit 2; }
IN="$(mktemp -d)"
cp "$ROOT"/fuzz/corpus/bsa1-* "$IN"/
python3 - "$IN" "$COUNT" <<'PY'
import os, random, sys
d, n = sys.argv[1], int(sys.argv[2]); random.seed(300512)
for i in range(n):
    open(f'{d}/bsa1-r{i:05d}.bin', 'wb').write(bytes([0xCE]) + b'BSA1' + bytes(random.getrandbits(8) for _ in range(180)))
PY
for tier in default no-avx512; do
  env=(); [ "$tier" = no-avx512 ] && env=(DOTNET_EnableAVX512F=0)
  echo "== $tier"
  env "${env[@]}" PLANK_FUZZ_CONTINUE_ON_CRASH=1 PLANK_ORACLE_COUNTERS=1 "$REPLAY" writer "$IN" 2>&1 | grep -E "^FAULT|^CRASH|^done|BSA1 runs" || true
done
rm -rf "$IN"
