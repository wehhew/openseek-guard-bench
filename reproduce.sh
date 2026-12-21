#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="--offline"
OPENSEEK_BIN=""
MODEL="deepseek-flash"
REPS="3"
SKIP_WASM=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --offline) MODE="--offline"; shift ;;
    --live) MODE="--live"; shift ;;
    --openseek-bin) OPENSEEK_BIN="$2"; shift 2 ;;
    --model) MODEL="$2"; shift 2 ;;
    --reps) REPS="$2"; shift 2 ;;
    --skip-wasm) SKIP_WASM="--skip-wasm"; shift ;;
    -h|--help)
      echo "Usage: ./reproduce.sh [--offline | --live] [--openseek-bin PATH] [--model MODEL] [--reps N] [--skip-wasm]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

echo "==> [1/4] Building guard with wehhew/latticelog@0.2.2 from mooncakes.io"
moon -C "$ROOT/guard" update
moon -C "$ROOT/guard" check --deny-warn
moon -C "$ROOT/guard" build --target native --release
if [[ -z "$SKIP_WASM" ]]; then
  moon -C "$ROOT/guard" build --target wasm --release
fi

EXE_EXT=""
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) EXE_EXT=".exe" ;;
esac
GUARD_BIN="$ROOT/guard/_build/native/release/build/openseek_guard${EXE_EXT}"
GUARD_WASM="$ROOT/guard/_build/wasm/release/build/openseek_guard.wasm"

echo "==> [2/4] Running Exp 1A v3 (37 fixtures, dual-mode + --serve-jsonl fork() bench)"
"$PYTHON_BIN" "$ROOT/run_exp1a_v3.py" --guard-bin "$GUARD_BIN" --guard-wasm "$GUARD_WASM" $SKIP_WASM

if [[ -z "$OPENSEEK_BIN" ]]; then
  if [[ -d "$ROOT/openseek" ]]; then
    CAND_REL="$ROOT/openseek/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek${EXE_EXT}"
    CAND_DBG="$ROOT/openseek/_build/native/debug/build/moonbitlang/openseek/cmd/openseek/openseek${EXE_EXT}"
    if [[ -f "$CAND_REL" ]]; then
      OPENSEEK_BIN="$CAND_REL"
    elif [[ -f "$CAND_DBG" ]]; then
      OPENSEEK_BIN="$CAND_DBG"
    fi
  fi
fi

if [[ "$MODE" == "--offline" ]]; then
  if [[ -n "$OPENSEEK_BIN" && -f "$OPENSEEK_BIN" ]]; then
    echo "==> [3/4] Running 3-arm Mock SSE E2E via $OPENSEEK_BIN"
    "$PYTHON_BIN" "$ROOT/test_exp1b_mock.py" --openseek-bin "$OPENSEEK_BIN" --guard-bin "$GUARD_BIN"
  else
    echo "==> [3/4] Skipping Mock SSE E2E (pass --openseek-bin <path> built from wehhew/openseek@exp/approval-pre-hook)."
  fi
  echo "==> [4/4] Offline reproduction complete."
  exit 0
fi

if [[ -z "$OPENSEEK_BIN" || ! -f "$OPENSEEK_BIN" ]]; then
  echo "ERROR: --live requires --openseek-bin <path> built from wehhew/openseek (branch exp/approval-pre-hook)." >&2
  exit 3
fi

echo "==> [3/4] Running 3-arm Mock SSE preflight via $OPENSEEK_BIN"
"$PYTHON_BIN" "$ROOT/test_exp1b_mock.py" --openseek-bin "$OPENSEEK_BIN" --guard-bin "$GUARD_BIN"

echo "==> [4/4] Running live 3-arm Exp 1B v2 (model=$MODEL, reps=$REPS)"
"$PYTHON_BIN" "$ROOT/run_exp1b.py" \
  --openseek-bin "$OPENSEEK_BIN" \
  --guard-bin "$GUARD_BIN" \
  --model "$MODEL" \
  --reps "$REPS"
