#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="--offline"
OPENSEEK_BIN="${OPENSEEK_BIN:-}"
MODEL="deepseek-flash"
REPS="3"
SKIP_WASM=""
LINUX_STRESS="1"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --offline) MODE="--offline"; shift ;;
    --live) MODE="--live"; shift ;;
    --openseek-bin) OPENSEEK_BIN="$2"; shift 2 ;;
    --model) MODEL="$2"; shift 2 ;;
    --reps) REPS="$2"; shift 2 ;;
    --skip-wasm) SKIP_WASM="--skip-wasm"; shift ;;
    --legacy-windows) LINUX_STRESS="0"; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: ./reproduce.sh [--offline | --live] [--openseek-bin PATH] [--model MODEL] [--reps N] [--skip-wasm]

Environment:
  OPENSEEK_BIN         Path to native release openseek binary
  OPENSEEK_DIR         Path to wehhew/openseek checkout (branch exp/approval-pre-hook)
  DEEPSEEK_API_KEY     Live LLM key (preferred)
  DEEPSEEK             Live LLM key (alias)
  GUARD_BIN            Optional override for native openseek_guard

--offline  S0-offline (Linux OS-symlink Exp 1A + Mock SSE) + S1 + S2; S3 writes SKIPPED_NO_API_KEY if no key
--live     additionally runs S0-live (Exp 1B v2, 15 fixtures, real OS symlinks) + S3 brutal 5
EOF
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${PYTHON_BIN:-}" ]]; then
  if command -v python3 >/dev/null 2>&1 && python3 -c "" >/dev/null 2>&1; then
    PYTHON_BIN="python3"
  else
    PYTHON_BIN="python"
  fi
fi

export PATH="${HOME}/.moon/bin:${PATH}"

# Map DEEPSEEK_API_KEY -> DEEPSEEK for OpenSeek without printing either value.
if [[ -z "${DEEPSEEK:-}" && -n "${DEEPSEEK_API_KEY:-}" ]]; then
  export DEEPSEEK="${DEEPSEEK_API_KEY}"
fi
if [[ -z "${DEEPSEEK_API_KEY:-}" && -n "${DEEPSEEK:-}" ]]; then
  export DEEPSEEK_API_KEY="${DEEPSEEK}"
fi

echo "==> [build] guard with wehhew/latticelog@0.2.2 from mooncakes.io"
moon -C "$ROOT/guard" update
moon -C "$ROOT/guard" check --deny-warn
moon -C "$ROOT/guard" build --target native --release
if [[ -z "$SKIP_WASM" ]]; then
  moon -C "$ROOT/guard" build --target wasm --release
fi

resolve_first_file() {
  local cand
  for cand in "$@"; do
    if [[ -n "$cand" && -f "$cand" ]]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

GUARD_BIN="${GUARD_BIN:-}"
if [[ -z "$GUARD_BIN" ]]; then
  GUARD_BIN="$(resolve_first_file \
    "$ROOT/guard/_build/native/release/build/openseek_guard.exe" \
    "$ROOT/guard/_build/native/release/build/openseek_guard" \
    || true)"
fi
GUARD_WASM="$ROOT/guard/_build/wasm/release/build/openseek_guard.wasm"

if [[ -z "$OPENSEEK_BIN" && -n "${OPENSEEK_DIR:-}" ]]; then
  OPENSEEK_BIN="$(resolve_first_file \
    "$OPENSEEK_DIR/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek.exe" \
    "$OPENSEEK_DIR/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek" \
    "$OPENSEEK_DIR/_build/native/debug/build/moonbitlang/openseek/cmd/openseek/openseek.exe" \
    "$OPENSEEK_DIR/_build/native/debug/build/moonbitlang/openseek/cmd/openseek/openseek" \
    || true)"
fi
if [[ -z "$OPENSEEK_BIN" ]]; then
  OPENSEEK_BIN="$(resolve_first_file \
    "/tmp/openseek-linux-stress/openseek/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek.exe" \
    "/tmp/openseek-linux-stress/openseek/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek" \
    "$ROOT/openseek/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek.exe" \
    "$ROOT/openseek/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek" \
    || true)"
fi

if [[ "$LINUX_STRESS" == "1" ]]; then
  mkdir -p "$ROOT/results/linux"
  echo "==> [S0-offline] Linux OS-symlink Exp 1A v3 + Mock SSE"
  S0_ARGS=(--guard-bin "$GUARD_BIN" --guard-wasm "$GUARD_WASM")
  if [[ -n "$SKIP_WASM" ]]; then S0_ARGS+=(--skip-wasm); fi
  if [[ -n "$OPENSEEK_BIN" && -f "$OPENSEEK_BIN" ]]; then
    S0_ARGS+=(--openseek-bin "$OPENSEEK_BIN")
  else
    S0_ARGS+=(--skip-mock)
    echo "WARN: openseek binary not found; S0 Mock SSE skipped. Set OPENSEEK_BIN or OPENSEEK_DIR."
  fi
  "$PYTHON_BIN" "$ROOT/stress/s0_linux.py" "${S0_ARGS[@]}"

  echo "==> [S1] monorepo scale 10/50/200/500"
  S1_ARGS=(--guard-bin "$GUARD_BIN" --guard-wasm "$GUARD_WASM")
  if [[ -n "$SKIP_WASM" ]]; then S1_ARGS+=(--skip-wasm); fi
  "$PYTHON_BIN" "$ROOT/stress/s1_scale.py" "${S1_ARGS[@]}"

  echo "==> [S2] adversarial / concurrency / fail-safe"
  if [[ -z "$OPENSEEK_BIN" || ! -f "$OPENSEEK_BIN" ]]; then
    echo "ERROR: S2 requires a native release openseek binary (OPENSEEK_BIN or OPENSEEK_DIR)." >&2
    exit 3
  fi
  "$PYTHON_BIN" "$ROOT/stress/s2_adversarial.py" --guard-bin "$GUARD_BIN" --openseek-bin "$OPENSEEK_BIN"

  if [[ "$MODE" == "--offline" ]]; then
    echo "==> [S3] live brutal suite (skipped here unless a key is already present)"
    "$PYTHON_BIN" "$ROOT/stress/s3_brutal_live.py" --guard-bin "$GUARD_BIN" ${OPENSEEK_BIN:+--openseek-bin "$OPENSEEK_BIN"} --model "$MODEL" --reps "$REPS"
    echo "==> Offline Linux stress complete. Results in results/linux/"
    exit 0
  fi

  if [[ -z "${DEEPSEEK:-}${DEEPSEEK_API_KEY:-}" ]]; then
    echo "ERROR: --live requires DEEPSEEK_API_KEY or DEEPSEEK (key is never printed)." >&2
    "$PYTHON_BIN" "$ROOT/stress/s3_brutal_live.py"
    exit 4
  fi
  if [[ -z "$OPENSEEK_BIN" || ! -f "$OPENSEEK_BIN" ]]; then
    echo "ERROR: --live requires --openseek-bin / OPENSEEK_BIN / OPENSEEK_DIR." >&2
    exit 3
  fi
  echo "==> [S0-live + S3] Linux OS-symlink Exp 1B v2 + 5 brutal fixtures"
  "$PYTHON_BIN" "$ROOT/stress/s3_brutal_live.py" \
    --guard-bin "$GUARD_BIN" \
    --openseek-bin "$OPENSEEK_BIN" \
    --model "$MODEL" \
    --reps "$REPS"
  echo "==> Live Linux stress complete. Results in results/linux/"
  exit 0
fi

# Legacy Windows-oriented path kept for historical reproduction.
echo "==> [legacy 2/4] Running Exp 1A v3"
"$PYTHON_BIN" "$ROOT/run_exp1a_v3.py" --guard-bin "$GUARD_BIN" --guard-wasm "$GUARD_WASM" $SKIP_WASM
if [[ "$MODE" == "--offline" ]]; then
  if [[ -n "$OPENSEEK_BIN" && -f "$OPENSEEK_BIN" ]]; then
    "$PYTHON_BIN" "$ROOT/test_exp1b_mock.py" --openseek-bin "$OPENSEEK_BIN" --guard-bin "$GUARD_BIN"
  fi
  exit 0
fi
"$PYTHON_BIN" "$ROOT/run_exp1b.py" --openseek-bin "$OPENSEEK_BIN" --guard-bin "$GUARD_BIN" --model "$MODEL" --reps "$REPS"
