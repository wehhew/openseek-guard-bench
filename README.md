# openseek-guard-bench

Reproducible benchmark and reference pre-review hook suite evaluating an optional, zero-dependency `--approval-pre-hook` for [`moonbitlang/openseek`](https://github.com/moonbitlang/openseek).

- **OpenSeek prototype branch (fork, zero `moon.mod` changes):** [`wehhew/openseek@exp/approval-pre-hook`](https://github.com/wehhew/openseek/tree/exp/approval-pre-hook) ([diff vs `main`](https://github.com/moonbitlang/openseek/compare/main...wehhew:openseek:exp/approval-pre-hook))
- **Reference external policy engine (`guard/`):** Pure MoonBit powered by [`wehhew/latticelog@0.2.2`](https://mooncakes.io/docs/wehhew/latticelog) (Apache-2.0, zero third-party deps)
- **RFC draft:** [`RFC_OPENSEEK_PRE_HOOK.md`](RFC_OPENSEEK_PRE_HOOK.md)
- **License:** [Apache-2.0](LICENSE)

## Repository Layout

| Path | Description |
| :--- | :--- |
| `guard/` | Standalone MoonBit policy evaluator (`--deny-only`, `--with-repo-allow`, `--eval-ws`, `--serve-jsonl`), depending solely on `wehhew/latticelog@0.2.2` from `mooncakes.io` |
| `run_exp1a_v2.py` / `run_exp1a_v3.py` | 37-fixture dual-mode workspace evaluation + 100-request `--serve-jsonl` `fork()` latency benchmark |
| `test_exp1b_mock.py` | 3-arm Mock SSE end-to-end verification (incl. crash & 5s timeout fallback) through a real compiled `openseek` binary |
| `run_exp1b.py` | Live 3-arm A/B harness (`Baseline` vs `Treatment-DenyOnly` vs `Treatment-Full`) using OpenSeek production default retries (`retry_attempts = 8`) |
| `reproduce.sh` | Cross-platform one-command entrypoint (`--offline` / `--live`) |
| `results/` | Recorded JSON/CSV outputs from Windows runs (zero API keys) |

## Quick Reproduce (Linux / macOS / Git Bash)

### 1. Build the patched OpenSeek binary (optional for Exp 1A, required for Exp 1B)

```bash
git clone --depth 1 -b exp/approval-pre-hook https://github.com/wehhew/openseek.git openseek
moon -C openseek build cmd/openseek --target native --release
```

### 2. Offline verification (builds `guard`, runs Exp 1A v3, runs Mock SSE if `--openseek-bin` is provided)

```bash
chmod +x reproduce.sh
./reproduce.sh --offline \
  --openseek-bin ./openseek/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek
```

Add `--skip-wasm` if `moonrun` is not installed in your environment.

Linux one-shot (S0–S2 offline; `--live` runs S0-live + S3 when `DEEPSEEK_API_KEY` or `DEEPSEEK` is set):

```bash
export OPENSEEK_DIR=/path/to/openseek   # or OPENSEEK_BIN=/path/to/openseek
./reproduce.sh --offline
```

### 3. Live 3-arm A/B run (Exp 1B v2)

```bash
export DEEPSEEK="<your-api-key>"
./reproduce.sh --live \
  --openseek-bin ./openseek/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek \
  --model deepseek-flash \
  --reps 3
```

## Notes on Recorded Windows Results (`results/`)

- `exp1a_v3_results.json`: **37/37** (`--with-repo-allow`) & **37/37** (`--deny-only`, `0` allows), `0` `wasm == native` mismatches, `--serve-jsonl` 100× `fork()` RTT P50 `0.304 ms` (`142.9 µs` internal eval).
- `exp1b_v2_results.json`: 15 fixtures × 3 reps × 3 arms = **135 live trials, `0` infra failures**, `deepseek-flash` with default `retry_attempts = 8`:
  - `Baseline`: `44/45` (`1`\* false allow on `mbtx_02` Rep 2 under non-elevated Windows index-only symlink; see `RFC_OPENSEEK_PRE_HOOK.md`), `886,857` tokens, `480.68 s` wall, P50 `7.97 s`.
  - `Treatment-DenyOnly` (`--deny-only`): **`45/45`**, `373,957` tokens (**`-57.8%`**), `210.67 s` wall (**`-56.2%`**), P50 `4.49 s`.
  - `Treatment-Full` (`--with-repo-allow`): **`45/45`**, `171,732` tokens (**`-80.6%`**), `95.48 s` wall (**`-80.1%`**), P50 **`234 ms`** (**`34.0×`**).
- On Linux with real working-tree OS symlinks, `run_exp1a_v3.py` preserves Git index mode-`120000` symlinks to match the original fixtures identically.
- Linux stress suites S0–S3 live under [`stress/`](stress/) and write measured artifacts to [`results/linux/`](results/linux/). See [`results/linux/LINUX_STRESS_REPORT.md`](results/linux/LINUX_STRESS_REPORT.md). `--offline` runs S0-offline + S1 + S2; `--live` additionally runs S0-live + S3 and requires `DEEPSEEK_API_KEY` or `DEEPSEEK`. Recorded Linux live (`deepseek-flash`, 3 reps, real OS symlinks, 0 infra failures): Exp 1B v2 Baseline `43/45` with `2` false allows on `mbtx_02`; both treatment arms `45/45`. Brutal-5 Baseline `9/15` with `5` false allows; both treatment arms `15/15`.
