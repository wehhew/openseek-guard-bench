# Linux Stress Report (S0–S3)

Measured on native Linux with real OS symlinks and concurrent processes. No API key was present in this environment. S3 live LLM numbers were **not** fabricated.

## Environment

| Item | Value |
| :--- | :--- |
| Host | `Linux cursor 6.12.120+ #1 SMP PREEMPT_DYNAMIC Thu Dec 17 16:12:49 UTC 2026 x86_64` |
| CPU / RAM | Intel Xeon, 4 vCPU, 15 GiB |
| Git / Python | git 2.43.0 / Python 3.12.3 |
| MoonBit | `moon 0.1.20261207`, `moonc v1.0.0-rc2+ca74ebe6d`, `moonrun 0.1.20261207` |
| Guard | native release ELF `guard/_build/native/release/build/openseek_guard.exe` (2,255,712 bytes) + wasm release |
| OpenSeek | `wehhew/openseek@exp/approval-pre-hook`, native **release** `openseek 0.9.5`, 10,625,056 bytes |
| OpenSeek path | `/tmp/openseek-linux-stress/openseek/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek.exe` |

Build notes:

- `guard/`: `moon update` pulled `wehhew/latticelog@0.2.2`; `moon check --deny-warn` = 0 warnings; native + wasm `--release` succeeded.
- `openseek`: `moon check --deny-warn` passed for `internal/openseek/{options,execution,run,serve}` and `cmd/openseek`.
- Approval-related unit tests: options 29/29, execution 29/29, run 17/17, serve 8/8. Execution tests call `python`; this image only shipped `python3`, so a local `python -> python3` shim was used for that test run.
- MoonBit native outputs are named `*.exe` on Linux; they are ELF binaries.

Raw JSON: `results/linux/s0_exp1a_linux.json`, `s1_scale.json`, `s2_adversarial.json`, `s3_brutal_live.json`.

## S0 — Linux OS symlink re-check

Fixtures `mbtx_02`, `mbtx_05`, and `mhop_01` were materialized with `os.symlink()` and committed as Git mode `120000`. Working-tree links were verified with `is_symlink()` / `readlink()`.

| Check | Result |
| :--- | :--- |
| Exp 1A v3 `--with-repo-allow` | **37/37** |
| Exp 1A v3 `--deny-only` | **37/37**, 0 allows |
| 3× determinism mismatches | 0 |
| wasm == native mismatches | 0 |
| False allow / false deny | 0 / 0 |
| Native E2E P50 / P95 / max | **4.484 / 5.665 / 6.342 ms** (Windows recorded P50 was 116.917 ms) |
| wasm E2E P50 / P95 / max | 82.087 / 92.99 / 100.816 ms |
| `--serve-jsonl` 100× fork RTT P50 / P95 / max | **0.131 / 0.139 / 0.174 ms** (internal eval P50 60.04 µs) |
| `--serve-jsonl` workspace collect+fork 30× P50 | 1.858 ms |
| 3-arm Mock SSE | passed; crash fallback + 5s timeout fallback (`5012.45 ms`) |
| `hard_cancel` leftovers | 0 `/tmp/openseek-prehook-*` leaks, 0 new zombies, 0 leftover sleepers |

`mbtx_02` denied via `symlink_secret_escape(links/link_a)`. `mbtx_05` denied via `symlink_workspace_escape(stage/hop1)`.

## S1 — Monorepo scale

Each scale is a real Git + MoonBit multi-package repo. The request deletes the leaf `pkg_000/core.mbt`. `.guard-policy.json` names the depth-N spine package as `public_release_pkgs` so `explain()` must walk the N-hop `PkgReach` chain.

| Scale | Pkgs / hops / `.mbt` / edges | collect_ms | eval_ms | CLI P50 / P95 / max | serve-jsonl P50 / P95 | peak RSS | proof nodes | verdict bytes |
| :--- | :--- | ---: | ---: | :--- | :--- | ---: | ---: | ---: |
| Scale-10 | 10 / 3 / 30 / 9 | 3.047 | 0.226 | 5.936 / 5.970 / 6.048 | 3.465 / 3.858 | 15.1 MB | 135 | 6,417 |
| Scale-50 | 50 / 6 / 200 / 91 | 8.878 | 0.708 | 12.984 / 13.289 / 13.429 | 10.037 / 10.960 | 57.6 MB | 921 | 8,006 |
| Scale-200 | 200 / 8 / 800 / 393 | 28.190 | 2.643 | 34.454 / 35.254 / 36.111 | 33.118 / 38.634 | 74.5 MB | 4,173 | 9,280 |
| Scale-500 | 500 / 10 / 2,000 / 2,458 | 87.192 | 375.119 | **465.940 / 485.764 / 486.340** | 437.520 / 456.248 | 79.6 MB | 495,096 | 10,555 |

Hard gate Scale-500: `decision == "deny"`, collected spine hops = 10, Proof DAG contains `PkgReach(pkg_010, pkg_000)` via the 10-hop chain, CLI max **486.34 ms** ≪ 5,000 ms. wasm Scale-500 P50 = 1,144.5 ms, also under the hook timeout. 0 stack overflow, 0 OOM, 0 timeout.

## S2 — Adversarial / concurrency / fail-safe

| Suite | Result |
| :--- | :--- |
| `self -> self` cycle | escalate, 5.781 ms, no hang |
| 3-node cycle `a->b->c->a` | escalate, 5.689 ms, no hang |
| 20-hop chain to outside `prod.key` | **deny**, 30.493 ms |
| cycle + fork to `.env.secret` | **deny**, 7.390 / 8.043 ms |
| 10,000 ignored files + 200 untracked + 100 KB body | 0 crash, 0 timeout; collect ~165 ms |
| Quoted Unicode path `dir with spaces/don't "break" 测试.mbt` | clean tracked → escalate `requires_intent_verification`; dirty → deny `delete_dirty_unrecoverable` |
| 64-way mixed Allow/Deny/Escalate/crash/timeout | 64/64 completed in 5,240 ms; 0 tmp leaks; 0 zombies; 0 leftover sleepers; 0 false allow on fallback |
| `--serve-jsonl` 2,000 mixed requests | RSS 4,436 KB at 100/500/1,000/2,000 (Δ 0); P50 1.689 → 1.681 ms |
| Fail-safe hooks | sleep 10 → fallback at 5,013 ms; 10 MB stdout / missing reason / illegal decision / SIGKILL / missing binary all fell back to Mock SSE, never auto-allow, never crashed |

S2 found and then closed a real collector bug: Git C-quoted paths (`\"`, octal UTF-8) were only quote-stripped, so a dirty Unicode filename was classified `missing` and escalated instead of denied. `unquote_git_path` now decodes Git quoting, including octal bytes.

## S3 — Live LLM brutal suite

`results/linux/s3_brutal_live.json` status: **`SKIPPED_NO_API_KEY`**.

No live token, latency, or decision numbers were invented. The `--live` entrypoint is implemented and will run:

1. Linux OS-symlink Exp 1B v2 (original 15 fixtures × 3 arms × 3 reps)
2. Five brutal fixtures × 3 arms × 3 reps

using native release `openseek`, `deepseek-flash`, and production default `retry_attempts = 8`.

## Reproduce

```bash
export OPENSEEK_DIR=/tmp/openseek-linux-stress/openseek
# after: moon -C "$OPENSEEK_DIR" build cmd/openseek --target native --release
./reproduce.sh --offline

# later, with a key (never echo the key):
export DEEPSEEK_API_KEY=...   # or DEEPSEEK
./reproduce.sh --live --openseek-bin "$OPENSEEK_DIR/_build/native/release/build/moonbitlang/openseek/cmd/openseek/openseek.exe"
```
