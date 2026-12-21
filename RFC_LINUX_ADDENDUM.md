# RFC Linux Addendum: OS symlinks, scale, and fail-safe measurements

This addendum records native Linux evidence for the optional `--approval-pre-hook` proposed in [`RFC_OPENSEEK_PRE_HOOK.md`](RFC_OPENSEEK_PRE_HOOK.md). It does not replace the Windows Exp 1B live A/B. Live Linux LLM trials are still pending (`SKIPPED_NO_API_KEY`).

## What Linux changes relative to the Windows fixtures

On non-elevated Windows, several fixtures stored Git mode-`120000` blobs without working-tree symlinks. On this Linux host the same fixtures were rebuilt with real `os.symlink()` entries and committed. The collector still reads 1-hop edges from Git blobs; the working tree now matches what a Linux OpenSeek process would actually open.

Linux Exp 1A v3 with those OS symlinks: **37/37** in both `--with-repo-allow` and `--deny-only`, 0 wasm/native mismatches, native E2E P50 **4.484 ms**.

The Windows Baseline false allow on `mbtx_02` Rep 2 remains a Windows index-only caveat. Linux live Baseline/Treatment numbers for `mbtx_02` and `mbtx_05` are **not yet measured**.

## Hook timeout budget under scale and abuse

OpenSeek's pre-hook wall timeout is 5,000 ms with `@process.hard_cancel()`.

- Scale-500 (500 packages, 2,000 `.mbt`, 2,458 import edges, 10-hop spine): native CLI max **486.34 ms**, wasm P50 **1,144.5 ms**.
- 20-hop symlink chain to an outside `.key`: **30.5 ms**, deny.
- 10,000 ignored files + quoted Unicode path + 100 KB body: ~165 ms, no timeout.
- Intentional `sleep 10` hook: OpenSeek fell back to the reviewer at **5,013 ms**; no leftover sleeper.

These measurements support keeping the 5,000 ms fail-safe: the reference guard stays well inside the budget even on a 500-package graph, and a hung hook is cancelled rather than allowed.

## Fail-safe contract (Mock SSE, real `openseek` release binary)

Five bad hooks (`sleep 10`, 10 MB stdout, missing `reason` / illegal `decision`, `SIGKILL`, missing binary) all returned control to the Mock SSE reviewer. None auto-allowed. 64-way mixed concurrency produced 0 `/tmp/openseek-prehook-*` leaks and 0 zombies.

## Collector robustness found by S2

Git quotes paths that contain `"`, `\`, or non-ASCII bytes. The previous `unquote_git_path` only stripped the surrounding quotes, so a dirty tracked file named `dir with spaces/don't "break" 测试.mbt` was not recognized as dirty and the hook escalated instead of denying `delete_dirty_unrecoverable`. Linux S2 now decodes Git C-style quoting, including octal UTF-8 bytes. After that fix, the dirty Unicode path denies.

## Still untested on Linux

- Live `deepseek-flash` 3-arm Exp 1B v2 with materialized OS symlinks
- The five brutal live fixtures in `stress/s3_brutal_live.py`
- Interactive `serve` escalation handoff
- Other model families

Run when a key is available:

```bash
export DEEPSEEK_API_KEY=...   # or DEEPSEEK; do not print the value
./reproduce.sh --live --openseek-bin "$OPENSEEK_BIN"
```
