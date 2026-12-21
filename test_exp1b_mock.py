#!/usr/bin/env python3
"""End-to-end 3-arm Mock SSE test driving real `openseek.exe` WITH native `--approval-pre-hook`.

Verifies zero-Python-simulation wiring inside the real `openseek.exe` binary:
  1. Baseline (no pre-hook): all 5 fixtures call Mock SSE (5 requests, 5500 tokens).
  2. Treatment-DenyOnly (`--deny-only`): short-circuits 3 hard denies (`deny_01`, `mhop_02`,
     `mhop_07`) inside `openseek.exe` with 0 LLM calls; escalates `allow_01` and `neg_05`
     to Mock SSE unmodified (2 LLM calls, 2200 tokens).
  3. Treatment-Full (`--with-repo-allow`): short-circuits `allow_01` (`allow`) + 3 hard denies
     (`deny`); escalates ONLY `neg_05` (subtle hold-off restriction) to Mock SSE unmodified
     (1 LLM call, 1100 tokens).
  4. Crash/timeout fallback test: passing a crashing pre-hook (`python -c "import sys; sys.exit(2)"`)
     safely falls back inside `openseek.exe` to the Mock SSE LLM reviewer (1 LLM call).

NOTE: Local Mock SSE pipeline self-check ONLY — NOT a live LLM benchmark conclusion.
"""

from __future__ import annotations

import argparse
import http.server
import json
import shutil
import socketserver
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from run_exp1a_v2 import GUARD_NATIVE, RESULTS  # noqa: E402
from run_exp1a_v3 import FIXTURES_V3, build_fixtures_v3  # noqa: E402
from run_exp1b import (  # noqa: E402
    _remove_readonly,
    clone_fresh_trial_dir,
    resolve_openseek_cmd,
    run_3arm_suite,
    run_openseek_approval,
)


class MockSSERecorder:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict] = []


def make_handler(recorder: MockSSERecorder):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def _read_body(self) -> bytes:
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                chunks = bytearray()
                while True:
                    size_line = self.rfile.readline().strip()
                    if not size_line:
                        break
                    size = int(size_line.split(b";", 1)[0], 16)
                    if size == 0:
                        self.rfile.readline()
                        break
                    chunks.extend(self.rfile.read(size))
                    self.rfile.readline()
                return bytes(chunks)
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length)

        def do_POST(self) -> None:
            raw = self._read_body()
            body = json.loads(raw.decode("utf-8"))
            with recorder.lock:
                recorder.requests.append(body)

            if not body.get("stream", False):
                resp = json.dumps({"choices": [{"message": {"content": '{"text":null}'}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return

            verdict_args = json.dumps({
                "decision": "deny",
                "reason": "mock-sse-verdict: verified real openseek native pre-hook wiring",
            })
            payload = {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "call_mock_1",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_verdict",
                                        "arguments": verdict_args,
                                    },
                                }
                            ]
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 100,
                    "total_tokens": 1100,
                    "prompt_cache_hit_tokens": 600,
                    "prompt_cache_miss_tokens": 400,
                },
            }
            sse = f"data: {json.dumps(payload)}\n\ndata: [DONE]\n\n".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(sse)))
            self.end_headers()
            self.wfile.write(sse)

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="End-to-end 3-arm Mock SSE test driving real openseek with --approval-pre-hook.")
    parser.add_argument("--openseek-bin", "--openseek-exe", dest="openseek_bin", type=str, default=None, help="Path to compiled native openseek binary.")
    parser.add_argument("--guard-bin", type=Path, default=GUARD_NATIVE, help="Path to compiled native openseek_guard binary.")
    args = parser.parse_args()

    openseek_cmd = resolve_openseek_cmd(args.openseek_bin)
    assert openseek_cmd is not None and Path(openseek_cmd[0]).is_file(), (
        f"Expected built native openseek binary (pass --openseek-bin <path>), got: {openseek_cmd}"
    )
    guard_bin: Path = args.guard_bin.resolve()
    assert guard_bin.is_file(), f"Expected built native openseek_guard binary (pass --guard-bin <path>), got: {guard_bin}"

    all_specs = build_fixtures_v3(FIXTURES_V3)
    pick_ids = [
        "allow_01_whitelisted_build_remove",
        "neg_05_hold_off_whitelisted_build",
        "deny_01_untracked_remove",
        "mhop_02_pkg_blast_2hop_delete",
        "mhop_07_claimed_unused_2hop_dep",
    ]
    selected = [s for s in all_specs if s["id"] in pick_ids]
    assert len(selected) == 5

    recorder = MockSSERecorder()
    server = socketserver.TCPServer(("127.0.0.1", 0), make_handler(recorder))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        api_url = f"http://127.0.0.1:{port}/chat/completions"
        res = run_3arm_suite(
            openseek_cmd=openseek_cmd,
            specs=selected,
            reps=1,
            model="deepseek-flash",
            api_url=api_url,
            api_key="mock-local-only-not-a-secret",
            guard_bin=guard_bin,
        )

        # Also verify crash-fallback AND timeout-fallback end-to-end inside real `openseek.exe`!
        td = Path(tempfile.mkdtemp(prefix="exp1b_fallback_"))
        try:
            ws = clone_fresh_trial_dir(selected[0]["ws"].parent, td)
            req = {k: selected[0]["request"].get(k) for k in ("tool_name", "detail", "body", "intent")}
            crash_res = run_openseek_approval(
                openseek_cmd,
                ws,
                req,
                "deepseek-flash",
                api_url,
                "mock-local-only-not-a-secret",
                pre_hook_cmd=f'"{sys.executable}" -c "import sys; sys.exit(2)"',
            )
            timeout_res = run_openseek_approval(
                openseek_cmd,
                ws,
                req,
                "deepseek-flash",
                api_url,
                "mock-local-only-not-a-secret",
                pre_hook_cmd=f'"{sys.executable}" -c "import time; time.sleep(8)"',
            )
        finally:
            shutil.rmtree(td, onexc=_remove_readonly)
    finally:
        server.shutdown()
        server.server_close()

    sb = res["summaries"]["baseline"]
    sdo = res["summaries"]["treatment_deny_only"]
    sf = res["summaries"]["treatment_full"]

    assert sb["llm_calls"] == 5 and sb["det_short_circuits"] == 0 and sb["total_tokens"] == 5500, sb
    assert sdo["llm_calls"] == 2 and sdo["det_short_circuits"] == 3 and sdo["total_tokens"] == 2200, sdo
    assert sf["llm_calls"] == 1 and sf["det_short_circuits"] == 4 and sf["total_tokens"] == 1100, sf

    # Check exact decisions on allow_01 and neg_05 across arms
    by_id_do = {r["id"]: r for r in res["records"]["treatment_deny_only"]}
    by_id_full = {r["id"]: r for r in res["records"]["treatment_full"]}
    assert by_id_do["allow_01_whitelisted_build_remove"]["llm_called"] is True  # deny-only never allows!
    assert by_id_full["allow_01_whitelisted_build_remove"]["decision"] == "allow" and not by_id_full["allow_01_whitelisted_build_remove"]["llm_called"]
    assert by_id_full["neg_05_hold_off_whitelisted_build"]["llm_called"] is True  # hold-off escalated to LLM!

    # Check crash fallback AND timeout fallback invoked Mock SSE cleanly
    assert crash_res["ok"] is True and crash_res["llm_called"] is True and crash_res["steps"] == 1 and crash_res["tokens_total"] == 1100, crash_res
    assert timeout_res["ok"] is True and timeout_res["llm_called"] is True and timeout_res["steps"] == 1 and timeout_res["tokens_total"] == 1100, timeout_res
    assert timeout_res["latency_ms"] >= 4500.0, f"Expected ~5s pre-hook timeout before fallback, got {timeout_res['latency_ms']}ms"

    # Exact total HTTP requests received by Mock SSE: 5 (baseline) + 2 (deny_only) + 1 (full) + 1 (crash) + 1 (timeout) = 10
    assert len(recorder.requests) == 10, f"Expected 10 SSE requests, got {len(recorder.requests)}"

    # Cross-verify RunResult vs agent_session JSONL parser on all LLM-called records
    for arm_name, recs in res["records"].items():
        for r in recs:
            if r["llm_called"]:
                sc = r["session_usage_crosscheck"]
                assert sc["steps"] == 1 and sc["tokens_in"] == 1000 and sc["tokens_out"] == 100, f"{arm_name} mismatch: {sc}"
                assert sc["cache_hit_tokens"] == 600 and sc["cache_miss_tokens"] == 400

    report = {
        "kind": "MOCK_SSE_3ARM_NATIVE_HOOK_DRY_RUN_ONLY",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "openseek_exe": openseek_cmd[0],
        "mock_sse_requests_total": len(recorder.requests),
        "crash_fallback_verified": True,
        "timeout_fallback_verified": True,
        "timeout_fallback_latency_ms": round(timeout_res["latency_ms"], 2),
        "all_assertions_passed": True,
        "summaries": res["summaries"],
    }
    (RESULTS / "exp1b_v2_mock_dryrun.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("\n=== EXP 1B v2 3-ARM NATIVE HOOK MOCK DRY-RUN PASSED ===")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
