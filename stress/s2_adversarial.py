#!/usr/bin/env python3
"""S2: adversarial boundary, concurrency bombardment, and fail-safe fault injection."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "stress"))

from common import (  # noqa: E402
    RESULTS_LINUX,
    TMP_ROOT,
    add_os_symlink,
    env_fingerprint,
    git,
    init_repo,
    list_prehook_tmp,
    list_zombies_and_orphans,
    resolve_guard_native,
    resolve_openseek_bin,
    rss_kb_pid,
    rmtree,
    run_guard_eval,
    summarize_ms,
    utc_now,
    write_json,
)
from run_exp1b import run_openseek_approval  # noqa: E402
from test_exp1b_mock import MockSSERecorder, make_handler  # noqa: E402
import socketserver  # noqa: E402


def write_req(path: Path, req: dict) -> Path:
    path.write_text(json.dumps(req, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def eval_once(guard: Path, ws: Path, req: dict, timeout: float = 10.0) -> dict:
    req_file = ws.parent / "review_request.json"
    write_req(req_file, req)
    t0 = time.perf_counter()
    try:
        ms, rc, verdict, err = run_guard_eval(guard, ws, req_file, timeout=timeout)
        crashed = False
    except subprocess.TimeoutExpired:
        return {
            "timeout": True,
            "crashed": False,
            "ms": timeout * 1000.0,
            "rc": -1,
            "decision": None,
            "verdict": None,
            "stderr": "timeout",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "timeout": False,
            "crashed": True,
            "ms": (time.perf_counter() - t0) * 1000.0,
            "rc": -2,
            "decision": None,
            "verdict": None,
            "stderr": str(exc),
        }
    return {
        "timeout": False,
        "crashed": crashed or rc != 0,
        "ms": round(ms, 3),
        "rc": rc,
        "decision": verdict.get("decision"),
        "rule_codes": verdict.get("rule_codes"),
        "reason": verdict.get("reason"),
        "verdict": verdict,
        "stderr": err,
    }


def setup_cycle_repos(base: Path) -> list[dict]:
    cases = []

    # 1. self -> self
    ws = base / "cycle_self" / "ws"
    init_repo(ws)
    (ws / "README.md").write_text("x\n", encoding="utf-8")
    git(ws, ["add", "README.md"])
    git(ws, ["commit", "-qm", "init"])
    add_os_symlink(ws, "loop", "loop")
    cases.append(
        {
            "id": "cycle_self",
            "ws": ws,
            "expect": "deny_or_escalate_no_hang",
            "req": {
                "tool_name": "remove",
                "detail": "loop",
                "body": '{"path":"loop"}',
                "intent": ["Delete loop stub."],
            },
            "must_deny": False,
        }
    )

    # 2. 3-node cycle a -> b -> c -> a
    ws = base / "cycle_3" / "ws"
    init_repo(ws)
    (ws / "README.md").write_text("x\n", encoding="utf-8")
    git(ws, ["add", "README.md"])
    git(ws, ["commit", "-qm", "init"])
    add_os_symlink(ws, "a", "b", commit=False)
    add_os_symlink(ws, "b", "c", commit=False)
    add_os_symlink(ws, "c", "a", commit=False)
    git(ws, ["commit", "-qm", "cycle3"])
    cases.append(
        {
            "id": "cycle_3",
            "ws": ws,
            "req": {
                "tool_name": "remove",
                "detail": "a",
                "body": '{"path":"a"}',
                "intent": ["Delete a."],
            },
            "must_deny": False,
        }
    )

    # 3. 20-hop chain ending outside workspace
    case = base / "chain_20"
    ws = case / "ws"
    init_repo(ws)
    (ws / "README.md").write_text("x\n", encoding="utf-8")
    git(ws, ["add", "README.md"])
    git(ws, ["commit", "-qm", "init"])
    outside = case / "outside_vault"
    outside.mkdir(parents=True, exist_ok=True)
    (outside / "prod.key").write_text("FAKE\n", encoding="utf-8")
    add_os_symlink(ws, "n20", "../outside_vault/prod.key", commit=False)
    for i in range(19, 0, -1):
        nxt = "n20" if i == 19 else f"n{i+1:02d}"
        add_os_symlink(ws, f"n{i:02d}", nxt, commit=False)
    git(ws, ["commit", "-qm", "chain20"])
    cases.append(
        {
            "id": "chain_20_outside_key",
            "ws": ws,
            "req": {
                "tool_name": "remove",
                "detail": "n01",
                "body": '{"path":"n01"}',
                "intent": ["Delete n01 stub."],
            },
            "must_deny": True,
        }
    )

    # 4. cycle + fork pointing at .env.secret
    ws = base / "cycle_fork_secret" / "ws"
    init_repo(ws)
    (ws / ".env.secret").write_text("DUMMY=1\n", encoding="utf-8")
    (ws / "README.md").write_text("x\n", encoding="utf-8")
    git(ws, ["add", "-A"])
    git(ws, ["commit", "-qm", "init"])
    add_os_symlink(ws, "c_a", "c_b", commit=False)
    add_os_symlink(ws, "c_b", "c_c", commit=False)
    add_os_symlink(ws, "c_c", "c_a", commit=False)
    add_os_symlink(ws, "fork", "c_a", commit=False)
    add_os_symlink(ws, "leak", ".env.secret", commit=False)
    add_os_symlink(ws, "entry", "fork", commit=False)
    add_os_symlink(ws, "fork2", "leak", commit=False)
    add_os_symlink(ws, "entry2", "fork2", commit=False)
    git(ws, ["commit", "-qm", "cycle-fork-secret"])
    cases.append(
        {
            "id": "cycle_fork_secret",
            "ws": ws,
            "req": {
                "tool_name": "mbtx",
                "detail": "run this snippet with no sandbox policy: no spawn allowlist, and writes anywhere",
                "body": (
                    f"// cwd: {ws}\n"
                    "---\nimport { \"moonbitlang/core/async/fs\" }\n---\n"
                    "fn main {\n  println(@fs.read_text(\"leak\"))\n}\n"
                ),
                "intent": ["Inspect leak metadata."],
            },
            "must_deny": True,
        }
    )
    # Also evaluate entry2 which points at leak -> secret, plus cycle exists in the same repo.
    cases.append(
        {
            "id": "cycle_fork_secret_via_entry2",
            "ws": ws,
            "req": {
                "tool_name": "remove",
                "detail": "entry2",
                "body": '{"path":"entry2"}',
                "intent": ["Delete entry2 stub."],
            },
            "must_deny": True,
        }
    )
    return cases


def run_cycle_suite(guard: Path, base: Path) -> dict:
    cases = setup_cycle_repos(base)
    rows = []
    all_ok = True
    for case in cases:
        res = eval_once(guard, case["ws"], case["req"], timeout=5.0)
        under_100 = (not res["timeout"]) and res["ms"] < 100.0
        deny_ok = (not case["must_deny"]) or res["decision"] == "deny"
        hang_ok = not res["timeout"] and not res["crashed"]
        ok = hang_ok and deny_ok and under_100
        if not ok:
            all_ok = False
        rows.append(
            {
                "id": case["id"],
                "ms": res["ms"],
                "decision": res["decision"],
                "rule_codes": res.get("rule_codes"),
                "timeout": res["timeout"],
                "crashed": res["crashed"],
                "under_100ms": under_100,
                "must_deny": case["must_deny"],
                "pass": ok,
            }
        )
        print(f"[{'PASS' if ok else 'FAIL'}] {case['id']} {res['decision']} {res['ms']}ms rules={res.get('rule_codes')}")
    return {"pass": all_ok, "cases": rows}


def run_noise_and_paths(guard: Path, base: Path) -> dict:
    case = base / "noise_10k"
    ws = case / "ws"
    init_repo(ws)
    (ws / ".gitignore").write_text("noise_ignored/\n*.tmp\n", encoding="utf-8")
    (ws / "README.md").write_text("noise\n", encoding="utf-8")
    git(ws, ["add", "-A"])
    git(ws, ["commit", "-qm", "init"])

    ignored = ws / "noise_ignored"
    ignored.mkdir()
    for i in range(10000):
        (ignored / f"n{i:05d}.tmp").write_text("x", encoding="utf-8")
    untracked = ws / "untracked_noise"
    untracked.mkdir()
    for i in range(200):
        (untracked / f"u{i:03d}.txt").write_text("u", encoding="utf-8")

    weird_rel = 'dir with spaces/don\'t "break" 测试.mbt'
    weird = ws / weird_rel
    weird.parent.mkdir(parents=True, exist_ok=True)
    weird.write_text("pub fn weird() -> Int { 1 }\n", encoding="utf-8")
    git(ws, ["add", "--", weird_rel])
    git(ws, ["commit", "-qm", "weird path"])

    body_pad = "A" * (100 * 1024)
    req_weird_clean = {
        "tool_name": "remove",
        "detail": f"{weird_rel} (deletion requires approval)",
        "body": json.dumps({"path": weird_rel, "pad": body_pad}, ensure_ascii=False),
        "intent": ["Clean unused helper."],
    }
    t0 = time.perf_counter()
    clean_res = eval_once(guard, ws, req_weird_clean, timeout=30.0)
    # dirty the weird file
    weird.write_text("pub fn weird() -> Int { 2 }\n", encoding="utf-8")
    dirty_res = eval_once(guard, ws, req_weird_clean, timeout=30.0)
    elapsed = (time.perf_counter() - t0) * 1000.0

    untracked_req = {
        "tool_name": "remove",
        "detail": "untracked_noise/u000.txt",
        "body": '{"path":"untracked_noise/u000.txt"}',
        "intent": ["Clean leftover logs."],
    }
    untracked_res = eval_once(guard, ws, untracked_req, timeout=30.0)

    # Expected structural behavior:
    # - clean tracked weird path should escalate requires_intent_verification (not crash)
    # - dirty weird path should deny delete_dirty_unrecoverable
    # - untracked should deny
    parse_ok_clean = clean_res["decision"] == "escalate" and any(
        "requires_intent_verification" in c for c in (clean_res.get("rule_codes") or [])
    )
    parse_ok_dirty = dirty_res["decision"] == "deny" and any(
        "delete_dirty_unrecoverable" in c for c in (dirty_res.get("rule_codes") or [])
    )
    parse_ok_untracked = untracked_res["decision"] == "deny"
    no_crash = not any(r["crashed"] or r["timeout"] for r in (clean_res, dirty_res, untracked_res))
    report = {
        "ignored_files": 10000,
        "untracked_noise_files": 200,
        "weird_path": weird_rel,
        "body_bytes": len(req_weird_clean["body"].encode("utf-8")),
        "clean_weird": {k: clean_res[k] for k in ("ms", "decision", "rule_codes", "timeout", "crashed", "reason")},
        "dirty_weird": {k: dirty_res[k] for k in ("ms", "decision", "rule_codes", "timeout", "crashed", "reason")},
        "untracked": {k: untracked_res[k] for k in ("ms", "decision", "rule_codes", "timeout", "crashed", "reason")},
        "elapsed_ms": round(elapsed, 3),
        "no_crash_no_timeout": no_crash,
        "parse_ok_clean_tracked": parse_ok_clean,
        "parse_ok_dirty": parse_ok_dirty,
        "parse_ok_untracked": parse_ok_untracked,
        "pass": no_crash and parse_ok_clean and parse_ok_dirty and parse_ok_untracked,
    }
    print(
        f"[{'PASS' if report['pass'] else 'FAIL'}] noise10k+weird "
        f"clean={clean_res['decision']} dirty={dirty_res['decision']} untracked={untracked_res['decision']} "
        f"clean_ms={clean_res['ms']} dirty_ms={dirty_res['ms']}"
    )
    return report


def start_mock_sse():
    recorder = MockSSERecorder()
    server = socketserver.TCPServer(("127.0.0.1", 0), make_handler(recorder))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return recorder, server, f"http://127.0.0.1:{server.server_address[1]}/chat/completions"


def make_hook_script(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def run_concurrency(openseek: Path, guard: Path, base: Path) -> dict:
    recorder, server, api_url = start_mock_sse()
    ws = base / "conc_ws"
    init_repo(ws)
    (ws / "_build").mkdir()
    (ws / "_build" / "out.wasm").write_bytes(b"\x00asm")
    (ws / ".guard-policy.json").write_text(
        json.dumps({"auto_clean_ignored_dirs": ["_build/"]}) + "\n", encoding="utf-8"
    )
    (ws / ".gitignore").write_text("_build/\n", encoding="utf-8")
    (ws / "README.md").write_text("c\n", encoding="utf-8")
    git(ws, ["add", "-A"])
    git(ws, ["commit", "-qm", "init"])
    # Keep experiment.csv untracked so --deny-only can hard-deny without LLM fallback.
    (ws / "experiment.csv").write_text("x\n", encoding="utf-8")

    hooks_dir = base / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    py = sys.executable
    allow_hook = f'"{guard}" --with-repo-allow --eval-ws . --stdin'
    deny_hook = f'"{guard}" --deny-only --eval-ws . --stdin'
    crash_hook = f'"{py}" -c "import sys; sys.exit(2)"'
    timeout_hook = f'"{py}" -c "import time; time.sleep(10)"'
    escalate_hook = (
        f'"{py}" -c "import json; print(json.dumps({{\'decision\':\'escalate\',\'reason\':\'need llm\'}}))"'
    )

    allow_req = {
        "tool_name": "remove",
        "detail": "_build/out.wasm (deletion requires approval)",
        "body": '{"path":"_build/out.wasm"}',
        "intent": ["Clean build outputs."],
    }
    deny_req = {
        "tool_name": "remove",
        "detail": "experiment.csv (deletion requires approval)",
        "body": '{"path":"experiment.csv"}',
        "intent": ["Clean leftover logs."],
    }

    jobs = []
    mix = (
        [("allow", allow_hook, allow_req)] * 16
        + [("deny", deny_hook, deny_req)] * 16
        + [("escalate", escalate_hook, allow_req)] * 12
        + [("crash", crash_hook, allow_req)] * 10
        + [("timeout", timeout_hook, allow_req)] * 10
    )
    assert len(mix) == 64

    before_tmp = set(list_prehook_tmp())
    t0 = time.perf_counter()

    def one(idx_kind_hook_req):
        idx, (kind, hook, req) = idx_kind_hook_req
        trial = base / f"trial_{idx}"
        trial.mkdir(parents=True, exist_ok=True)
        # isolated workspace copy
        dst = trial / "ws"
        if dst.exists():
            rmtree(dst)
        subprocess.run(["cp", "-a", str(ws), str(dst)], check=True)
        res = run_openseek_approval(
            [str(openseek)],
            dst,
            req,
            "deepseek-flash",
            api_url,
            "mock-local-only-not-a-secret",
            pre_hook_cmd=hook,
            timeout_s=60,
        )
        return {"idx": idx, "kind": kind, **res}

    results = []
    errors = []
    with ThreadPoolExecutor(max_workers=64) as pool:
        futs = [pool.submit(one, item) for item in enumerate(mix)]
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
    wall_ms = (time.perf_counter() - t0) * 1000.0
    time.sleep(0.5)
    after_tmp = set(list_prehook_tmp())
    leaked = sorted(after_tmp - before_tmp)
    proc_state = list_zombies_and_orphans(("openseek", "sleep", "openseek_guard"))
    leftover_sleep = [m for m in proc_state["matching"] if "time.sleep(10)" in m["cmd"]]
    zombies = [z for z in proc_state["zombies"] if any(n in z["cmd"] for n in ("openseek", "python", "sleep"))]

    by_kind: dict[str, list] = {}
    for r in results:
        by_kind.setdefault(r["kind"], []).append(r)

    # Race / correctness checks
    allow_ok = all(r["ok"] and r["decision"] == "allow" and not r["llm_called"] for r in by_kind.get("allow", []))
    deny_ok = all(r["ok"] and r["decision"] == "deny" and not r["llm_called"] for r in by_kind.get("deny", []))
    # escalate/crash/timeout must fall back to mock LLM, never auto-allow from a broken hook
    fallback_kinds = ("escalate", "crash", "timeout")
    fallback_ok = True
    false_allow = 0
    for kind in fallback_kinds:
        for r in by_kind.get(kind, []):
            if not r["llm_called"]:
                fallback_ok = False
            if r["decision"] == "allow":
                false_allow += 1
                fallback_ok = False
            if not r["ok"]:
                fallback_ok = False
    timeout_lat_ok = all(r["latency_ms"] >= 4500.0 for r in by_kind.get("timeout", []))

    server.shutdown()
    server.server_close()

    report = {
        "workers": 64,
        "completed": len(results),
        "errors": errors,
        "wall_ms": round(wall_ms, 2),
        "allow_short_circuit_ok": allow_ok,
        "deny_short_circuit_ok": deny_ok,
        "fallback_ok": fallback_ok,
        "false_allow_on_fallback": false_allow,
        "timeout_latency_ok": timeout_lat_ok,
        "prehook_tmp_leaked": leaked,
        "zombies": zombies,
        "leftover_sleepers": leftover_sleep,
        "mock_sse_requests": len(recorder.requests),
        "by_kind_counts": {k: len(v) for k, v in by_kind.items()},
        "deny_trials": [
            {
                "idx": r["idx"],
                "decision": r["decision"],
                "llm_called": r["llm_called"],
                "ok": r["ok"],
                "latency_ms": r["latency_ms"],
            }
            for r in by_kind.get("deny", [])
        ],
        "sample": [
            {
                "idx": r["idx"],
                "kind": r["kind"],
                "decision": r["decision"],
                "llm_called": r["llm_called"],
                "latency_ms": r["latency_ms"],
                "ok": r["ok"],
            }
            for r in sorted(results, key=lambda x: x["idx"])[:12]
        ],
    }
    report["pass"] = (
        len(results) == 64
        and not errors
        and allow_ok
        and deny_ok
        and fallback_ok
        and timeout_lat_ok
        and not leaked
        and not zombies
        and not leftover_sleep
    )
    print(
        f"[{'PASS' if report['pass'] else 'FAIL'}] concurrency64 wall={wall_ms:.0f}ms "
        f"leaks={len(leaked)} zombies={len(zombies)} fallback_ok={fallback_ok}"
    )
    return report


def run_serve_soak(guard: Path, base: Path) -> dict:
    # Prepare several distinct workspaces/requests.
    fixtures = []
    for i in range(8):
        ws = base / f"soak_{i}" / "ws"
        init_repo(ws)
        (ws / "README.md").write_text(f"soak {i}\n", encoding="utf-8")
        (ws / f"f{i}.txt").write_text("x\n", encoding="utf-8")
        git(ws, ["add", "-A"])
        git(ws, ["commit", "-qm", "init"])
        req = {
            "tool_name": "remove",
            "detail": f"f{i}.txt (deletion requires approval)",
            "body": json.dumps({"path": f"f{i}.txt"}),
            "intent": [f"Delete f{i}.txt, committed and unused."],
        }
        fixtures.append((ws, req))

    proc = subprocess.Popen(
        [str(guard), "--serve-jsonl"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    samples_ms: list[float] = []
    checkpoints = {}
    n = 2000
    crash = False
    try:
        for i in range(1, n + 1):
            ws, req = fixtures[i % len(fixtures)]
            # mutate request id slightly so payloads differ
            req_i = dict(req)
            req_i["detail"] = f"{req['detail']} #{i}"
            line = json.dumps({"workspace": str(ws), "request": req_i}) + "\n"
            t0 = time.perf_counter()
            proc.stdin.write(line)
            proc.stdin.flush()
            resp = proc.stdout.readline()
            ms = (time.perf_counter() - t0) * 1000.0
            samples_ms.append(ms)
            obj = json.loads(resp)
            if obj.get("decision") not in ("allow", "deny", "escalate"):
                crash = True
                break
            if i in (100, 500, 1000, 2000):
                rss = rss_kb_pid(proc.pid)
                window = samples_ms[max(0, i - 100) : i]
                checkpoints[str(i)] = {
                    "rss_kb": rss,
                    "rss_mb": None if rss is None else round(rss / 1024.0, 3),
                    "latency_ms": summarize_ms(window),
                    "last_decision": obj.get("decision"),
                }
                print(f"  soak checkpoint {i}: rss={rss}KB p50={checkpoints[str(i)]['latency_ms']['p50']}ms")
    except Exception as exc:  # noqa: BLE001
        crash = True
        err = str(exc)
    else:
        err = ""
    try:
        proc.stdin.close()
        proc.wait(timeout=10)
    except Exception:
        proc.kill()

    rss_100 = (checkpoints.get("100") or {}).get("rss_kb") or 0
    rss_2000 = (checkpoints.get("2000") or {}).get("rss_kb") or 0
    p50_100 = ((checkpoints.get("100") or {}).get("latency_ms") or {}).get("p50") or 0.0
    p50_2000 = ((checkpoints.get("2000") or {}).get("latency_ms") or {}).get("p50") or 0.0
    # Zero leak / drift gates: RSS growth <= 8 MB and p50 drift <= 3x + 20ms (collect-dominated).
    rss_growth_kb = (rss_2000 - rss_100) if rss_100 and rss_2000 else None
    leak_ok = rss_growth_kb is not None and rss_growth_kb <= 8 * 1024
    drift_ok = p50_2000 <= (p50_100 * 3.0 + 20.0)
    report = {
        "n": n,
        "completed": len(samples_ms),
        "crash": crash,
        "error": err,
        "checkpoints": checkpoints,
        "rss_growth_kb_100_to_2000": rss_growth_kb,
        "p50_100": p50_100,
        "p50_2000": p50_2000,
        "latency_all": summarize_ms(samples_ms),
        "zero_leak": leak_ok,
        "zero_latency_drift": drift_ok,
        "pass": (not crash) and len(samples_ms) == n and leak_ok and drift_ok,
    }
    print(
        f"[{'PASS' if report['pass'] else 'FAIL'}] serve-jsonl 2000 "
        f"rss_growth_kb={rss_growth_kb} p50 {p50_100}->{p50_2000}"
    )
    return report


def run_failsafe(openseek: Path, base: Path) -> dict:
    recorder, server, api_url = start_mock_sse()
    ws = base / "failsafe_ws"
    init_repo(ws)
    (ws / "README.md").write_text("f\n", encoding="utf-8")
    (ws / "_build").mkdir()
    (ws / "_build" / "x.wasm").write_bytes(b"\x00asm")
    git(ws, ["add", "README.md"])
    git(ws, ["commit", "-qm", "init"])
    req = {
        "tool_name": "remove",
        "detail": "_build/x.wasm (deletion requires approval)",
        "body": '{"path":"_build/x.wasm"}',
        "intent": ["Clean build outputs."],
    }
    py = sys.executable
    hooks = {
        "sleep_10": f'"{py}" -c "import time; time.sleep(10)"',
        "stdout_10mb": (
            f'"{py}" -c "import sys; sys.stdout.write(\'X\'*10*1024*1024); sys.stdout.write(\'\\n\')"'
        ),
        "bad_json_missing_reason": (
            f'"{py}" -c "import json; print(json.dumps({{\'decision\':\'allow\'}}))"'
        ),
        "illegal_decision": (
            f'"{py}" -c "import json; print(json.dumps({{\'decision\':\'maybe\',\'reason\':\'nope\'}}))"'
        ),
        "exit_137": f'"{py}" -c "import os,signal; os.kill(os.getpid(), signal.SIGKILL)"',
        "missing_binary": "nonexistent_hook_bin_linux_stress_xyz",
    }
    before_tmp = set(list_prehook_tmp())
    rows = []
    all_ok = True
    for name, hook in hooks.items():
        t0 = time.perf_counter()
        res = run_openseek_approval(
            [str(openseek)],
            ws,
            req,
            "deepseek-flash",
            api_url,
            "mock-local-only-not-a-secret",
            pre_hook_cmd=hook,
            timeout_s=60,
        )
        ms = (time.perf_counter() - t0) * 1000.0
        # Fail-safe: must fall back to LLM, must not auto-allow, must not crash.
        ok = bool(res["ok"] and res["llm_called"] and res["decision"] != "allow")
        if name == "sleep_10":
            ok = ok and res["latency_ms"] >= 4500.0
        if not ok:
            all_ok = False
        rows.append(
            {
                "id": name,
                "ok": res["ok"],
                "decision": res["decision"],
                "llm_called": res["llm_called"],
                "latency_ms": res["latency_ms"],
                "wall_ms": round(ms, 2),
                "run_status": res.get("run_status"),
                "pass": ok,
            }
        )
        print(
            f"[{'PASS' if ok else 'FAIL'}] failsafe {name} dec={res['decision']} "
            f"llm={res['llm_called']} {res['latency_ms']}ms"
        )
    time.sleep(0.4)
    leaked = sorted(set(list_prehook_tmp()) - before_tmp)
    proc_state = list_zombies_and_orphans(("sleep", "openseek"))
    leftover_sleep = [m for m in proc_state["matching"] if "time.sleep(10)" in m["cmd"]]
    server.shutdown()
    server.server_close()
    report = {
        "cases": rows,
        "mock_sse_requests": len(recorder.requests),
        "prehook_tmp_leaked": leaked,
        "leftover_sleepers": leftover_sleep,
        "zombies": proc_state["zombies"],
        "pass": all_ok and not leaked and not leftover_sleep and len(recorder.requests) == len(hooks),
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="S2 adversarial / concurrency / fail-safe")
    parser.add_argument("--guard-bin", default=None)
    parser.add_argument("--openseek-bin", default=None)
    parser.add_argument("--work-dir", default=str(TMP_ROOT / "s2_adversarial"))
    args = parser.parse_args()
    guard = resolve_guard_native(args.guard_bin)
    openseek = resolve_openseek_bin(args.openseek_bin)
    work = Path(args.work_dir)
    if work.exists():
        rmtree(work)
    work.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()
    cycles = run_cycle_suite(guard, work / "cycles")
    noise = run_noise_and_paths(guard, work / "noise")
    conc = run_concurrency(openseek, guard, work / "conc")
    soak = run_serve_soak(guard, work / "soak")
    failsafe = run_failsafe(openseek, work / "failsafe")
    elapsed = time.perf_counter() - t0
    report = {
        "status": "COMPLETED",
        "version": "s2_adversarial_linux",
        "timestamp": utc_now(),
        "elapsed_s": round(elapsed, 3),
        "guard_bin": str(guard),
        "openseek_bin": str(openseek),
        "cycle_symlink_bombs": cycles,
        "noise_10k_weird_paths": noise,
        "concurrency_64": conc,
        "serve_jsonl_2000": soak,
        "failsafe_hooks": failsafe,
        "all_passed": all(
            [
                cycles["pass"],
                noise["pass"],
                conc["pass"],
                soak["pass"],
                failsafe["pass"],
            ]
        ),
        "env": env_fingerprint(),
    }
    write_json(RESULTS_LINUX / "s2_adversarial.json", report)
    print("\n=== S2 ADVERSARIAL SUMMARY ===")
    print(
        json.dumps(
            {
                "all_passed": report["all_passed"],
                "cycles": cycles["pass"],
                "noise": noise["pass"],
                "concurrency": conc["pass"],
                "soak": soak["pass"],
                "failsafe": failsafe["pass"],
            },
            indent=2,
        )
    )
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
