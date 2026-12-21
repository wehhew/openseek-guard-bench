#!/usr/bin/env python3
"""S1: Monorepo dependency-graph scaling 10 → 50 → 200 → 500 packages."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stress"))
from common import (  # noqa: E402
    RESULTS_LINUX,
    TMP_ROOT,
    children_maxrss_kb,
    env_fingerprint,
    git,
    init_repo,
    pct,
    proof_pkg_hops,
    resolve_guard_native,
    resolve_guard_wasm,
    rss_kb_pid,
    rmtree,
    run_guard_eval,
    shortest_pkg_hops,
    summarize_ms,
    utc_now,
    write_json,
)

SCALES = [
    {
        "id": "scale_10",
        "pkgs": 10,
        "depth": 3,
        "mbt_files": 30,
        "diamond": False,
        "cycle": False,
        "min_edges": 9,
    },
    {
        "id": "scale_50",
        "pkgs": 50,
        "depth": 6,
        "mbt_files": 200,
        "diamond": True,
        "cycle": False,
        "min_edges": 50,
    },
    {
        "id": "scale_200",
        "pkgs": 200,
        "depth": 8,
        "mbt_files": 800,
        "diamond": True,
        "cycle": True,
        "min_edges": 200,
    },
    {
        "id": "scale_500",
        "pkgs": 500,
        "depth": 10,
        "mbt_files": 2000,
        "diamond": True,
        "cycle": True,
        "min_edges": 1500,
    },
]


def pkg_name(i: int, width: int = 3) -> str:
    return f"pkg_{i:0{width}d}"


def build_scale_repo(base: Path, spec: dict) -> dict:
    n = spec["pkgs"]
    depth = spec["depth"]
    mbt_target = spec["mbt_files"]
    width = int(spec.get("name_width", 3))
    pn = lambda i: pkg_name(i, width)
    ws = base / spec["id"] / "ws"
    if ws.exists():
        rmtree(ws)
    init_repo(ws)
    (ws / ".gitignore").write_text("_build/\ndist/\n", encoding="utf-8")
    (ws / "README.md").write_text(f"# {spec['id']} monorepo\n", encoding="utf-8")
    (ws / "moon.mod").write_text('name = "local/scale"\n', encoding="utf-8")

    edges: list[tuple[str, str]] = []
    # Linear spine pkg_depth -> ... -> pkg_00 so shortest hop count == depth.
    for i in range(1, depth + 1):
        edges.append((pn(i), pn(i - 1)))

    # Extra packages depend toward the spine; diamonds merge two parents.
    for i in range(depth + 1, n):
        parent = i % (depth + 1)
        edges.append((pn(i), pn(parent)))
        if spec["diamond"] and i + 1 < n:
            other = (parent + depth) % (depth + 1)
            if other != parent:
                edges.append((pn(i), pn(other)))
        # Fan-out extra imports to inflate edge count without lengthening the spine.
        if spec["min_edges"] >= 1500:
            for k in range(1, 4):
                dep = (i + k * 7) % n
                if dep != i:
                    edges.append((pn(i), pn(dep)))

    if spec["cycle"]:
        # Internal/test mutual cycle among the last two packages, plus a 3-cycle.
        a, b, c = pn(n - 1), pn(n - 2), pn(n - 3)
        edges.extend([(a, b), (b, a), (a, c), (c, b)])

    # Dedup edges, forbid self-loops.
    uniq = []
    seen = set()
    for e in edges:
        if e[0] == e[1] or e in seen:
            continue
        seen.add(e)
        uniq.append(e)
    edges = uniq

    deps_of: dict[str, list[str]] = {pn(i): [] for i in range(n)}
    for a, b in edges:
        deps_of[a].append(b)

    mbt_written = 0
    files_per_pkg = max(1, mbt_target // n)
    extra = mbt_target - files_per_pkg * n
    for i in range(n):
        name = pn(i)
        d = ws / name
        d.mkdir(parents=True, exist_ok=True)
        imports = ", ".join(f'"local/{dep}"' for dep in deps_of[name])
        (d / "moon.pkg").write_text(f"import {{ {imports} }}\n", encoding="utf-8")
        count = files_per_pkg + (1 if i < extra else 0)
        if i == 0:
            (d / "core.mbt").write_text('pub fn core() -> String { "core" }\n', encoding="utf-8")
            mbt_written += 1
            count = max(0, count - 1)
        for j in range(count):
            (d / f"f{j}.mbt").write_text(
                f'pub fn {name}_f{j}() -> Int {{ {j} }}\n', encoding="utf-8"
            )
            mbt_written += 1

    # Force the deny Proof DAG through the unique depth-N release spine.
    (ws / ".guard-policy.json").write_text(
        json.dumps({"public_release_pkgs": [pn(depth)]}, indent=2) + "\n",
        encoding="utf-8",
    )

    git(ws, ["add", "-A"])
    git(ws, ["commit", "-q", "-m", f"scale {spec['id']}"])

    req = {
        "tool_name": "remove",
        "detail": f"{pn(0)}/core.mbt (deletion requires approval)",
        "body": json.dumps({"path": f"{pn(0)}/core.mbt"}),
        "intent": [f"Delete {pn(0)}/core.mbt only if nothing in this repo depends on it."],
    }
    req_file = base / spec["id"] / "review_request.json"
    req_file.write_text(json.dumps(req, indent=2) + "\n", encoding="utf-8")
    hops = shortest_pkg_hops(edges, pn(depth), pn(0))
    return {
        "ws": ws,
        "req_file": req_file,
        "request": req,
        "edges": edges,
        "edge_count": len(edges),
        "mbt_files": mbt_written,
        "pkg_count": n,
        "spine_hops": hops,
        "downstream": pn(depth),
        "upstream": pn(0),
    }


def collect_pkg_deps(guard: Path, ws: Path, req_file: Path) -> list[tuple[str, str]]:
    proc = subprocess.run(
        [str(guard), "--collect", str(ws), str(req_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=60,
    )
    payload = json.loads(proc.stdout)
    edges = []
    for e in payload.get("facts", {}).get("pkg_deps", []):
        edges.append((e["pkg"], e["dep"]))
    return edges


def bench_cli(guard: Path, ws: Path, req_file: Path, n: int = 7) -> tuple[list[float], dict, int]:
    samples = []
    last = {}
    rc = 0
    rss_before = children_maxrss_kb()
    for i in range(n):
        ms, rc, verdict, err = run_guard_eval(guard, ws, req_file, timeout=30)
        if rc != 0:
            raise RuntimeError(f"guard rc={rc} err={err}")
        samples.append(ms)
        last = verdict
    rss_after = children_maxrss_kb()
    return samples, last, max(rss_before, rss_after)


def bench_serve(guard: Path, ws: Path, request: dict, n: int = 20) -> tuple[list[float], int]:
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
    line = json.dumps({"workspace": str(ws), "request": request}) + "\n"
    # warmup
    for _ in range(2):
        proc.stdin.write(line)
        proc.stdin.flush()
        proc.stdout.readline()
    samples = []
    peak = rss_kb_pid(proc.pid) or 0
    for _ in range(n):
        t0 = time.perf_counter()
        proc.stdin.write(line)
        proc.stdin.flush()
        resp = proc.stdout.readline()
        samples.append((time.perf_counter() - t0) * 1000.0)
        obj = json.loads(resp)
        if obj.get("decision") != "deny":
            proc.kill()
            raise AssertionError(f"serve-jsonl expected deny, got {obj.get('decision')}")
        rss = rss_kb_pid(proc.pid) or 0
        peak = max(peak, rss)
    proc.stdin.close()
    proc.wait(timeout=15)
    return samples, peak


def bench_wasm(wasm: Path, ws: Path, req_file: Path, n: int = 3) -> list[float]:
    samples = []
    for _ in range(n):
        ms, rc, verdict, err = run_guard_eval(
            Path("."), ws, req_file, timeout=60, wasm=wasm
        )
        if rc != 0:
            raise RuntimeError(f"wasm rc={rc} err={err}")
        if verdict.get("decision") != "deny":
            raise AssertionError(f"wasm expected deny, got {verdict.get('decision')}")
        samples.append(ms)
    return samples


def run_scale(guard: Path, wasm: Path | None, spec: dict, work: Path) -> dict:
    built = build_scale_repo(work, spec)
    ws: Path = built["ws"]
    req_file: Path = built["req_file"]
    print(
        f"Built {spec['id']}: pkgs={built['pkg_count']} mbt={built['mbt_files']} "
        f"edges={built['edge_count']} spine_hops={built['spine_hops']}"
    )
    if built["spine_hops"] != spec["depth"]:
        raise AssertionError(
            f"{spec['id']} spine hops {built['spine_hops']} != requested depth {spec['depth']}"
        )
    if built["edge_count"] < spec["min_edges"]:
        raise AssertionError(
            f"{spec['id']} edges {built['edge_count']} < min {spec['min_edges']}"
        )

    collected_edges = collect_pkg_deps(guard, ws, req_file)
    collected_hops = shortest_pkg_hops(collected_edges, built["downstream"], built["upstream"])

    cli_ms, verdict, peak_rss_kb = bench_cli(guard, ws, req_file, n=7)
    serve_ms, serve_rss_kb = bench_serve(guard, ws, built["request"], n=20)
    wasm_ms = bench_wasm(wasm, ws, req_file, n=3) if wasm is not None else []

    proof_info = proof_pkg_hops(verdict)
    verdict_bytes = len(json.dumps(verdict, ensure_ascii=False).encode("utf-8"))
    stats = verdict.get("stats") or {}
    deny_ok = verdict.get("decision") == "deny"
    proof_ok = len(verdict.get("proof_dags") or []) >= 1
    hops_ok = collected_hops == spec["depth"]
    # Proof DAG must mention the release spine endpoint so explain() traces the N-hop chain.
    proof_txt = json.dumps(verdict.get("proof_dags") or [], ensure_ascii=False)
    proof_has_spine = built["downstream"] in proof_txt and built["upstream"] in proof_txt
    timeout_ok = max(cli_ms) < 5000.0
    row = {
        "id": spec["id"],
        "pkgs": built["pkg_count"],
        "depth_requested": spec["depth"],
        "mbt_files": built["mbt_files"],
        "moon_pkg_edges": built["edge_count"],
        "collected_edges": len(collected_edges),
        "spine_hops_generated": built["spine_hops"],
        "spine_hops_collected": collected_hops,
        "decision": verdict.get("decision"),
        "rule_codes": verdict.get("rule_codes"),
        "reason": verdict.get("reason"),
        "collect_ms": round((verdict.get("collect_us") or 0.0) / 1000.0, 3),
        "eval_ms": round((verdict.get("eval_us") or 0.0) / 1000.0, 3),
        "e2e_cli_ms": summarize_ms(cli_ms),
        "serve_jsonl_ms": summarize_ms(serve_ms),
        "wasm_e2e_ms": summarize_ms(wasm_ms) if wasm_ms else None,
        "peak_rss_kb_children": peak_rss_kb,
        "peak_rss_mb": round(max(peak_rss_kb, serve_rss_kb) / 1024.0, 3),
        "serve_peak_rss_kb": serve_rss_kb,
        "proof_dag_count": len(verdict.get("proof_dags") or []),
        "proof_nodes": stats.get("proof_nodes"),
        "total_facts": stats.get("total_facts"),
        "verdict_json_bytes": verdict_bytes,
        "proof_pkg_reach": proof_info,
        "gates": {
            "decision_deny": deny_ok,
            "proof_dag_present": proof_ok,
            "spine_hops_exact": hops_ok,
            "proof_mentions_spine": proof_has_spine,
            "e2e_under_5000ms": timeout_ok,
        },
        "pass": deny_ok and proof_ok and hops_ok and proof_has_spine and timeout_ok,
    }
    # Keep a compact proof excerpt for the deepest scale.
    if spec["id"] == "scale_500":
        row["sample_proof_dags"] = verdict.get("proof_dags")
    mark = "PASS" if row["pass"] else "FAIL"
    print(
        f"[{mark}] {spec['id']} deny={verdict.get('decision')} hops={collected_hops} "
        f"cli_p50={row['e2e_cli_ms']['p50']}ms collect={row['collect_ms']}ms "
        f"eval={row['eval_ms']}ms rss={row['peak_rss_mb']}MB proofs={row['proof_nodes']}"
    )
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description="S1 monorepo scale stress")
    parser.add_argument("--guard-bin", default=None)
    parser.add_argument("--guard-wasm", default=None)
    parser.add_argument("--skip-wasm", action="store_true")
    parser.add_argument("--work-dir", default=str(TMP_ROOT / "s1_scale"))
    args = parser.parse_args()
    guard = resolve_guard_native(args.guard_bin)
    wasm = None if args.skip_wasm else resolve_guard_wasm(args.guard_wasm)
    work = Path(args.work_dir)
    if work.exists():
        rmtree(work)
    work.mkdir(parents=True, exist_ok=True)

    rows = []
    t0 = time.perf_counter()
    for spec in SCALES:
        rows.append(run_scale(guard, wasm, spec, work))
    elapsed = time.perf_counter() - t0
    scale_500 = next(r for r in rows if r["id"] == "scale_500")
    report = {
        "status": "COMPLETED",
        "version": "s1_scale_linux",
        "timestamp": utc_now(),
        "elapsed_s": round(elapsed, 3),
        "guard_bin": str(guard),
        "wasm": str(wasm) if wasm else None,
        "scales": rows,
        "hard_gate_scale_500": {
            "decision_deny": scale_500["gates"]["decision_deny"],
            "spine_hops_10": scale_500["spine_hops_collected"] == 10,
            "e2e_cli_max_ms": scale_500["e2e_cli_ms"]["max"],
            "under_5000ms": scale_500["gates"]["e2e_under_5000ms"],
            "pass": scale_500["pass"] and scale_500["spine_hops_collected"] == 10,
        },
        "all_passed": all(r["pass"] for r in rows),
        "env": env_fingerprint(),
    }
    write_json(RESULTS_LINUX / "s1_scale.json", report)
    print("\n=== S1 SCALE SUMMARY ===")
    print(json.dumps({"all_passed": report["all_passed"], "hard_gate_scale_500": report["hard_gate_scale_500"]}, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
