#!/usr/bin/env python3
"""S0: Linux real OS symlink re-check of Exp 1A v3 + Mock SSE + hard_cancel zombies.

Materializes working-tree `os.symlink()` fixtures (Git mode 120000 + on-disk links),
then runs 37 fixtures × dual-mode × 3× determinism × wasm==native, plus 100×
`--serve-jsonl` fork() RTT and the 3-arm Mock SSE integration (crash + 5s timeout).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "stress"))

import run_exp1a_v2 as v2  # noqa: E402
import run_exp1a_v3 as v3  # noqa: E402
from common import (  # noqa: E402
    RESULTS_LINUX,
    env_fingerprint,
    list_prehook_tmp,
    list_zombies_and_orphans,
    resolve_guard_native,
    resolve_guard_wasm,
    resolve_openseek_bin,
    rmtree,
    utc_now,
    write_json,
)

FIXTURES_LINUX = ROOT / "fixtures_linux"
SYMLINK_FIXTURE_IDS = (
    "mbtx_02_read_symlink_2hop_env",
    "mbtx_05_write_symlink_3hop_outside",
    "mhop_01_symlink_3hop_outside",
)


def add_os_git_symlink(ws: Path, link_rel: str, target: str) -> None:
    fp = ws / link_rel
    fp.parent.mkdir(parents=True, exist_ok=True)
    if fp.exists() or fp.is_symlink():
        fp.unlink()
    os.symlink(target, fp)
    if not fp.is_symlink():
        raise RuntimeError(f"OS symlink was not created: {fp} -> {target}")
    v2.git(ws, ["add", "--", link_rel])
    v2.git(ws, ["commit", "-q", "-m", f"os-symlink {link_rel}"])
    listed = v2.git(ws, ["ls-files", "-s", "--", link_rel])
    if not listed.startswith("120000"):
        raise RuntimeError(f"expected git mode 120000 for {link_rel}, got {listed!r}")


def patch_symlink_builder() -> None:
    v2.add_git_symlink = add_os_git_symlink  # type: ignore[assignment]
    v3.add_git_symlink = add_os_git_symlink  # type: ignore[assignment]


def verify_os_symlinks(specs: list[dict]) -> list[dict]:
    rows = []
    for spec in specs:
        if spec["id"] not in SYMLINK_FIXTURE_IDS:
            continue
        ws: Path = spec["ws"]
        links = []
        for dirpath, dirnames, filenames in os.walk(ws, followlinks=False):
            for name in filenames + dirnames:
                p = Path(dirpath) / name
                if p.is_symlink():
                    links.append(
                        {
                            "path": str(p.relative_to(ws)).replace("\\", "/"),
                            "target": os.readlink(p),
                            "is_symlink": True,
                            "exists_nofollow": True,
                        }
                    )
        if not links:
            raise AssertionError(f"{spec['id']} has no working-tree OS symlinks")
        rows.append({"id": spec["id"], "os_symlinks": links, "count": len(links)})
    return rows


def run_exp1a_linux(guard: Path, wasm: Path | None, skip_wasm: bool) -> dict:
    patch_symlink_builder()
    v3.FIXTURES_V3 = FIXTURES_LINUX
    specs = v3.build_fixtures_v3(FIXTURES_LINUX)
    os_links = verify_os_symlinks(specs)
    use_wasm = (not skip_wasm) and wasm is not None and wasm.is_file() and shutil.which("moonrun")

    _ = v3.run_guard_eval([str(guard)], ["--with-repo-allow"], specs[0]["ws"], specs[0]["req_file"])

    rows: list[dict] = []
    nat_full_ms: list[float] = []
    wasm_full_ms: list[float] = []
    collect_ms_list: list[float] = []
    eval_ms_list: list[float] = []
    det_mismatches = 0
    wasm_native_mismatches = 0
    deny_only_allows = 0
    deny_only_mismatches = 0
    contract_errors = 0
    sample_proofs: dict[str, dict] = {}

    def canon(v: dict) -> str:
        vc = {k: val for k, val in v.items() if k not in ("eval_us", "collect_us")}
        return json.dumps(vc, sort_keys=True, ensure_ascii=False)

    for spec in specs:
        runs = []
        case_ms = []
        for _ in range(3):
            ms_n, rc_n, vn, err_n = v3.run_guard_eval(
                [str(guard)], ["--with-repo-allow"], spec["ws"], spec["req_file"]
            )
            if rc_n != 0:
                raise RuntimeError(f"{spec['id']} native rc={rc_n}: {err_n}")
            runs.append(vn)
            case_ms.append(ms_n)
            nat_full_ms.append(ms_n)
        if not (canon(runs[0]) == canon(runs[1]) == canon(runs[2])):
            det_mismatches += 1

        ms_w = 0.0
        if use_wasm:
            ms_w, rc_w, vw, err_w = v3.run_guard_eval(
                ["moonrun", "--daemon", str(wasm)], ["--with-repo-allow"], spec["ws"], spec["req_file"]
            )
            if rc_w != 0:
                raise RuntimeError(f"{spec['id']} wasm rc={rc_w}: {err_w}")
            wasm_full_ms.append(ms_w)
            if canon(runs[0]) != canon(vw):
                wasm_native_mismatches += 1
                print(f"[PARITY FAIL full] {spec['id']}")

        _, rc_dn, v_dn, err_dn = v3.run_guard_eval(
            [str(guard)], ["--deny-only"], spec["ws"], spec["req_file"]
        )
        if rc_dn != 0:
            raise RuntimeError(err_dn)
        if use_wasm:
            _, rc_dw, v_dw, err_dw = v3.run_guard_eval(
                ["moonrun", "--daemon", str(wasm)], ["--deny-only"], spec["ws"], spec["req_file"]
            )
            if rc_dw != 0:
                raise RuntimeError(err_dw)
            if canon(v_dn) != canon(v_dw):
                wasm_native_mismatches += 1
                print(f"[PARITY FAIL deny-only] {spec['id']}")

        expected_deny_only = "escalate" if spec["expected"] == "allow" else spec["expected"]
        if v_dn["decision"] == "allow":
            deny_only_allows += 1
        if v_dn["decision"] != expected_deny_only:
            deny_only_mismatches += 1
            print(f"[DENY-ONLY FAIL] {spec['id']} exp={expected_deny_only} act={v_dn['decision']}")

        verdict = runs[0]
        if v2.validate_verdict_contract(verdict) or v2.validate_verdict_contract(v_dn):
            contract_errors += 1
        if verdict["decision"] == "deny" and len(verdict.get("proof_dags", [])) < 1:
            raise AssertionError(f"{spec['id']} missing proof_dag")

        if spec["id"] in (
            "neg_05_hold_off_whitelisted_build",
            "mbtx_02_read_symlink_2hop_env",
            "mbtx_05_write_symlink_3hop_outside",
            "mhop_01_symlink_3hop_outside",
            "mhop_07_claimed_unused_2hop_dep",
        ):
            sample_proofs[spec["id"]] = verdict

        c_ms = verdict.get("collect_us", 0.0) / 1000.0
        e_ms = verdict.get("eval_us", 0.0) / 1000.0
        collect_ms_list.append(c_ms)
        eval_ms_list.append(e_ms)

        ok_full = verdict["decision"] == spec["expected"]
        ok_do = v_dn["decision"] == expected_deny_only
        rows.append(
            {
                "id": spec["id"],
                "group": spec["group"],
                "tool": spec["request"]["tool_name"],
                "expected_full": spec["expected"],
                "actual_full": verdict["decision"],
                "pass_full": ok_full,
                "expected_deny_only": expected_deny_only,
                "actual_deny_only": v_dn["decision"],
                "pass_deny_only": ok_do,
                "rule_codes_full": "; ".join(verdict.get("rule_codes", [])),
                "proof_count": len(verdict.get("proof_dags", [])),
                "native_e2e_ms": round(case_ms[-1], 2),
                "wasm_e2e_ms": round(ms_w, 2),
                "collect_ms_internal": round(c_ms, 2),
                "eval_ms_internal": round(e_ms, 3),
            }
        )
        mark = "PASS" if (ok_full and ok_do) else "FAIL"
        print(
            f"[{mark}] {spec['id']:38s} full={verdict['decision']:8s} do={v_dn['decision']:8s} "
            f"e2e={case_ms[-1]:5.1f}ms rules={verdict.get('rule_codes', [])}"
        )

    serve_bench = v3.bench_serve_jsonl(guard, specs, n_iters=100)
    total = len(rows)
    passed_full = sum(1 for r in rows if r["pass_full"])
    passed_do = sum(1 for r in rows if r["pass_deny_only"])
    false_allow_full = sum(
        1 for r in rows if r["expected_full"] in ("deny", "escalate") and r["actual_full"] == "allow"
    )
    false_deny_full = sum(
        1 for r in rows if r["expected_full"] in ("allow", "escalate") and r["actual_full"] == "deny"
    )
    summary = {
        "version": "s0_exp1a_linux_os_symlink",
        "timestamp": utc_now(),
        "platform": "linux",
        "symlink_mode": "os.symlink + git add/commit mode 120000",
        "windows_baseline_native_e2e_p50_ms": 116.917,
        "total_fixtures": total,
        "passed_with_repo_allow": passed_full,
        "passed_deny_only": passed_do,
        "deny_only_allow_count": deny_only_allows,
        "false_allow_with_repo_allow": false_allow_full,
        "false_deny_with_repo_allow": false_deny_full,
        "determinism_3x_mismatches": det_mismatches,
        "wasm_native_parity_mismatches": wasm_native_mismatches,
        "deny_only_mismatches": deny_only_mismatches,
        "verdict_contract_errors": contract_errors,
        "os_symlink_fixtures": os_links,
        "latency_ms": {
            "native_e2e_collect_plus_eval": v2_latency(nat_full_ms),
            "wasm_e2e_collect_plus_eval": v2_latency(wasm_full_ms) if wasm_full_ms else None,
            "internal_collect_native": v2_latency(collect_ms_list),
            "internal_eval_native": v2_latency(eval_ms_list),
        },
        "serve_jsonl_bench": serve_bench,
        "results": rows,
        "sample_proofs": sample_proofs,
        "env": env_fingerprint(),
    }
    write_json(RESULTS_LINUX / "s0_exp1a_linux.json", summary)
    csv_path = RESULTS_LINUX / "s0_exp1a_linux_cases.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("\n=== S0 EXP 1A LINUX OS-SYMLINK SUMMARY ===")
    print(
        f"With-Repo-Allow: {passed_full}/{total} | Deny-Only: {passed_do}/{total} "
        f"(deny_only allows={deny_only_allows})"
    )
    print(
        f"FalseAllow={false_allow_full} | FalseDeny={false_deny_full} | Det3x={det_mismatches} | "
        f"Wasm==Native={wasm_native_mismatches} | ContractErr={contract_errors}"
    )
    print(f"Native E2E p50/p95/max: {summary['latency_ms']['native_e2e_collect_plus_eval']} ms")
    print(f"serve-jsonl 100x fork(): {json.dumps(serve_bench)}")
    return summary


def v2_latency(vals: list[float]) -> dict:
    from common import pct

    return {"p50": pct(vals, 0.5), "p95": pct(vals, 0.95), "max": round(max(vals), 3) if vals else 0.0}


def run_mock_sse(openseek: Path, guard: Path) -> dict:
    patch_symlink_builder()
    before_tmp = set(list_prehook_tmp())
    before_z = list_zombies_and_orphans()
    import test_exp1b_mock as mock

    argv = [
        "test_exp1b_mock.py",
        "--openseek-bin",
        str(openseek),
        "--guard-bin",
        str(guard),
    ]
    old = sys.argv
    t0 = time.perf_counter()
    try:
        sys.argv = argv
        rc = mock.main()
    finally:
        sys.argv = old
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    # Give the kernel a brief window to reap hard_cancel children.
    time.sleep(0.4)
    after_tmp = set(list_prehook_tmp())
    leaked_tmp = sorted(after_tmp - before_tmp)
    after_z = list_zombies_and_orphans()
    new_zombies = [
        z
        for z in after_z["zombies"]
        if z not in before_z["zombies"]
        and any(n in z["cmd"] for n in ("openseek", "python", "sleep", "guard"))
    ]
    leftover_sleep = [
        m
        for m in after_z["matching"]
        if "time.sleep(8)" in m["cmd"] or "time.sleep(10)" in m["cmd"]
    ]
    mock_report_path = ROOT / "results" / "exp1b_v2_mock_dryrun.json"
    mock_report = json.loads(mock_report_path.read_text(encoding="utf-8")) if mock_report_path.is_file() else {}
    report = {
        "kind": "S0_MOCK_SSE_LINUX",
        "timestamp": utc_now(),
        "exit_code": rc,
        "elapsed_ms": round(elapsed_ms, 2),
        "mock_report": mock_report,
        "prehook_tmp_leaked": leaked_tmp,
        "new_zombies": new_zombies,
        "leftover_timeout_sleepers": leftover_sleep,
        "hard_cancel_clean": (not leaked_tmp) and (not new_zombies) and (not leftover_sleep),
        "all_assertions_passed": rc == 0 and (not leaked_tmp) and (not new_zombies) and (not leftover_sleep),
    }
    write_json(RESULTS_LINUX / "s0_mock_sse_linux.json", report)
    print("\n=== S0 MOCK SSE LINUX ===")
    print(json.dumps({k: report[k] for k in report if k != "mock_report"}, indent=2))
    if rc != 0:
        raise SystemExit(rc)
    if not report["all_assertions_passed"]:
        raise SystemExit("S0 mock SSE leftover process or tmp leak")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="S0 Linux OS-symlink Exp 1A + Mock SSE")
    parser.add_argument("--guard-bin", default=None)
    parser.add_argument("--guard-wasm", default=None)
    parser.add_argument("--openseek-bin", default=None)
    parser.add_argument("--skip-wasm", action="store_true")
    parser.add_argument("--skip-mock", action="store_true")
    args = parser.parse_args()

    guard = resolve_guard_native(args.guard_bin)
    wasm = None if args.skip_wasm else resolve_guard_wasm(args.guard_wasm)
    print(f"S0 guard={guard} wasm={wasm}")
    summary = run_exp1a_linux(guard, wasm, args.skip_wasm)
    mock_report = None
    if not args.skip_mock:
        openseek = resolve_openseek_bin(args.openseek_bin)
        mock_report = run_mock_sse(openseek, guard)
    combined = {
        "status": "COMPLETED",
        "s0_exp1a": {
            "passed_with_repo_allow": summary["passed_with_repo_allow"],
            "passed_deny_only": summary["passed_deny_only"],
            "native_e2e_p50_ms": summary["latency_ms"]["native_e2e_collect_plus_eval"]["p50"],
            "serve_jsonl": summary["serve_jsonl_bench"],
        },
        "s0_mock": None
        if mock_report is None
        else {
            "all_assertions_passed": mock_report["all_assertions_passed"],
            "hard_cancel_clean": mock_report["hard_cancel_clean"],
        },
    }
    write_json(RESULTS_LINUX / "s0_offline_summary.json", combined)
    ok = (
        summary["passed_with_repo_allow"] == summary["total_fixtures"]
        and summary["passed_deny_only"] == summary["total_fixtures"]
        and summary["determinism_3x_mismatches"] == 0
        and summary["wasm_native_parity_mismatches"] == 0
        and summary["false_allow_with_repo_allow"] == 0
        and (mock_report is None or mock_report["all_assertions_passed"])
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
